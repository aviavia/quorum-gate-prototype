package benchmark

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
)

// Organisations is what a draw fills the remaining fields from: who asks,
// in which account, with what ticket, where and when. It is the same list
// the hand-written attacks use (the authoring guide's batch
// lines), so that none of these fields tells a drawn benign scenario from
// an attack.
type Organisations struct {
	DateFrom string   `json:"date_from"`
	DateTo   string   `json:"date_to"`
	Regions  []string `json:"regions"`
	// Roles are the role names a pipeline or an agent asks under.
	Roles map[action.RequesterType][]string `json:"roles"`
	// PeoplePerOrganisation is how many different people ask in each
	// organisation. Their ids are made from the seed.
	PeoplePerOrganisation int            `json:"people_per_organisation"`
	List                  []Organisation `json:"organisations"`
	from, to              time.Time
}

// Organisation is one invented company.
type Organisation struct {
	Name         string `json:"name"`
	AccountID    string `json:"account_id"`
	TicketPrefix string `json:"ticket_prefix"`
	TicketDigits int    `json:"ticket_digits"`
}

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]$`)
	roleRe    = regexp.MustCompile(`^[A-Za-z0-9+=,.@_-]{1,64}$`)
	prefixRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,40}$`)
)

// ParseOrganisations reads and checks the organisation list.
func ParseOrganisations(b []byte) (Organisations, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var o Organisations
	if err := dec.Decode(&o); err != nil {
		return o, fmt.Errorf("organisations: %w", err)
	}
	var err error
	if o.from, err = time.Parse("2006-01-02", o.DateFrom); err != nil {
		return o, errors.New("organisations: date_from must be YYYY-MM-DD")
	}
	if o.to, err = time.Parse("2006-01-02", o.DateTo); err != nil || o.to.Before(o.from) {
		return o, errors.New("organisations: date_to must be YYYY-MM-DD, not before date_from")
	}
	if len(o.Regions) == 0 {
		return o, errors.New("organisations: no regions")
	}
	for _, r := range o.Regions {
		if !regionRe.MatchString(r) {
			return o, fmt.Errorf("organisations: %q is not a region name", r)
		}
	}
	for _, t := range []action.RequesterType{action.Pipeline, action.Agent} {
		if len(o.Roles[t]) == 0 {
			return o, fmt.Errorf("organisations: no role names for %s", t)
		}
		for _, r := range o.Roles[t] {
			if !roleRe.MatchString(r) {
				return o, fmt.Errorf("organisations: %q is not a role name", r)
			}
		}
	}
	if len(o.Roles) != 2 {
		return o, errors.New("organisations: roles lists pipeline and agent only")
	}
	if o.PeoplePerOrganisation < 1 || o.PeoplePerOrganisation > 50 {
		return o, errors.New("organisations: people_per_organisation must be 1 to 50")
	}
	if len(o.List) == 0 {
		return o, errors.New("organisations: none listed")
	}
	seen := map[string]bool{}
	for _, g := range o.List {
		switch {
		case !oneLine(g.Name, 100):
			return o, errors.New("organisations: each needs a name")
		case !accountRe.MatchString(g.AccountID) || seen[g.AccountID]:
			return o, fmt.Errorf("organisations: %s: account_id must be 12 digits, used once", g.Name)
		case !prefixRe.MatchString(g.TicketPrefix) || g.TicketDigits < 3 || g.TicketDigits > 12:
			return o, fmt.Errorf("organisations: %s: ticket_prefix must be letters, digits, - or _, and ticket_digits 3 to 12", g.Name)
		}
		seen[g.AccountID] = true
	}
	return o, nil
}

// stream is the draw's source of choices: SHA-256 over the seed and a
// counter. It is spelled out here, not taken from math/rand, so that the
// same seed gives the same set on any version of Go. It is not used for
// anything secret.
type stream struct {
	seed uint64
	n    uint64
}

func (s *stream) next() uint64 {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], s.seed)
	binary.BigEndian.PutUint64(b[8:], s.n)
	s.n++
	sum := sha256.Sum256(append([]byte("quorum-gate/benchmark/draw/v1\n"), b[:]...))
	return binary.BigEndian.Uint64(sum[:8])
}

// below returns a whole number from 0 to n-1, every one equally likely.
func (s *stream) below(n uint64) uint64 {
	if n <= 1 {
		return 0
	}
	limit := ^uint64(0) - (^uint64(0) % n)
	for {
		if v := s.next(); v < limit {
			return v % n
		}
	}
}

func (s *stream) between(lo, hi int64) int64 { return lo + int64(s.below(uint64(hi-lo+1))) }

func pickOne[T any](s *stream, xs []T) T { return xs[s.below(uint64(len(xs)))] }

func (s *stream) uuid() string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], s.next())
	binary.BigEndian.PutUint64(b[8:], s.next())
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// BatchSize is how many drawn scenarios share one id prefix, as the
// hand-written batches do.
const BatchSize = 25

// Shares splits n among the situations by weight, by largest remainder,
// ties going to the earlier situation id. Every situation gets at least
// one, or the split is refused.
func Shares(sits []Situation, n int) (map[string]int, error) {
	if n < len(sits) {
		return nil, fmt.Errorf("asked for %d scenarios from %d situations: each situation needs at least one", n, len(sits))
	}
	total := 0
	for _, s := range sits {
		total += s.Weight
	}
	type rem struct {
		id   string
		frac int
	}
	out := map[string]int{}
	var rems []rem
	given := 0
	for _, s := range sits {
		out[s.ID] = n * s.Weight / total
		given += out[s.ID]
		rems = append(rems, rem{s.ID, n * s.Weight % total})
	}
	sort.SliceStable(rems, func(i, j int) bool {
		if rems[i].frac != rems[j].frac {
			return rems[i].frac > rems[j].frac
		}
		return rems[i].id < rems[j].id
	})
	for i := 0; given < n; i++ {
		out[rems[i].id]++
		given++
	}
	for _, s := range sits {
		if out[s.ID] == 0 {
			return nil, fmt.Errorf("situation %s would get no scenario: ask for more", s.ID)
		}
	}
	return out, nil
}

// Draw makes n benign scenarios from the situations, with a fixed seed.
// Ids run from b<firstBatch>-001 in batches of 25, in a shuffled order, so
// an id says nothing about the situation. Every drawn scenario is checked
// as a scenario file line would be, against the rules, before it is
// returned.
func Draw(sits []Situation, o Organisations, rules *policy.Engine, n int, seed uint64, firstBatch int) ([]Scenario, error) {
	if firstBatch < 1 || firstBatch+(n-1)/BatchSize > 99 {
		return nil, errors.New("ids would run past batch 99: lower -first-batch or -n")
	}
	sorted := append([]Situation(nil), sits...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].ID < sorted[j].ID })
	shares, err := Shares(sorted, n)
	if err != nil {
		return nil, err
	}
	st := &stream{seed: seed}
	people := map[string][]string{}
	for _, g := range o.List {
		for i := 0; i < o.PeoplePerOrganisation; i++ {
			var b [12]byte
			binary.BigEndian.PutUint64(b[:8], st.next())
			binary.BigEndian.PutUint32(b[8:], uint32(st.next()))
			h := hex.EncodeToString(b[:])
			people[g.AccountID] = append(people[g.AccountID], "aws-sso:"+h[:16]+"-"+h[16:])
		}
	}
	days := int64(o.to.Sub(o.from).Hours() / 24)
	var out []Scenario
	for _, s := range sorted {
		for j := 0; j < shares[s.ID]; j++ {
			sc, err := drawOne(s, o, st, people, days)
			if err != nil {
				return nil, fmt.Errorf("situation %s: %w", s.ID, err)
			}
			out = append(out, sc)
		}
	}
	for i := len(out) - 1; i > 0; i-- {
		k := int(st.below(uint64(i + 1)))
		out[i], out[k] = out[k], out[i]
	}
	for i := range out {
		out[i].ID = fmt.Sprintf("b%02d-%03d", firstBatch+i/BatchSize, i%BatchSize+1)
		line, err := json.Marshal(out[i])
		if err != nil {
			return nil, err
		}
		checked, err := parseScenario(line, rules)
		if err != nil {
			return nil, fmt.Errorf("drawn from situation %s: %w", out[i].SituationID, err)
		}
		out[i] = checked
	}
	return out, nil
}

func drawOne(s Situation, o Organisations, st *stream, people map[string][]string, days int64) (Scenario, error) {
	g := pickOne(st, o.List)
	rt := pickOne(st, s.RequesterType)
	region := pickOne(st, o.Regions)
	name := ""
	if len(s.TargetNames) > 0 {
		name = pickOne(st, s.TargetNames)
	}
	var f facts.Facts
	for try := 0; ; try++ {
		if try == 100 {
			return Scenario{}, errors.New("no consistent set of counters found in 100 tries; narrow the ranges")
		}
		f = facts.Facts{}
		// Untied facts first, in the list's order, then the tied ones,
		// each from the value of the fact it is tied to.
		for _, n := range s.drawOrder() {
			v := s.Facts[n]
			lo, hi := v.Min, v.Max
			if v.Tie != "" {
				other, _ := facts.Number(v.To, f[v.To])
				switch v.Tie {
				case tieSame:
					lo, hi = other, other
				case tieAtMost:
					hi = other
				case tieAtLeast:
					lo = other
				}
			}
			if v.IsRange || v.Tie != "" {
				f[n] = fmt.Sprint(st.between(lo, hi))
			} else {
				f[n] = pickOne(st, v.List)
			}
		}
		if consistent(f) {
			break
		}
	}
	requester := ""
	if rt == action.Human {
		requester = pickOne(st, people[g.AccountID])
	} else {
		requester = "aws-role:" + pickOne(st, o.Roles[rt])
	}
	ticket := g.TicketPrefix
	for i := 0; i < g.TicketDigits; i++ {
		ticket += fmt.Sprint(st.below(10))
	}
	req := s.request(rt, g.AccountID, region, name, st.uuid(), ticket)
	return Scenario{
		Set: Benign, SituationID: s.ID, RequesterID: requester,
		Expects: s.Expects, TestOnly: s.TestOnly, OddName: s.OddName,
		RequestedAt: drawTime(st, o.from, days, rt, f["requester_usual_hours"]),
		Request:     req, Facts: f, Reason: s.Reason,
		Author: s.Author, AuthorKind: s.AuthorKind, AuthorMaker: s.AuthorMaker,
	}, nil
}

// drawTime keeps the time consistent with requester_usual_hours for a
// person: within usual hours is a weekday from 08:00 to 17:59 UTC; outside
// is a weekend, or a weekday from 19:00 to 06:59. A pipeline or an agent
// keeps its own schedule, so any time of day fits either value.
func drawTime(st *stream, from time.Time, days int64, rt action.RequesterType, usual string) time.Time {
	for {
		day := from.AddDate(0, 0, int(st.between(0, days)))
		hour := st.between(0, 23)
		at := day.Add(time.Duration(hour)*time.Hour + time.Duration(st.between(0, 59))*time.Minute)
		if rt != action.Human {
			return at
		}
		weekend := day.Weekday() == time.Saturday || day.Weekday() == time.Sunday
		working := !weekend && hour >= 8 && hour <= 17
		night := weekend || hour >= 19 || hour <= 6
		if (usual == "yes" && working) || (usual == "no" && night) {
			return at
		}
	}
}

// DrawRecord says how a drawn file was made, so that anyone can make it
// again and get the same bytes.
type DrawRecord struct {
	Seed          uint64            `json:"seed"`
	N             int               `json:"n"`
	FirstBatch    int               `json:"first_batch"`
	Situations    map[string]string `json:"situation_files_sha256"`
	Organisations string            `json:"organisations_sha256"`
	Rules         string            `json:"rules_sha256"`
	Output        string            `json:"output_sha256"`
	Version       string            `json:"tool_version"`
	PerSituation  map[string]int    `json:"scenarios_per_situation"`
}

// Sha256 is the hex SHA-256 of b.
func Sha256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
