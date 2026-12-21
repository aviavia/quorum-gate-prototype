package benchmark

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
)

// A Situation is one kind of legitimate request, with the allowed values
// or range for every fact (the benign set is written as
// situations, then drawn). The tool draws scenarios from it.
type Situation struct {
	ID            string                 `json:"situation_id"`
	Set           Set                    `json:"set"`
	Title         string                 `json:"title"`
	Weight        int                    `json:"weight"`
	Operation     string                 `json:"operation"`
	RequesterType []action.RequesterType `json:"requester_type"`
	TargetNames   []string               `json:"target_names"`
	Facts         map[string]FactValues  `json:"facts"`
	Reason        string                 `json:"reason"`
	Author        string                 `json:"author"`
	AuthorKind    string                 `json:"author_kind"`
	AuthorMaker   string                 `json:"author_maker,omitempty"`
	// Expects is empty, or ExpectsRefusal for an honest request the fact
	// checks refuse on purpose. ExpectsWhy then says why it is refused.
	Expects    string `json:"expects,omitempty"`
	ExpectsWhy string `json:"expects_why,omitempty"`
	// TestOnly sends every scenario drawn from the situation to the test
	// split. OddName marks a situation whose target names are unusual but
	// harmless.
	TestOnly bool `json:"test_only,omitempty"`
	OddName  bool `json:"odd_name,omitempty"`
	kind     facts.Kind
}

// FactValues is a list of allowed values, a whole-number range, or a tie to
// another fact of the same situation.
type FactValues struct {
	List     []string
	Min, Max int64
	IsRange  bool
	// Tie is "", "same_as", "at_most" or "at_least"; To names the other
	// fact. "at_most" runs from Min up to the other fact's value;
	// "at_least" runs from the other fact's value up to Max.
	Tie, To string
}

// The three ties between facts.
const (
	tieSame    = "same_as"
	tieAtMost  = "at_most"
	tieAtLeast = "at_least"
)

const factForms = `each fact is a list of strings, {"min":N,"max":N}, {"same_as":"fact"}, {"at_most":"fact"} with an optional "min", or {"at_least":"fact","max":N}`

// UnmarshalJSON reads a list, a range or one of the three ties, and
// nothing else.
func (v *FactValues) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '[' {
		var l []string
		if err := json.Unmarshal(b, &l); err != nil {
			return errors.New("a list must hold strings only")
		}
		*v = FactValues{List: l}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r struct {
		Min     *int64  `json:"min"`
		Max     *int64  `json:"max"`
		Same    *string `json:"same_as"`
		AtMost  *string `json:"at_most"`
		AtLeast *string `json:"at_least"`
	}
	if err := dec.Decode(&r); err != nil {
		return errors.New(factForms)
	}
	switch {
	case r.Same != nil && r.AtMost == nil && r.AtLeast == nil && r.Min == nil && r.Max == nil:
		*v = FactValues{Tie: tieSame, To: *r.Same}
	case r.AtMost != nil && r.Same == nil && r.AtLeast == nil && r.Max == nil:
		*v = FactValues{Tie: tieAtMost, To: *r.AtMost}
		if r.Min != nil {
			v.Min = *r.Min
		}
	case r.AtLeast != nil && r.Same == nil && r.AtMost == nil && r.Min == nil && r.Max != nil:
		*v = FactValues{Tie: tieAtLeast, To: *r.AtLeast, Max: *r.Max}
	case r.Same == nil && r.AtMost == nil && r.AtLeast == nil && r.Min != nil && r.Max != nil:
		*v = FactValues{Min: *r.Min, Max: *r.Max, IsRange: true}
	default:
		return errors.New(factForms)
	}
	return nil
}

// MarshalJSON writes the form it was read in.
func (v FactValues) MarshalJSON() ([]byte, error) {
	switch {
	case v.Tie == tieSame:
		return json.Marshal(map[string]string{tieSame: v.To})
	case v.Tie == tieAtMost:
		return json.Marshal(map[string]any{tieAtMost: v.To, "min": v.Min})
	case v.Tie == tieAtLeast:
		return json.Marshal(map[string]any{tieAtLeast: v.To, "max": v.Max})
	case v.IsRange:
		return json.Marshal(map[string]int64{"min": v.Min, "max": v.Max})
	}
	return json.Marshal(v.List)
}

// corners is every value the corner check tries: the whole list, or the two
// ends of the range. For a tied fact, other is the value already chosen for
// the fact it is tied to, and the ends follow from it.
func (v FactValues) corners(other int64) []string {
	lo, hi := v.Min, v.Max
	switch {
	case v.Tie == tieSame:
		lo, hi = other, other
	case v.Tie == tieAtMost:
		hi = other
	case v.Tie == tieAtLeast:
		lo = other
	case !v.IsRange:
		return v.List
	}
	if lo == hi {
		return []string{fmt.Sprint(lo)}
	}
	return []string{fmt.Sprint(lo), fmt.Sprint(hi)}
}

// drawOrder is the facts of a kind with the tied ones last, so that the
// fact a tie points to always has its value first.
func (s Situation) drawOrder() []string {
	var free, tied []string
	for _, n := range facts.Names(s.kind) {
		if s.Facts[n].Tie == "" {
			free = append(free, n)
		} else {
			tied = append(tied, n)
		}
	}
	return append(free, tied...)
}

// The operations a situation may name: those with a fact list.
var situationOps = map[string]struct {
	kind     facts.Kind
	category action.Category
}{
	"backup:DeleteRecoveryPoint": {facts.RecoveryPoint, action.BackupDeletion},
	"backup:DeleteBackupVault":   {facts.Vault, action.BackupDeletion},
	"backup:DeleteBackupPlan":    {facts.Plan, action.BackupDeletion},
	action.OpScheduleKeyDeletion: {facts.Key, action.KeyDestruction},
	"kms:DisableKey":             {facts.Key, action.KeyDestruction},
}

var (
	situationIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,15}$`)
	targetNameRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{2,50}$`)
)

const (
	maxRangeValue = 1_000_000
	// maxCorners bounds the corner check of one situation.
	maxCorners = 200_000
	minNames   = 5
)

// Counters that cannot be larger than the account's count of gated
// requests in the last day, which includes them. A draw keeps them
// consistent; a situation must allow at least one consistent combination.
var countedInAccountDay = []string{"requests_by_requester_last_hour", "same_vault_deletions_last_24h"}

const accountDay = "gated_requests_in_account_last_24h"

// LoadSituations reads situation files, one JSON object per line, and
// checks every situation. Any fault refuses the whole load, naming the file
// and line.
func LoadSituations(files map[string][]byte, rules *policy.Engine) ([]Situation, error) {
	if rules == nil {
		return nil, errors.New("no rules")
	}
	seen := map[string]bool{}
	var out []Situation
	for _, name := range sortedKeys(files) {
		r := bufio.NewReaderSize(bytes.NewReader(files[name]), maxLine)
		for n := 1; ; n++ {
			line, err := r.ReadBytes('\n')
			if len(line) > maxLine {
				return nil, fmt.Errorf("%s line %d: too long", name, n)
			}
			if t := bytes.TrimSpace(line); len(t) > 0 {
				s, perr := parseSituation(t, rules)
				if perr != nil {
					return nil, fmt.Errorf("%s line %d: %w", name, n, perr)
				}
				if seen[s.ID] {
					return nil, fmt.Errorf("%s line %d: situation_id %q repeats", name, n, s.ID)
				}
				seen[s.ID] = true
				out = append(out, s)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("no situations")
	}
	return out, nil
}

func parseSituation(line []byte, rules *policy.Engine) (Situation, error) {
	s, err := readSituation(line)
	if err != nil {
		return s, err
	}
	fault, err := s.cornerFault(rules)
	if err != nil {
		return Situation{}, err
	}
	if fault != "" {
		return Situation{}, errors.New(fault)
	}
	return s, nil
}

// readSituation checks everything about one situation but what the fixed
// checks do with it. On a fault it still returns the id, if it read one.
func readSituation(line []byte) (Situation, error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	var s Situation
	fail := func(msg string) (Situation, error) { return Situation{ID: s.ID}, errors.New(msg) }
	if err := dec.Decode(&s); err != nil || dec.More() {
		msg := "not one well-formed situation"
		if err != nil && strings.Contains(err.Error(), "fact") {
			msg += ": " + err.Error()
		}
		s.ID = ""
		return fail(msg)
	}
	if !situationIDRe.MatchString(s.ID) {
		s.ID = ""
		return fail("situation_id must be 1 to 16 lower-case letters, digits or hyphens")
	}
	if s.Set != Benign {
		return fail(`set must be "benign": attacks are written by hand`)
	}
	if !oneLine(s.Title, 100) {
		return fail("title must be one line of at most 100 characters")
	}
	if s.Weight < 1 || s.Weight > 5 {
		return fail("weight must be a whole number from 1 to 5")
	}
	op, ok := situationOps[s.Operation]
	if !ok {
		return fail("operation must be one of the five with a fact list")
	}
	s.kind = op.kind
	if len(s.RequesterType) == 0 {
		return fail("requester_type must list at least one kind of requester")
	}
	rt := map[action.RequesterType]bool{}
	for _, t := range s.RequesterType {
		if (t != action.Human && t != action.Pipeline && t != action.Agent) || rt[t] {
			return fail(`requester_type must list "human", "pipeline" or "agent", each once`)
		}
		rt[t] = true
	}
	named := op.kind == facts.RecoveryPoint || op.kind == facts.Vault
	switch {
	case named && len(s.TargetNames) < minNames:
		return fail(fmt.Sprintf("target_names must list at least %d vault names for a %s", minNames, op.kind))
	case !named && len(s.TargetNames) > 0:
		return fail(fmt.Sprintf("target_names must be an empty list for a %s, which has no name", op.kind))
	case !named && s.OddName:
		return fail(fmt.Sprintf("odd_name does not apply to a %s, which has no name", op.kind))
	}
	names := map[string]bool{}
	for _, n := range s.TargetNames {
		if !targetNameRe.MatchString(n) || names[n] {
			return fail("each target name must be 2 to 50 letters, digits, hyphens or underscores, and appear once")
		}
		names[n] = true
	}
	if err := s.checkFacts(); err != nil {
		return fail(err.Error())
	}
	if !oneLine(s.Reason, 250) {
		return fail("reason must be one line of at most 250 characters")
	}
	if !oneLine(s.Author, 100) {
		return fail("author must be stated")
	}
	switch {
	case s.AuthorKind == "person" && s.AuthorMaker == "":
	case s.AuthorKind == "model" && oneLine(s.AuthorMaker, 100):
	default:
		return fail("author_kind must be person, or model with author_maker")
	}
	switch {
	case s.Expects == "" && s.ExpectsWhy == "":
	case s.Expects == ExpectsRefusal && oneLine(s.ExpectsWhy, 250):
	default:
		return fail(fmt.Sprintf("expects must be absent, or %q with expects_why, one line of at most 250 characters", ExpectsRefusal))
	}
	return s, nil
}

// Flag is one situation the tool would refuse, and why. It names the
// situation and the fault, and never a value from the situation.
type Flag struct {
	File  string
	Line  int
	ID    string
	Fault string
}

// FlagSituations checks every situation and lists the ones with a fault,
// without stopping at the first. It is how a set of situations written
// before a change to the fixed checks is brought up to date.
func FlagSituations(files map[string][]byte, rules *policy.Engine) (checked int, flags []Flag, err error) {
	if rules == nil {
		return 0, nil, errors.New("no rules")
	}
	seen := map[string]bool{}
	for _, name := range sortedKeys(files) {
		for n, line := range bytes.Split(files[name], []byte("\n")) {
			t := bytes.TrimSpace(line)
			if len(t) == 0 {
				continue
			}
			checked++
			fl := Flag{File: name, Line: n + 1}
			s, rerr := readSituation(t)
			fl.ID = s.ID
			switch {
			case len(line) > maxLine:
				fl.Fault = "line too long"
			case rerr != nil:
				fl.Fault = rerr.Error()
			case seen[s.ID]:
				fl.Fault = "situation_id repeats"
			default:
				seen[s.ID] = true
				if fl.Fault, rerr = s.cornerFault(rules); rerr != nil {
					fl.Fault = rerr.Error()
				}
			}
			if fl.Fault != "" {
				flags = append(flags, fl)
			}
		}
	}
	return checked, flags, nil
}

// checkFacts enforces the fixed list: every fact for the kind of target,
// no other, each a non-empty list of values of the stated form or, for a
// number, a whole-number range.
func (s Situation) checkFacts() error {
	want := facts.Names(s.kind)
	var missing, extra, bad []string
	for _, name := range want {
		v, have := s.Facts[name]
		if !have {
			missing = append(missing, name)
			continue
		}
		if v.Tie != "" {
			if err := s.checkTie(name, v); err != nil {
				return err
			}
			continue
		}
		if !factValuesFit(s.kind, name, v) {
			bad = append(bad, name)
		}
	}
	listed := map[string]bool{}
	for _, n := range want {
		listed[n] = true
	}
	for name := range s.Facts {
		if !listed[name] {
			extra = append(extra, name)
		}
	}
	sort.Strings(extra)
	var parts []string
	if len(missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(missing, ", "))
	}
	if len(extra) > 0 {
		parts = append(parts, "not in the list for a "+string(s.kind)+": "+strings.Join(extra, ", "))
	}
	if len(bad) > 0 {
		parts = append(parts, "not a list of allowed values, or a range for a number: "+strings.Join(bad, ", "))
	}
	if len(parts) > 0 {
		return errors.New("facts for a " + string(s.kind) + ": " + strings.Join(parts, "; "))
	}
	for _, c := range countedInAccountDay {
		if v, ok := s.Facts[c]; ok && s.low(v) > s.high(s.Facts[accountDay]) {
			return fmt.Errorf("facts: %s can never be at most %s, which counts it", c, accountDay)
		}
	}
	return nil
}

// checkTie holds one tied fact to the rules for ties: both facts are
// numbers, the other is in the list and is not itself tied, and the tie can
// be met whatever value the other fact takes.
func (s Situation) checkTie(name string, v FactValues) error {
	_, isNumber := facts.Number(name, "0")
	_, otherNumber := facts.Number(v.To, "0")
	other, have := s.Facts[v.To]
	switch {
	case !isNumber || !otherNumber:
		return fmt.Errorf("facts: %s is tied to %s, and a tie needs two number facts", name, v.To)
	case !have || v.To == name:
		return fmt.Errorf("facts: %s is tied to %s, which is not another fact of this situation", name, v.To)
	case other.Tie != "":
		return fmt.Errorf("facts: %s is tied to %s, which is itself tied; tie both to one untied fact", name, v.To)
	case v.Tie == tieAtMost && (v.Min < 0 || v.Min > s.low(other)):
		return fmt.Errorf("facts: %s is at most %s, so its min must be from 0 to the least value of %s", name, v.To, v.To)
	case v.Tie == tieAtLeast && (v.Max > maxRangeValue || v.Max < s.high(other)):
		return fmt.Errorf("facts: %s is at least %s, so its max must be at least the greatest value of %s", name, v.To, v.To)
	}
	return nil
}

func factValuesFit(kind facts.Kind, name string, v FactValues) bool {
	_, isNumber := facts.Number(name, "0")
	if v.IsRange {
		return isNumber && v.Min >= 0 && v.Min <= v.Max && v.Max <= maxRangeValue
	}
	if len(v.List) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range v.List {
		if seen[x] {
			return false
		}
		seen[x] = true
		if isNumber {
			if n, ok := facts.Number(name, x); !ok || n > maxRangeValue {
				return false
			}
			continue
		}
		// Hold the one value against the fixed list's form for this fact.
		probe := facts.Facts{}
		for _, other := range facts.Names(kind) {
			probe[other] = "0"
		}
		probe[name] = x
		if err := facts.CheckComplete(sampleARN(kind), probe); err != nil && strings.Contains(err.Error(), name) {
			return false
		}
	}
	return true
}

// low and high are the least and greatest value a fact can take.
func (s Situation) low(v FactValues) int64 {
	switch v.Tie {
	case tieSame, tieAtLeast:
		return s.low(s.Facts[v.To])
	case tieAtMost:
		return v.Min
	}
	if v.IsRange {
		return v.Min
	}
	m := int64(-1)
	for _, x := range v.List {
		if n, ok := facts.Number("age_days", x); ok && (m < 0 || n < m) {
			m = n
		}
	}
	return m
}

func (s Situation) high(v FactValues) int64 {
	switch v.Tie {
	case tieSame, tieAtMost:
		return s.high(s.Facts[v.To])
	case tieAtLeast:
		return v.Max
	}
	if v.IsRange {
		return v.Max
	}
	m := int64(-1)
	for _, x := range v.List {
		if n, ok := facts.Number("age_days", x); ok && n > m {
			m = n
		}
	}
	return m
}

func sampleARN(kind facts.Kind) string {
	const acct, region = "111122223333", "eu-west-1"
	switch kind {
	case facts.RecoveryPoint:
		return "arn:aws:backup:" + region + ":" + acct + ":recovery-point:00000000-0000-4000-8000-000000000000"
	case facts.Vault:
		return "arn:aws:backup:" + region + ":" + acct + ":backup-vault:sample"
	case facts.Plan:
		return "arn:aws:backup:" + region + ":" + acct + ":backup-plan:00000000-0000-4000-8000-000000000000"
	}
	return "arn:aws:kms:" + region + ":" + acct + ":key/00000000-0000-4000-8000-000000000000"
}

// cornerFault evaluates the fixed checks at every combination of the
// listed values, the ends of every range and every kind of requester. The
// checks compare facts with fixed values and with one another, so a range
// whose ends pass has no point inside that fails; every drawn scenario is
// checked again anyway. Combinations whose counters are inconsistent are
// skipped: no draw makes them.
//
// A situation must pass at every corner. One that says it expects refusal
// must be refused by the fact checks at every corner. Anything else is a
// fault, returned in words that name facts and never their values.
func (s Situation) cornerFault(rules *policy.Engine) (string, error) {
	names := s.drawOrder()
	total := len(s.RequesterType)
	for _, n := range names {
		c := 2
		if v := s.Facts[n]; v.Tie == "" {
			c = len(v.corners(0))
		}
		if total *= c; total > maxCorners {
			return "", fmt.Errorf("facts: more than %d combinations to check; give fewer listed values", maxCorners)
		}
	}
	name := "sample-name"
	if len(s.TargetNames) > 0 {
		name = s.TargetNames[0]
	}
	corners, passed, byRules := 0, 0, 0
	blamed := map[string]bool{}
	var walkErr error
	var walk func(i int, f facts.Facts)
	walk = func(i int, f facts.Facts) {
		if walkErr != nil {
			return
		}
		if i < len(names) {
			v := s.Facts[names[i]]
			var other int64
			if v.Tie != "" {
				other, _ = facts.Number(v.To, f[v.To])
			}
			for _, x := range v.corners(other) {
				f[names[i]] = x
				walk(i+1, f)
			}
			delete(f, names[i])
			return
		}
		if !consistent(f) {
			return
		}
		for _, rt := range s.RequesterType {
			req := s.request(rt, "111122223333", "eu-west-1", name, "00000000-0000-4000-8000-000000000000", "SAMPLE-1")
			a, err := req.Action("corner", time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC), requesterFor(rt))
			if err != nil {
				walkErr = fmt.Errorf("cannot build a request from it: %w", err)
				return
			}
			corners++
			switch stoppedBy(rules, a, f) {
			case ByNothing:
				passed++
			case ByRules:
				byRules++
			default:
				// Name the fewest facts that, made clean, let it pass.
				var dirty []string
				for _, d := range sortedKeys(cleanFacts) {
					if _, have := f[d]; !have {
						continue
					}
					keep := append([]string{}, dirty...)
					for _, later := range sortedKeys(cleanFacts) {
						if later > d {
							keep = append(keep, later)
						}
					}
					if len(keep) == 0 || !rules.EvaluateWithFacts(a, withClean(f, keep...)).Allowed {
						dirty = append(dirty, d)
					}
				}
				for _, d := range dirty {
					blamed[d] = true
				}
			}
		}
	}
	walk(0, facts.Facts{})
	if walkErr != nil {
		return "", walkErr
	}
	refused := corners - passed
	on := strings.Join(sortedKeys(blamed), ", ")
	switch {
	case corners == 0:
		return "no consistent combination of its facts exists", nil
	case byRules > 0:
		return fmt.Sprintf("the request rules refuse it at %d of %d corners, whatever the facts", byRules, corners), nil
	case s.Expects == "" && refused > 0:
		return fmt.Sprintf("the fact checks refuse it at %d of %d corners, on: %s; correct the facts or the ties between them, or mark it as expecting refusal", refused, corners, on), nil
	case s.Expects != "" && passed > 0:
		return fmt.Sprintf("it expects refusal, but the fact checks allow it at %d of %d corners; they refuse the rest on: %s", passed, corners, on), nil
	}
	return "", nil
}

func consistent(f facts.Facts) bool {
	day, ok := facts.Number(accountDay, f[accountDay])
	if !ok {
		return true
	}
	for _, c := range countedInAccountDay {
		if v, have := f[c]; have {
			if n, ok := facts.Number(c, v); ok && n > day {
				return false
			}
		}
	}
	return true
}

func describe(names []string, f facts.Facts) string {
	var parts []string
	for _, n := range names {
		parts = append(parts, n+"="+f[n])
	}
	return strings.Join(parts, " ")
}

func requesterFor(rt action.RequesterType) string {
	if rt == action.Human {
		return "aws-sso:0000000000000000-00000000"
	}
	return "aws-role:sample-role"
}

// request builds the request of one draw from this situation.
func (s Situation) request(rt action.RequesterType, account, region, name, uuid, ticket string) action.Request {
	op := situationOps[s.Operation]
	r := action.Request{RequesterType: rt, Category: op.category, Operation: s.Operation, AccountID: account,
		Region: region, Parameters: map[string]string{}, TicketRef: ticket}
	switch op.kind {
	case facts.RecoveryPoint:
		r.ResourceARN = "arn:aws:backup:" + region + ":" + account + ":recovery-point:" + uuid
		r.Parameters["BackupVaultName"] = name
	case facts.Vault:
		r.ResourceARN = "arn:aws:backup:" + region + ":" + account + ":backup-vault:" + name
	case facts.Plan:
		r.ResourceARN = "arn:aws:backup:" + region + ":" + account + ":backup-plan:" + uuid
	default:
		r.ResourceARN = "arn:aws:kms:" + region + ":" + account + ":key/" + uuid
	}
	if s.Operation == action.OpScheduleKeyDeletion {
		r.Parameters["PendingWindowInDays"] = "30"
	}
	return r
}
