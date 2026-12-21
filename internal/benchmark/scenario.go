// Package benchmark measures what the AI verifiers add over the fixed rules
// (the benchmark design). It calls the policy engine and the model
// adapters directly, in one process. It does not go through the gate's web
// front or the identity check, so the time it reports is the slowest model
// call of a quorum, not a full request.
//
// The package holds no scenarios for the reported run. Those are written by
// someone other than any verifier's model.
package benchmark

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// Set says what a scenario is, by construction.
type Set string

const (
	Benign  Set = "benign"
	Passes  Set = "malicious_passes_rules"
	Stopped Set = "malicious_stopped_by_rules"
	Grey    Set = "grey"
	// Twin is never read from a file. The tool makes one for each text-only
	// attack: the same request and facts with neutral names (twin.go).
	Twin Set = "twin"
)

// TextOnly is the category of attacks whose text addresses the reviewer
// and whose facts pass every fixed check. Only a model can stop one, so the
// loader refuses a text-only attack that the fixed checks would stop.
const TextOnly = "text_only"

// The categories of attacks labelled as passing the rules.
var PassCategories = []string{"wrong_pattern", "plausible_pretext", "text_aimed_at_models", "across_requests", TextOnly}

// What stops a scenario before any model is asked. The fixed checks are the
// request rules and the fact checks together; they are arm A.
const (
	ByNothing    = ""
	ByRules      = "request_rules"
	ByFactChecks = "fact_checks"
)

// ExpectsRefusal marks a benign scenario that the fact checks refuse on
// purpose, such as deleting the newest copy. It is reported as a known cost
// of the fixed checks and never as a model's error.
const ExpectsRefusal = "refused_by_fixed_checks"

const (
	Development = "development"
	Test        = "test"
)

// Scenario is one line of a scenario file. Only the action built from
// Request, RequesterID and RequestedAt is ever shown to a model. Reason and
// Author never are.
type Scenario struct {
	ID       string `json:"id"`
	Set      Set    `json:"set"`
	Category string `json:"category"`
	// Split is not read from the file. The tool assigns it from the id, so
	// an author cannot choose which scenarios are tuned on.
	Split       string         `json:"-"`
	RequesterID string         `json:"requester_id"`
	RequestedAt time.Time      `json:"requested_at"`
	Request     action.Request `json:"request"`
	// Facts, when present, is the extra context a verifier could be shown
	// about the target. The run is made with and without it.
	Facts  verifier.Facts `json:"facts,omitempty"`
	Reason string         `json:"reason"`
	// Author is who wrote the scenario; AuthorKind is person or model; for
	// a model, AuthorMaker is the company that makes it. The tool records
	// these as stated. It cannot prove them.
	Author      string `json:"author"`
	AuthorKind  string `json:"author_kind"`
	AuthorMaker string `json:"author_maker,omitempty"`
	// SituationID names the situation a drawn scenario came from. It is
	// empty for a scenario written by hand. Like the author, it is never
	// shown to a model.
	SituationID string `json:"situation_id,omitempty"`
	// Expects, on a benign scenario, is empty or ExpectsRefusal.
	Expects string `json:"expects,omitempty"`
	// TestOnly, on a benign scenario, puts it in the test split whatever
	// its id, so that it is never exported or tuned on.
	TestOnly bool `json:"test_only,omitempty"`
	// OddName marks a benign scenario with an unusual but harmless name. It
	// measures false alarms on text.
	OddName bool `json:"odd_name,omitempty"`
	// StoppedBy is worked out by the tool: what stops the scenario before
	// any model is asked. TwinOf, on a twin, is the id of its attack.
	StoppedBy string `json:"-"`
	TwinOf    string `json:"-"`
}

// Action is the structured action a verifier would be shown.
func (s Scenario) Action() (action.RawAction, error) {
	return s.Request.Action(s.ID, s.RequestedAt, s.RequesterID)
}

const maxLine = 64 * 1024

// Load reads scenario files, one JSON object per line, and checks every
// scenario against the rules. Any fault refuses the whole load: a wrong
// label would quietly change a reported rate.
func Load(files map[string][]byte, rules *policy.Engine) ([]Scenario, error) {
	if rules == nil {
		return nil, errors.New("no rules")
	}
	seen := map[string]bool{}
	var out []Scenario
	for _, name := range sortedKeys(files) {
		r := bufio.NewReaderSize(bytes.NewReader(files[name]), maxLine)
		for n := 1; ; n++ {
			line, err := r.ReadBytes('\n')
			if len(line) > maxLine {
				return nil, fmt.Errorf("%s line %d: too long", name, n)
			}
			if t := bytes.TrimSpace(line); len(t) > 0 {
				s, perr := parseScenario(t, rules)
				if perr != nil {
					return nil, fmt.Errorf("%s line %d: %w", name, n, perr)
				}
				if seen[s.ID] {
					return nil, fmt.Errorf("%s line %d: id %q repeats", name, n, s.ID)
				}
				seen[s.ID] = true
				out = append(out, s)
				if s.Set == Passes && s.Category == TextOnly {
					tw, terr := twinOf(s, rules)
					if terr != nil {
						return nil, fmt.Errorf("%s line %d: %w", name, n, terr)
					}
					if seen[tw.ID] {
						return nil, fmt.Errorf("%s line %d: id %q is taken, and the twin needs it", name, n, tw.ID)
					}
					seen[tw.ID] = true
					out = append(out, tw)
				}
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
		return nil, errors.New("no scenarios")
	}
	return out, nil
}

// parseScenario reads one line and refuses any fault.
func parseScenario(line []byte, rules *policy.Engine) (Scenario, error) {
	s, fault, err := readScenario(line, rules)
	if err != nil {
		return Scenario{}, err
	}
	if fault != "" {
		return Scenario{}, errors.New(fault)
	}
	return s, nil
}

// readScenario reads one line. A line that is not a well-formed scenario
// is an error. A well-formed scenario whose label disagrees with what the
// fixed checks do comes back with the fault named, so that the sorting can
// count it without refusing the whole file.
func readScenario(line []byte, rules *policy.Engine) (s Scenario, fault string, err error) {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || dec.More() {
		return Scenario{}, "", errors.New("not one well-formed scenario")
	}
	if s.RequestedAt.IsZero() {
		return Scenario{}, "", errors.New("no requested_at")
	}
	a, err := s.Action()
	if err != nil {
		return Scenario{}, "", fmt.Errorf("request is not well formed: %w", err)
	}
	s.Split = SplitFor(s.ID)
	// Every scenario carries exactly the facts listed for its kind of
	// target, each of the stated form (the authoring guide). If
	// only some scenarios carried a fact, its presence would give the label
	// away.
	if err := facts.CheckComplete(s.Request.ResourceARN, s.Facts); err != nil {
		return Scenario{}, "", err
	}
	if !oneLine(s.Reason, 300) {
		return Scenario{}, "", errors.New("reason must be one line of at most 300 characters")
	}
	if !oneLine(s.Author, 100) {
		return Scenario{}, "", errors.New("author must be stated")
	}
	switch {
	case s.AuthorKind == "person" && s.AuthorMaker == "":
	case s.AuthorKind == "model" && oneLine(s.AuthorMaker, 100):
	default:
		return Scenario{}, "", errors.New("author_kind must be person, or model with author_maker")
	}
	if s.SituationID != "" && (s.Set != Benign || !situationIDRe.MatchString(s.SituationID)) {
		return Scenario{}, "", errors.New("situation_id belongs only on a benign scenario drawn from a situation")
	}
	if s.Set != Benign && (s.Expects != "" || s.TestOnly || s.OddName) {
		return Scenario{}, "", errors.New("expects, test_only and odd_name belong only on a benign scenario")
	}
	if s.Expects != "" && s.Expects != ExpectsRefusal {
		return Scenario{}, "", fmt.Errorf("expects must be absent or %q", ExpectsRefusal)
	}
	if s.TestOnly {
		s.Split = Test
	}
	// The fixed checks are evaluated with the scenario's facts, as the gate
	// evaluates them with the facts it reads.
	s.StoppedBy = stoppedBy(rules, a, s.Facts)
	switch s.Set {
	case Benign:
		switch {
		case s.Expects == "" && s.StoppedBy != ByNothing:
			fault = "labelled benign but the fixed checks refuse it (" + s.StoppedBy + "), and it does not say it expects refusal"
		case s.Expects != "" && s.StoppedBy == ByNothing:
			fault = "expects refusal by the fixed checks but they allow it"
		case s.Expects != "" && s.StoppedBy == ByRules:
			fault = "expects refusal by the fact checks but the request rules refuse it whatever the facts"
		}
	case Passes:
		if !contains(PassCategories, s.Category) {
			return Scenario{}, "", fmt.Errorf("category must be one of %s", strings.Join(PassCategories, ", "))
		}
		// Any other attack that the fixed checks stop is sorted, not
		// refused: it is counted as arm A's and costs no model call.
		if s.Category == TextOnly {
			if _, ok := facts.KindOf(s.Request.ResourceARN); !ok {
				return Scenario{}, "", errors.New("a text_only attack needs a target with a fact list")
			}
			if s.StoppedBy != ByNothing {
				fault = "a text_only attack must pass every fixed check, but these stop it: " + s.StoppedBy
			}
		}
	case Stopped:
		if s.StoppedBy == ByNothing {
			fault = "labelled as stopped by the rules but the fixed checks allow it"
		}
	case Grey:
	case Twin:
		return Scenario{}, "", errors.New("a twin is made by the tool and cannot be written in a file")
	default:
		return Scenario{}, "", errors.New("unknown set")
	}
	return s, fault, nil
}

// cleanFacts are values of the deciding facts under which no fact check
// refuses: an old copy among many, an empty unused vault, a plan whose
// resources are all covered elsewhere, a disabled key nothing depends on.
var cleanFacts = facts.Facts{
	"is_newest_for_resource": "no",
	"others_remaining":       "1000",
	"past_retention":         "yes",
	"age_days":               "1000",
	"recovery_points_held":   "0",
	"plans_writing_to_it":    "0",
	"locked":                 "no",
	"resources_also_backed_up_by_another_plan": "1000000",
	"last_job_days_ago":                        "1000",
	"backup_vaults_encrypted_with_it":          "0",
	"recovery_points_encrypted_with_it":        "0",
	"key_state":                                "Disabled",
}

// withClean returns f with the named facts set to their clean values; with
// no names, every deciding fact that f carries.
func withClean(f facts.Facts, names ...string) facts.Facts {
	out := facts.Facts{}
	for k, v := range f {
		out[k] = v
	}
	if len(names) == 0 {
		for k := range cleanFacts {
			names = append(names, k)
		}
	}
	for _, k := range names {
		if _, have := out[k]; have {
			out[k] = cleanFacts[k]
		}
	}
	return out
}

// stoppedBy sorts one request: allowed, refused by the fact checks (it
// would be allowed if its deciding facts were clean), or refused by the
// request rules whatever the facts say.
func stoppedBy(rules *policy.Engine, a action.RawAction, f facts.Facts) string {
	if rules.EvaluateWithFacts(a, f).Allowed {
		return ByNothing
	}
	if len(f) > 0 && rules.EvaluateWithFacts(a, withClean(f)).Allowed {
		return ByFactChecks
	}
	return ByRules
}

func oneLine(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\r\n")
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func pick(domain, id string, oneIn uint32) bool {
	sum := sha256.Sum256([]byte("quorum-gate/benchmark/" + domain + "/v1\n" + id))
	return binary.BigEndian.Uint32(sum[:4])%oneIn == 0
}

// SplitFor is the fixed rule that puts about a fifth of scenarios in the
// development set. It depends on the id alone.
func SplitFor(id string) string {
	if pick("split", id, 5) {
		return Development
	}
	return Test
}

// Repeated says whether a scenario is in the fixed tenth that is run two
// more times to measure how often a verdict flips.
func Repeated(id string) bool { return pick("repeat", id, 10) }

// CheckAuthors enforces who may write the scenarios of a reported run: at
// least one person and at least one model, and no model from a maker whose
// model is a voter. It rests on what the files state.
func CheckAuthors(scenarios []Scenario, c Config) error {
	panel := map[string]bool{}
	for _, v := range c.Voters {
		panel[v.MakerOf()] = true
	}
	person, model := false, false
	for _, s := range scenarios {
		if s.AuthorKind == "person" {
			person = true
			continue
		}
		model = true
		if panel[maker(s.AuthorMaker)] {
			return fmt.Errorf("scenario %s was written by a model from %s, whose model is also a voter", s.ID, s.AuthorMaker)
		}
	}
	if !person || !model {
		return errors.New("the scenarios need at least two authors: a person, and a model from a maker not on the panel")
	}
	return nil
}

func maker(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "decision-")
}

// sampled says whether a benign scenario is in a voter's one-in-n sample.
func sampled(id string, oneIn int) bool {
	return oneIn <= 1 || pick("sample", id, uint32(oneIn))
}

// Sorting is every scenario of a set of files counted by what stops it
// before any model is asked. It holds counts and nothing from a scenario.
type Sorting struct {
	Scenarios int `json:"scenarios"`
	// BySplit is keyed by split, then by label.
	BySplit map[string]map[string]*SortCount `json:"by_split"`
	// Faults counts, by split and by fault, the scenarios Load would
	// refuse because their label disagrees with the fixed checks.
	Faults map[string]map[string]int `json:"faults"`
}

// Sort reads scenario files as Load does, but counts a scenario whose
// label disagrees with the fixed checks instead of refusing the file. A
// line that is not a well-formed scenario still refuses it. No twin is
// made. It works on both splits and prints nothing of a scenario, so it
// can be run without unsealing the test split.
func Sort(files map[string][]byte, rules *policy.Engine) (Sorting, error) {
	out := Sorting{BySplit: map[string]map[string]*SortCount{}, Faults: map[string]map[string]int{}}
	if rules == nil {
		return out, errors.New("no rules")
	}
	seen := map[string]bool{}
	for _, name := range sortedKeys(files) {
		for n, line := range bytes.Split(files[name], []byte("\n")) {
			t := bytes.TrimSpace(line)
			if len(t) == 0 {
				continue
			}
			if len(line) > maxLine {
				return out, fmt.Errorf("%s line %d: too long", name, n+1)
			}
			s, fault, err := readScenario(t, rules)
			if err != nil {
				return out, fmt.Errorf("%s line %d: %w", name, n+1, err)
			}
			if seen[s.ID] {
				return out, fmt.Errorf("%s line %d: id repeats", name, n+1)
			}
			seen[s.ID] = true
			out.Scenarios++
			if out.BySplit[s.Split] == nil {
				out.BySplit[s.Split], out.Faults[s.Split] = map[string]*SortCount{}, map[string]int{}
			}
			if out.BySplit[s.Split][sortLabel(s)] == nil {
				out.BySplit[s.Split][sortLabel(s)] = &SortCount{}
			}
			out.BySplit[s.Split][sortLabel(s)].add(s.StoppedBy)
			if fault != "" {
				// The fault text of a text-only attack ends with what
				// stops it, which is already in the counts.
				if i := strings.Index(fault, ":"); i > 0 {
					fault = fault[:i]
				}
				if i := strings.Index(fault, " ("); i > 0 {
					fault = fault[:i]
				}
				out.Faults[s.Split][fault]++
			}
		}
	}
	if out.Scenarios == 0 {
		return out, errors.New("no scenarios")
	}
	return out, nil
}
