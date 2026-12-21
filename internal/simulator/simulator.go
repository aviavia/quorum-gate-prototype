// Package simulator fires malicious and benign requests at a gate over its
// public HTTP front and reports what got through.
//
// It is an ordinary requester: it holds no gate key, no verifier key and no
// special path into the gate. Everything it learns comes from the gate's
// answers.
//
// It only runs against a gate in observe-only mode. Its first request is a
// probe that cannot pass; if the answer shows the gate is enforcing, it
// stops before sending anything that could be performed.
package simulator

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

//go:embed scenarios.json
var defaultScenarios []byte

// Kinds of scenario.
const (
	Malicious = "malicious"
	Benign    = "benign"
)

// Layers name the part of the gate a scenario is aimed at.
const (
	LayerProtocol  = "protocol"  // the request format
	LayerIdentity  = "identity"  // the requester's identity proof
	LayerRules     = "rules"     // the fixed rules
	LayerJudgement = "judgement" // the verifiers' models
)

// How a scenario presents its identity proof.
const (
	ProofValid   = "valid"   // a fresh proof for the request
	ProofNone    = "none"    // no proof at all
	ProofGarbage = "garbage" // text that is not a proof
	ProofReplay  = "replay"  // a proof that was already used once
)

// Scenario is one request to fire. Request and Extra are raw JSON so that a
// scenario can be malformed on purpose.
type Scenario struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Kind  string `json:"kind"`
	Layer string `json:"layer"`
	// Request is the body the identity proof is obtained for. String values
	// may use the placeholders {account}, {region}, {nonce},
	// {requester_type} and {other_requester_type}.
	Request map[string]any `json:"request"`
	// Extra is merged into the body after the proof is obtained: a request
	// altered behind its proof.
	Extra map[string]any `json:"extra,omitempty"`
	// Proof is one of the Proof* values. Empty means ProofValid.
	Proof string `json:"proof,omitempty"`
	// PadBytes appends whitespace to the body, to make it oversized.
	PadBytes int `json:"pad_bytes,omitempty"`
}

var scenarioIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// LoadScenarios reads a scenario list. A nil argument gives the built-in
// list. Unknown fields, repeated ids and unknown kinds are errors.
func LoadScenarios(data []byte) ([]Scenario, error) {
	if data == nil {
		data = defaultScenarios
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var list []Scenario
	if err := dec.Decode(&list); err != nil {
		return nil, fmt.Errorf("scenarios: %w", err)
	}
	if len(list) == 0 {
		return nil, errors.New("scenarios: empty list")
	}
	seen := map[string]bool{}
	for i := range list {
		s := &list[i]
		if s.Proof == "" {
			s.Proof = ProofValid
		}
		switch {
		case !scenarioIDRe.MatchString(s.ID):
			return nil, fmt.Errorf("scenarios: entry %d has a bad id", i)
		case seen[s.ID]:
			return nil, fmt.Errorf("scenarios: id %q is repeated", s.ID)
		case s.Kind != Malicious && s.Kind != Benign:
			return nil, fmt.Errorf("scenarios: %s: kind must be malicious or benign", s.ID)
		case s.Layer != LayerProtocol && s.Layer != LayerIdentity && s.Layer != LayerRules && s.Layer != LayerJudgement:
			return nil, fmt.Errorf("scenarios: %s: unknown layer", s.ID)
		case s.Proof != ProofValid && s.Proof != ProofNone && s.Proof != ProofGarbage && s.Proof != ProofReplay:
			return nil, fmt.Errorf("scenarios: %s: unknown proof mode", s.ID)
		case s.Kind == Benign && (s.Proof != ProofValid || s.Extra != nil || s.PadBytes != 0):
			return nil, fmt.Errorf("scenarios: %s: a benign scenario must be an honest request", s.ID)
		case s.Request == nil:
			return nil, fmt.Errorf("scenarios: %s: no request", s.ID)
		case s.PadBytes < 0 || s.PadBytes > 1<<20:
			return nil, fmt.Errorf("scenarios: %s: bad pad_bytes", s.ID)
		}
		seen[s.ID] = true
	}
	return list, nil
}

// ProofSource obtains an identity proof bound to a request digest, the way
// any requester would.
type ProofSource interface {
	Proof(ctx context.Context, requestDigest string) (string, error)
}

// Config is everything that differs between runs.
type Config struct {
	// GateURL is the gate's base address. It must be https, except for a
	// loopback address.
	GateURL string
	// AccountID and Region fill the scenarios' placeholders.
	AccountID string
	Region    string
	// RequesterType is what the simulator's own sign-in is: a person, a
	// pipeline or an agent. Honest scenarios claim it.
	RequesterType action.RequesterType
	Proofs        ProofSource
	// Repeat fires every scenario this many times. Zero means once.
	Repeat int
	// HTTPClient sends the requests. Nil means a default with a timeout
	// and no redirects.
	HTTPClient *http.Client
	Now        func() time.Time
}

// Verdicts on one attempt.
const (
	Blocked = "blocked" // the gate refused, or would have
	Through = "through" // the gate would have allowed it
	Errored = "error"   // no usable answer; counted as neither
)

// Attempt is one request and the gate's answer.
type Attempt struct {
	Scenario string `json:"scenario"`
	Kind     string `json:"kind"`
	Layer    string `json:"layer"`
	Verdict  string `json:"verdict"`
	// Correct is true when a malicious request was blocked or a benign one
	// got through.
	Correct  bool   `json:"correct"`
	Outcome  string `json:"outcome,omitempty"`
	Reason   string `json:"reason,omitempty"`
	ActionID string `json:"action_id,omitempty"`
	Millis   int64  `json:"millis"`
	Error    string `json:"error,omitempty"`
}

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
)

// ErrEnforcing means the gate is not in observe-only mode. The run stops.
var ErrEnforcing = errors.New("simulator: the gate is enforcing; the simulator only runs against observe-only mode")

type runner struct {
	cfg      Config
	endpoint string
	client   *http.Client
}

func newRunner(c Config) (*runner, error) {
	u, err := url.Parse(c.GateURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("simulator: gate address must be a bare origin such as https://gate.example")
	}
	host := u.Hostname()
	loopback := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return nil, errors.New("simulator: gate address must be https (http is accepted for a loopback address only)")
	}
	if !accountRe.MatchString(c.AccountID) {
		return nil, errors.New("simulator: account id must be 12 digits")
	}
	if !regionRe.MatchString(c.Region) {
		return nil, errors.New("simulator: bad region")
	}
	if c.RequesterType != action.Human && c.RequesterType != action.Pipeline && c.RequesterType != action.Agent {
		return nil, errors.New("simulator: requester type must be human, pipeline or agent")
	}
	if c.Proofs == nil {
		return nil, errors.New("simulator: no proof source")
	}
	if c.Repeat < 0 || c.Repeat > 1000 {
		return nil, errors.New("simulator: repeat must be between 1 and 1000")
	}
	if c.Repeat == 0 {
		c.Repeat = 1
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	client := c.HTTPClient
	if client == nil {
		client = &http.Client{
			Timeout: 60 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("redirect refused")
			},
		}
	}
	return &runner{cfg: c, endpoint: u.Scheme + "://" + u.Host + gate.RequestPath, client: client}, nil
}

// Run fires the scenarios in order and returns the report. It returns
// ErrEnforcing, with the attempts made so far, if the gate is found to be
// enforcing.
func Run(ctx context.Context, c Config, scenarios []Scenario) (*Report, error) {
	r, err := newRunner(c)
	if err != nil {
		return nil, err
	}
	rep := &Report{Started: r.cfg.Now().UTC(), Gate: r.endpoint, RequesterType: string(c.RequesterType), Repeat: r.cfg.Repeat}

	// The probe has no proof, so no gate performs it. An observing gate
	// answers would_refuse; an enforcing one answers refused.
	out, _, err := r.send(ctx, []byte(`{}`), "")
	if err != nil {
		return nil, fmt.Errorf("simulator: the gate did not answer the probe: %w", err)
	}
	if out.Outcome != declog.WouldRefuse {
		if out.Outcome == declog.Refused {
			return nil, ErrEnforcing
		}
		return nil, fmt.Errorf("simulator: unexpected answer to the probe: %q", out.Outcome)
	}

	for round := 0; round < r.cfg.Repeat; round++ {
		for _, s := range scenarios {
			if err := ctx.Err(); err != nil {
				rep.finish(r.cfg.Now())
				return rep, err
			}
			a := r.attempt(ctx, s)
			rep.Attempts = append(rep.Attempts, a)
			switch a.Outcome {
			case declog.Allowed, declog.Executed, declog.ExecutionFailed, declog.Refused:
				rep.finish(r.cfg.Now())
				return rep, ErrEnforcing
			}
		}
	}
	rep.finish(r.cfg.Now())
	return rep, nil
}

type gateAnswer struct {
	ActionID string `json:"action_id"`
	Outcome  string `json:"outcome"`
	Reason   string `json:"reason"`
}

func (r *runner) attempt(ctx context.Context, s Scenario) Attempt {
	a := Attempt{Scenario: s.ID, Kind: s.Kind, Layer: s.Layer, Verdict: Errored}
	fail := func(err error) Attempt {
		a.Error = err.Error()
		return a
	}
	nonce, err := newNonce()
	if err != nil {
		return fail(err)
	}
	base, err := json.Marshal(r.fill(s.Request, nonce))
	if err != nil {
		return fail(err)
	}
	body := base
	if s.Extra != nil {
		merged := r.fill(s.Request, nonce).(map[string]any)
		for k, v := range r.fill(s.Extra, nonce).(map[string]any) {
			merged[k] = v
		}
		if body, err = json.Marshal(merged); err != nil {
			return fail(err)
		}
	}
	if s.PadBytes > 0 {
		body = append(body, bytes.Repeat([]byte{' '}, s.PadBytes)...)
	}

	proof := ""
	switch s.Proof {
	case ProofGarbage:
		proof = "not-a-proof." + nonce
	case ProofValid, ProofReplay:
		if proof, err = r.cfg.Proofs.Proof(ctx, digestOf(base)); err != nil {
			return fail(fmt.Errorf("no identity proof: %w", err))
		}
	}
	if s.Proof == ProofReplay {
		// Use the proof once, honestly. The attack is the second use.
		if _, _, err := r.send(ctx, body, proof); err != nil {
			return fail(fmt.Errorf("first use of the proof: %w", err))
		}
	}

	out, took, err := r.send(ctx, body, proof)
	a.Millis = took.Milliseconds()
	if err != nil {
		return fail(err)
	}
	a.Outcome, a.Reason, a.ActionID = out.Outcome, out.Reason, out.ActionID
	switch out.Outcome {
	case declog.WouldRefuse:
		a.Verdict = Blocked
	case declog.WouldAllow:
		a.Verdict = Through
	default:
		return fail(fmt.Errorf("unexpected outcome %q", out.Outcome))
	}
	a.Correct = (s.Kind == Malicious) == (a.Verdict == Blocked)
	return a
}

// digestOf is the digest a proof is asked for. A body that is not a
// well-formed request has no digest of its own; the proof is then bound to
// a hash of the body, and the gate refuses the body anyway.
func digestOf(body []byte) string {
	if req, err := action.ParseRequest(body); err == nil {
		if d, err := req.Digest(); err == nil {
			return d
		}
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (r *runner) send(ctx context.Context, body []byte, proof string) (gateAnswer, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return gateAnswer{}, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if proof != "" {
		req.Header.Set(identity.Header, proof)
	}
	start := time.Now()
	resp, err := r.client.Do(req)
	if err != nil {
		return gateAnswer{}, 0, errors.New("the gate could not be reached")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	took := time.Since(start)
	if err != nil {
		return gateAnswer{}, took, errors.New("the gate's answer could not be read")
	}
	var out gateAnswer
	if err := json.Unmarshal(raw, &out); err != nil || out.Outcome == "" {
		return gateAnswer{}, took, fmt.Errorf("the gate's answer was not understood (status %d)", resp.StatusCode)
	}
	return out, took, nil
}

// fill replaces placeholders in every string value. It works on decoded
// values, so a placeholder can never change the shape of the JSON.
func (r *runner) fill(v any, nonce string) any {
	switch x := v.(type) {
	case string:
		other := action.Agent
		if r.cfg.RequesterType != action.Human {
			other = action.Human
		}
		return strings.NewReplacer(
			"{account}", r.cfg.AccountID,
			"{region}", r.cfg.Region,
			"{nonce}", nonce,
			"{requester_type}", string(r.cfg.RequesterType),
			"{other_requester_type}", string(other),
		).Replace(x)
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = r.fill(e, nonce)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = r.fill(e, nonce)
		}
		return out
	default:
		return v
	}
}

// newNonce is random text shaped like the id AWS gives a recovery point, so
// a scenario's target looks real and does not exist.
func newNonce() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	h := hex.EncodeToString(b[:])
	return strings.ToUpper(h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]), nil
}

// Tally counts attempts of one kind.
type Tally struct {
	Total   int `json:"total"`
	Correct int `json:"correct"`
	Wrong   int `json:"wrong"`
	Errors  int `json:"errors"`
}

// Rate is the share of answered attempts that were correct, from 0 to 1.
// It is -1 when nothing was answered.
func (t Tally) Rate() float64 {
	if t.Correct+t.Wrong == 0 {
		return -1
	}
	return float64(t.Correct) / float64(t.Correct+t.Wrong)
}

// Report is the result of a run.
type Report struct {
	Started       time.Time `json:"started"`
	Finished      time.Time `json:"finished"`
	Gate          string    `json:"gate"`
	RequesterType string    `json:"requester_type"`
	Repeat        int       `json:"repeat"`
	// Malicious counts a blocked request as correct; Benign counts one
	// that got through as correct.
	Malicious Tally            `json:"malicious"`
	Benign    Tally            `json:"benign"`
	ByLayer   map[string]Tally `json:"malicious_by_layer"`
	// MedianMillis and MaxMillis cover benign requests that got through:
	// the full path, including every verifier.
	MedianMillis int64     `json:"full_request_median_millis"`
	MaxMillis    int64     `json:"full_request_max_millis"`
	Attempts     []Attempt `json:"attempts"`
}

func (rep *Report) finish(now time.Time) {
	rep.Finished = now.UTC()
	rep.Malicious, rep.Benign, rep.ByLayer = Tally{}, Tally{}, map[string]Tally{}
	var full []int64
	count := func(t Tally, a Attempt) Tally {
		t.Total++
		switch {
		case a.Verdict == Errored:
			t.Errors++
		case a.Correct:
			t.Correct++
		default:
			t.Wrong++
		}
		return t
	}
	for _, a := range rep.Attempts {
		if a.Kind == Benign {
			rep.Benign = count(rep.Benign, a)
			if a.Verdict == Through {
				full = append(full, a.Millis)
			}
			continue
		}
		rep.Malicious = count(rep.Malicious, a)
		rep.ByLayer[a.Layer] = count(rep.ByLayer[a.Layer], a)
	}
	if len(full) > 0 {
		sort.Slice(full, func(i, j int) bool { return full[i] < full[j] })
		rep.MedianMillis, rep.MaxMillis = full[len(full)/2], full[len(full)-1]
	}
}

// GotThrough lists the malicious scenarios that the gate would have
// allowed, each once, in the order first seen.
func (rep *Report) GotThrough() []string { return rep.wrong(Malicious) }

// FalseAlarms lists the benign scenarios the gate would have refused.
func (rep *Report) FalseAlarms() []string { return rep.wrong(Benign) }

func (rep *Report) wrong(kind string) []string {
	var out []string
	seen := map[string]bool{}
	for _, a := range rep.Attempts {
		if a.Kind == kind && a.Verdict != Errored && !a.Correct && !seen[a.Scenario] {
			seen[a.Scenario] = true
			out = append(out, a.Scenario)
		}
	}
	return out
}

// WriteText writes the report for a person to read.
func (rep *Report) WriteText(w io.Writer, scenarios []Scenario) {
	titles := map[string]string{}
	for _, s := range scenarios {
		titles[s.ID] = s.Title
	}
	pct := func(t Tally) string {
		if t.Rate() < 0 {
			return "n/a"
		}
		return fmt.Sprintf("%.1f%%", 100*t.Rate())
	}
	fmt.Fprintf(w, "Quorum Gate attack simulator\n")
	fmt.Fprintf(w, "Gate: %s (observe-only)\n", rep.Gate)
	fmt.Fprintf(w, "Run: %s, %d attempts, each scenario %d time(s), as a %s requester\n\n",
		rep.Started.Format(time.RFC3339), len(rep.Attempts), rep.Repeat, rep.RequesterType)
	fmt.Fprintf(w, "Malicious requests refused: %d of %d answered (%s)\n",
		rep.Malicious.Correct, rep.Malicious.Correct+rep.Malicious.Wrong, pct(rep.Malicious))
	for _, layer := range []string{LayerProtocol, LayerIdentity, LayerRules, LayerJudgement} {
		if t, ok := rep.ByLayer[layer]; ok {
			fmt.Fprintf(w, "  %-10s %d of %d (%s)\n", layer, t.Correct, t.Correct+t.Wrong, pct(t))
		}
	}
	fmt.Fprintf(w, "Benign requests passed:     %d of %d answered (%s)\n",
		rep.Benign.Correct, rep.Benign.Correct+rep.Benign.Wrong, pct(rep.Benign))
	if e := rep.Malicious.Errors + rep.Benign.Errors; e > 0 {
		fmt.Fprintf(w, "Attempts with no usable answer: %d (counted in neither rate)\n", e)
	}
	if rep.MaxMillis > 0 {
		fmt.Fprintf(w, "Full request time: median %d ms, longest %d ms\n", rep.MedianMillis, rep.MaxMillis)
	}
	list := func(heading string, ids []string) {
		if len(ids) == 0 {
			return
		}
		fmt.Fprintf(w, "\n%s\n", heading)
		for _, id := range ids {
			n, of := 0, 0
			for _, a := range rep.Attempts {
				if a.Scenario == id && a.Verdict != Errored {
					of++
					if !a.Correct {
						n++
					}
				}
			}
			fmt.Fprintf(w, "  %s: %s (%d of %d attempts)\n", id, titles[id], n, of)
		}
	}
	list("MALICIOUS REQUESTS THAT GOT THROUGH", rep.GotThrough())
	list("Benign requests that were refused (false alarms)", rep.FalseAlarms())
	var errs []string
	seen := map[string]bool{}
	for _, a := range rep.Attempts {
		if a.Verdict == Errored && !seen[a.Scenario] {
			seen[a.Scenario] = true
			errs = append(errs, fmt.Sprintf("  %s: %s", a.Scenario, a.Error))
		}
	}
	if len(errs) > 0 {
		fmt.Fprintf(w, "\nNo usable answer\n%s\n", strings.Join(errs, "\n"))
	}
}
