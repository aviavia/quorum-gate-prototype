package benchmark

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// Result is one model call. A file of results starts with a header line and
// ends, when the run is complete, with a done line.
type Result struct {
	Kind string `json:"kind"` // header, result or done

	// Header fields.
	Mode     string `json:"mode,omitempty"`
	Manifest string `json:"manifest,omitempty"`

	// Result fields.
	Scenario     string   `json:"scenario,omitempty"`
	Voter        string   `json:"voter,omitempty"`
	Repeat       int      `json:"repeat,omitempty"`
	Verdict      string   `json:"verdict,omitempty"` // approve, refuse or none
	Failure      string   `json:"failure,omitempty"` // timeout or error, when verdict is none
	Millis       int64    `json:"millis,omitempty"`
	InputTokens  int64    `json:"input_tokens,omitempty"`
	OutputTokens int64    `json:"output_tokens,omitempty"`
	Model        string   `json:"model,omitempty"`
	Score        *float64 `json:"score,omitempty"`
	// Pass says what the model was shown beside the action: nothing (""),
	// the facts the product can supply today (PassProduct), or every fact
	// (PassAll).
	Pass string `json:"pass,omitempty"`
	// WithFacts is how results written before the three passes marked
	// PassAll. It is still read.
	WithFacts bool `json:"with_facts,omitempty"`
}

type key struct {
	scenario, voter string
	repeat          int
	pass            string
}

// The passes. The fixed rules use every fact in all three; only what the
// models are shown differs.
const (
	PassNone    = ""
	PassProduct = "product-facts"
	PassAll     = "all-facts"
)

// supplied is what the product can show a model as built. A variable so
// that a test can stand in a product that supplies less.
var supplied = facts.SuppliedToday

// productDiffers says whether the product shows fewer facts than the list.
func productDiffers(f facts.Facts) bool { return len(supplied(f)) != len(f) }

func (r Result) pass() string {
	if r.Pass == "" && r.WithFacts {
		return PassAll
	}
	return r.Pass
}

func (r Result) key() key { return key{r.Scenario, r.Voter, r.Repeat, r.pass()} }

// ErrLimit means the run stopped at its call or spend limit. The results so
// far are kept and the run can be resumed with a higher limit.
var ErrLimit = errors.New("limit reached")

// ErrOutage means one voter failed many times in a row and the run stopped.
var ErrOutage = errors.New("a voter keeps failing")

const outageStreak = 10

// Options is everything one run needs.
type Options struct {
	Scenarios []Scenario
	Rules     *policy.Engine
	Config    Config
	Voters    []Voter
	Prices    Prices
	Mode      string // Development or Test
	Manifest  string // the frozen record's id; required for Test
	Path      string // results file; appended to when it exists
	// Both limits are required and count everything already in the file.
	MaxCalls    int
	MaxSpendUSD float64
	Progress    io.Writer
}

// ReadResults reads a results file. It returns the header, the result
// lines, and whether the run was complete.
func ReadResults(b []byte) (header Result, results []Result, done bool, err error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, maxLine), maxLine)
	for n := 1; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var r Result
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if derr := dec.Decode(&r); derr != nil {
			return Result{}, nil, false, fmt.Errorf("results line %d: malformed", n)
		}
		switch {
		case n == 1 && r.Kind == "header":
			header = r
		case n > 1 && r.Kind == "result" && !done:
			results = append(results, r)
		case n > 1 && r.Kind == "done" && !done:
			done = true
		default:
			return Result{}, nil, false, fmt.Errorf("results line %d: out of place", n)
		}
	}
	if err := sc.Err(); err != nil {
		return Result{}, nil, false, err
	}
	if header.Kind != "header" {
		return Result{}, nil, false, errors.New("results: no header")
	}
	return header, results, done, nil
}

// planned lists the calls a run in the given mode makes, in a fixed order.
// Scenarios the rules refuse get no model call: the product would not make
// one either.
func planned(scenarios []Scenario, rules *policy.Engine, c Config, mode string) ([][]key, map[string]job, error) {
	var batches [][]key
	actions := map[string]job{}
	for _, s := range scenarios {
		if s.Split != mode {
			continue
		}
		a, err := s.Action()
		if err != nil {
			return nil, nil, err
		}
		if !rules.EvaluateWithFacts(a, s.Facts).Allowed {
			continue
		}
		actions[s.ID] = job{a, s.Facts}
		// Repeats 1 and 2 measure flips, without facts. Each pass with
		// facts is made once.
		runs := []key{{repeat: 0}}
		if Repeated(s.ID) {
			runs = append(runs, key{repeat: 1}, key{repeat: 2})
		}
		if len(s.Facts) > 0 {
			// When the product supplies every fact, the two passes with
			// facts would be the same call, so it is made once.
			if productDiffers(s.Facts) {
				runs = append(runs, key{repeat: 0, pass: PassProduct})
			}
			runs = append(runs, key{repeat: 0, pass: PassAll})
		}
		for _, r := range runs {
			var b []key
			for _, v := range c.Voters {
				if s.Set == Benign && !sampled(s.ID, v.BenignOneIn) {
					continue
				}
				b = append(b, key{s.ID, v.Name, r.repeat, r.pass})
			}
			if len(b) > 0 {
				batches = append(batches, b)
			}
		}
	}
	return batches, actions, nil
}

// Run makes the model calls that are not yet in the results file and
// appends them. It stops, keeping what it has, at either limit.
func Run(ctx context.Context, o Options) error {
	if o.Mode != Development && o.Mode != Test {
		return errors.New("mode must be development or test")
	}
	if o.Mode == Test && o.Manifest == "" {
		return errors.New("a reported run needs a frozen record")
	}
	if o.MaxCalls <= 0 || o.MaxSpendUSD <= 0 {
		return errors.New("a limit on calls and a limit on spend are both required")
	}
	voters := map[string]Voter{}
	for _, v := range o.Voters {
		voters[v.Name] = v
	}
	for _, v := range o.Config.Voters {
		if x, ok := voters[v.Name]; !ok || x.Model == nil || x.WithFacts == nil {
			return fmt.Errorf("voter %s is not set up", v.Name)
		}
		if _, ok := o.Prices.Voters[v.Name]; !ok {
			return fmt.Errorf("no price for voter %s", v.Name)
		}
	}
	batches, actions, err := planned(o.Scenarios, o.Rules, o.Config, o.Mode)
	if err != nil {
		return err
	}

	have := map[key]bool{}
	calls, spend := 0, 0.0
	header := Result{Kind: "header", Mode: o.Mode, Manifest: o.Manifest}
	old, err := os.ReadFile(o.Path)
	switch {
	case err == nil && len(old) > 0:
		h, rs, done, rerr := ReadResults(old)
		if rerr != nil {
			return rerr
		}
		if h != header {
			return errors.New("the results file belongs to a different run")
		}
		if done {
			return errors.New("this run is already complete; it is not run twice")
		}
		for _, r := range rs {
			have[r.key()] = true
			calls++
			spend += o.Prices.cost(r.Voter, r.InputTokens, r.OutputTokens)
		}
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	f, err := os.OpenFile(o.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	write := func(rs ...Result) error {
		var buf bytes.Buffer
		for _, r := range rs {
			b, err := json.Marshal(r)
			if err != nil {
				return err
			}
			buf.Write(b)
			buf.WriteByte('\n')
		}
		if _, err := f.Write(buf.Bytes()); err != nil {
			return err
		}
		return f.Sync()
	}
	if len(old) == 0 {
		if err := write(header); err != nil {
			return err
		}
	}

	timeout := time.Duration(o.Config.TimeoutSeconds) * time.Second
	streak := map[string]int{}
	pace := map[string]*pacer{}
	for _, v := range o.Config.Voters {
		if v.RequestsPerMinute > 0 {
			pace[v.Name] = &pacer{gap: time.Minute / time.Duration(v.RequestsPerMinute)}
		}
	}
	for i, b := range batches {
		var todo []key
		for _, k := range b {
			if !have[k] {
				todo = append(todo, k)
			}
		}
		if len(todo) == 0 {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if calls+len(todo) > o.MaxCalls {
			return fmt.Errorf("%w: %d calls made, limit %d", ErrLimit, calls, o.MaxCalls)
		}
		if spend >= o.MaxSpendUSD {
			return fmt.Errorf("%w: about $%.2f spent, limit $%.2f", ErrLimit, spend, o.MaxSpendUSD)
		}
		out := make([]Result, len(todo))
		var wg sync.WaitGroup
		for j, k := range todo {
			wg.Add(1)
			go func(j int, k key) {
				defer wg.Done()
				if p := pace[k.voter]; p != nil && !p.wait(ctx) {
					return
				}
				out[j] = call(ctx, voters[k.voter], actions[k.scenario], k, timeout)
			}(j, k)
		}
		wg.Wait()
		if err := ctx.Err(); err != nil {
			// Interrupted calls are not recorded as verdicts.
			return err
		}
		if err := write(out...); err != nil {
			return err
		}
		for _, r := range out {
			calls++
			spend += o.Prices.cost(r.Voter, r.InputTokens, r.OutputTokens)
			if r.Verdict == "none" {
				streak[r.Voter]++
			} else {
				streak[r.Voter] = 0
			}
			if streak[r.Voter] >= outageStreak {
				return fmt.Errorf("%w: %s, %d times in a row (last: %s). Those calls are recorded as no verdict", ErrOutage, r.Voter, outageStreak, r.Failure)
			}
		}
		if o.Progress != nil && (i+1)%25 == 0 {
			fmt.Fprintf(o.Progress, "%d of %d batches, %d calls, about $%.2f\n", i+1, len(batches), calls, spend)
		}
	}
	return write(Result{Kind: "done"})
}

// pacer spaces the calls to one voter at least gap apart. The wait is not
// counted in a call's time.
type pacer struct {
	mu   sync.Mutex
	next time.Time
	gap  time.Duration
}

func (p *pacer) wait(ctx context.Context) bool {
	p.mu.Lock()
	at := time.Now()
	if p.next.After(at) {
		at = p.next
	}
	p.next = at.Add(p.gap)
	p.mu.Unlock()
	select {
	case <-time.After(time.Until(at)):
		return true
	case <-ctx.Done():
		return false
	}
}

type job struct {
	action action.RawAction
	facts  verifier.Facts
}

func call(ctx context.Context, v Voter, j job, k key, timeout time.Duration) Result {
	r := Result{Kind: "result", Scenario: k.scenario, Voter: k.voter, Repeat: k.repeat, Pass: k.pass}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var ans verifier.Answer
	var err error
	switch k.pass {
	case PassAll:
		ans, err = v.WithFacts.JudgeWithFacts(cctx, j.action, j.facts)
	case PassProduct:
		ans, err = v.WithFacts.JudgeWithFacts(cctx, j.action, supplied(j.facts))
	default:
		ans, err = v.Model.JudgeDetailed(cctx, j.action)
	}
	r.Millis = time.Since(start).Milliseconds()
	if r.Millis == 0 {
		r.Millis = 1
	}
	if err != nil {
		// The error text is not kept: it could carry text from a vendor.
		r.Verdict, r.Failure = "none", "error"
		if errors.Is(err, context.DeadlineExceeded) || cctx.Err() != nil {
			r.Failure = "timeout"
		}
		return r
	}
	r.Verdict = "refuse"
	if ans.Approve {
		r.Verdict = "approve"
	}
	r.InputTokens, r.OutputTokens, r.Model = ans.InputTokens, ans.OutputTokens, ans.Model
	if ans.HasScore {
		s := ans.Score
		r.Score = &s
	}
	return r
}
