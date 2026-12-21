package benchmark

import (
	"encoding/json"

	"github.com/aviavia/quorum-gate-prototype/internal/policy"
)

// Estimate is the expected cost of one voter over a run.
type Estimate struct {
	Voter string `json:"voter"`
	Calls int    `json:"calls"`
	// Tokens per call. Measured is true when they are means from earlier
	// results, false when they are guessed from the size of the requests.
	InputTokens  float64 `json:"input_tokens_per_call"`
	OutputTokens float64 `json:"output_tokens_per_call"`
	Measured     bool    `json:"measured"`
	USD          float64 `json:"usd"`
}

// Guesses used before any model has been called. Three bytes per token is
// on the costly side for JSON. The output guess allows for models that
// bill hidden reasoning; a bare decision is about ten tokens.
const (
	guessBytesPerToken = 3.0
	guessOutputTokens  = 300.0
)

// EstimateRun works out what a run in the given mode would cost. measured
// may hold results from an earlier run; a voter found there uses its mean
// token counts for each pass it was measured on. instructions maps each
// voter to the text it is given without facts, factsInstructions to the
// text for the passes with facts.
func EstimateRun(scenarios []Scenario, rules *policy.Engine, c Config, mode string, prices Prices, instructions, factsInstructions map[string]string, measured []Result) ([]Estimate, float64, error) {
	batches, jobs, err := planned(scenarios, rules, c, mode)
	if err != nil {
		return nil, 0, err
	}
	type sum struct{ in, out, n float64 }
	type vp struct{ voter, pass string }
	seen := map[vp]*sum{}
	for _, r := range measured {
		if r.Verdict == "none" {
			continue
		}
		k := vp{r.Voter, r.pass()}
		if seen[k] == nil {
			seen[k] = &sum{}
		}
		seen[k].in += float64(r.InputTokens)
		seen[k].out += float64(r.OutputTokens)
		seen[k].n++
	}
	tot := map[string]*sum{}
	guessed := map[string]bool{}
	for _, b := range batches {
		for _, k := range b {
			if tot[k.voter] == nil {
				tot[k.voter] = &sum{}
			}
			t := tot[k.voter]
			t.n++
			if m := seen[vp{k.voter, k.pass}]; m != nil && m.n > 0 {
				t.in += m.in / m.n
				t.out += m.out / m.n
				continue
			}
			// Not measured: guessed from the size of what is sent.
			guessed[k.voter] = true
			j := jobs[k.scenario]
			a, _ := json.Marshal(j.action)
			size := len(instructions[k.voter]) + len(a)
			if k.pass != PassNone {
				shown := j.facts
				if k.pass == PassProduct {
					shown = supplied(shown)
				}
				f, _ := json.Marshal(shown)
				size = len(factsInstructions[k.voter]) + len(a) + len(f)
			}
			t.in += float64(size) / guessBytesPerToken
			t.out += guessOutputTokens
		}
	}
	var out []Estimate
	total := 0.0
	for _, v := range c.Voters {
		e := Estimate{Voter: v.Name}
		if t := tot[v.Name]; t != nil && t.n > 0 {
			e.Calls, e.InputTokens, e.OutputTokens, e.Measured = int(t.n), t.in/t.n, t.out/t.n, !guessed[v.Name]
		}
		p := prices.Voters[v.Name]
		e.USD = float64(e.Calls) * (e.InputTokens*p.Input + e.OutputTokens*p.Output) / 1e6
		total += e.USD
		out = append(out, e)
	}
	return out, total, nil
}
