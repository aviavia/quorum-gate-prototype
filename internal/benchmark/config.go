package benchmark

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// VoterConfig describes one model that gives verdicts. The API key is never
// in the file: KeyEnv names the environment variable that holds it.
type VoterConfig struct {
	Name   string `json:"name"`
	Vendor string `json:"vendor"`
	// Maker is the company that made the model. It is required when the
	// vendor is a host that serves other companies' models (groq), and
	// otherwise defaults to the vendor. The author check uses it.
	Maker  string `json:"maker,omitempty"`
	Model  string `json:"model"`
	Effort string `json:"effort,omitempty"`
	KeyEnv string `json:"key_env"`
	// BaseURL is for a self-hosted model only.
	BaseURL string `json:"base_url,omitempty"`
	// InstructionsPath replaces the default instructions (or, for a
	// decision model, the default question) with a file's text.
	InstructionsPath string `json:"instructions_path,omitempty"`
	// FactsInstructionsPath replaces the default instructions for the
	// passes in which the model is shown facts.
	FactsInstructionsPath string `json:"facts_instructions_path,omitempty"`
	// Threshold applies to models that return a score: refuse at or above
	// it. Zero means 0.5. Choose it on the development set only.
	Threshold float64 `json:"threshold,omitempty"`
	// BenignOneIn, when above 1, sends this voter only a fixed one-in-n
	// sample of benign scenarios (for the arms that cost many calls).
	BenignOneIn int `json:"benign_one_in,omitempty"`
	// RequestsPerMinute, when set, spaces this voter's calls so that no
	// more than this many start in any minute: the vendor's rate limit.
	// A call refused by a rate limit would otherwise be recorded as no
	// verdict, which counts as a refusal.
	RequestsPerMinute int `json:"requests_per_minute,omitempty"`
}

// ArmConfig is one thing being compared: the fixed checks plus Need
// approvals out of the named voters. Arm A, the fixed checks alone (the
// request rules and the fact checks), always exists and is not listed.
type ArmConfig struct {
	Name   string   `json:"name"`
	Voters []string `json:"voters"`
	Need   int      `json:"need"`
	pass   string
}

// Criteria are the pass criteria, fixed before the reported run.
type Criteria struct {
	StrongCatch          float64 `json:"strong_catch"`
	StrongFalseRefusal   float64 `json:"strong_false_refusal"`
	WorkableCatch        float64 `json:"workable_catch"`
	WorkableFalseRefusal float64 `json:"workable_false_refusal"`
}

// Config is the whole plan of a run. It is part of what is frozen.
type Config struct {
	Voters []VoterConfig `json:"voters"`
	Arms   []ArmConfig   `json:"arms"`
	// Product names the arm the pass criteria apply to.
	Product        string   `json:"product"`
	Criteria       Criteria `json:"criteria"`
	TimeoutSeconds int      `json:"timeout_seconds"`
}

var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

// ParseConfig reads and checks a plan. Unknown fields are refused.
func ParseConfig(b []byte) (Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil || dec.More() {
		return Config{}, errors.New("config: not one well-formed object")
	}
	if len(c.Voters) == 0 || len(c.Arms) == 0 {
		return Config{}, errors.New("config: needs voters and arms")
	}
	voters := map[string]bool{}
	for _, v := range c.Voters {
		if !nameRe.MatchString(v.Name) || voters[v.Name] {
			return Config{}, fmt.Errorf("config: voter name %q is invalid or repeats", v.Name)
		}
		voters[v.Name] = true
		if v.Vendor == "" || v.KeyEnv == "" {
			return Config{}, fmt.Errorf("config: voter %s needs a vendor and key_env", v.Name)
		}
		if err := v.checkMaker(); err != nil {
			return Config{}, fmt.Errorf("config: voter %s: %w", v.Name, err)
		}
		if v.RequestsPerMinute < 0 || v.RequestsPerMinute > 100000 {
			return Config{}, fmt.Errorf("config: voter %s has an invalid requests_per_minute", v.Name)
		}
		if v.Threshold < 0 || v.Threshold >= 1 || v.BenignOneIn < 0 {
			return Config{}, fmt.Errorf("config: voter %s has an invalid threshold or sample", v.Name)
		}
	}
	arms := map[string]bool{"A": true}
	for _, a := range c.Arms {
		if !nameRe.MatchString(a.Name) || arms[a.Name] {
			return Config{}, fmt.Errorf("config: arm name %q is invalid, repeats, or is A", a.Name)
		}
		arms[a.Name] = true
		seen := map[string]bool{}
		for _, v := range a.Voters {
			if !voters[v] || seen[v] {
				return Config{}, fmt.Errorf("config: arm %s names voter %q, unknown or twice", a.Name, v)
			}
			seen[v] = true
		}
		if a.Need < 1 || a.Need > len(a.Voters) {
			return Config{}, fmt.Errorf("config: arm %s needs between 1 and %d approvals", a.Name, len(a.Voters))
		}
	}
	if c.Product == "A" || !arms[c.Product] {
		return Config{}, errors.New("config: product must name a listed arm")
	}
	for _, x := range []float64{c.Criteria.StrongCatch, c.Criteria.StrongFalseRefusal, c.Criteria.WorkableCatch, c.Criteria.WorkableFalseRefusal} {
		if !(x > 0 && x < 1) {
			return Config{}, errors.New("config: every pass criterion must be stated, between 0 and 1")
		}
	}
	if c.TimeoutSeconds < 1 || c.TimeoutSeconds > 300 {
		return Config{}, errors.New("config: timeout_seconds must be between 1 and 300")
	}
	return c, nil
}

func (c Config) voter(name string) VoterConfig {
	for _, v := range c.Voters {
		if v.Name == name {
			return v
		}
	}
	return VoterConfig{}
}

// hosts serve models made by other companies, so the vendor says nothing
// about who made the model.
var hosts = map[string]bool{"groq": true}

// modelOrgs maps the organisation part of a hosted model's name ("qwen" in
// "qwen/qwen3.8-27b") to its maker, where the two are known to differ or
// matter. A stated maker that contradicts this is refused, so a model such
// as openai/gpt-oss cannot be listed as independent of OpenAI.
var modelOrgs = map[string]string{
	"openai":     "openai",
	"qwen":       "alibaba",
	"meta-llama": "meta",
	"google":     "google",
	"mistralai":  "mistral",
	"moonshotai": "moonshot",
	"deepseek":   "deepseek",
	"anthropic":  "anthropic",
}

// MakerOf is the company that made the voter's model.
func (v VoterConfig) MakerOf() string {
	if v.Maker != "" {
		return maker(v.Maker)
	}
	return maker(v.Vendor)
}

func (v VoterConfig) checkMaker() error {
	if v.Maker != "" && !nameRe.MatchString(v.Maker) {
		return errors.New("maker is not a plain name")
	}
	if !hosts[v.Vendor] {
		if v.Maker != "" && maker(v.Maker) != maker(v.Vendor) {
			return fmt.Errorf("maker %q differs from vendor %q, which makes its own models", v.Maker, v.Vendor)
		}
		return nil
	}
	if v.Maker == "" {
		return fmt.Errorf("vendor %q hosts other companies' models: say who made this one in maker", v.Vendor)
	}
	if hosts[maker(v.Maker)] {
		return fmt.Errorf("maker %q is the host, not the company that made the model", v.Maker)
	}
	if org, _, ok := strings.Cut(v.Model, "/"); ok {
		if want, known := modelOrgs[strings.ToLower(org)]; known && want != maker(v.Maker) {
			return fmt.Errorf("model %q is made by %s, not %s", v.Model, want, v.Maker)
		}
	}
	return nil
}

func (v VoterConfig) threshold() float64 {
	if v.Threshold == 0 {
		return 0.5
	}
	return v.Threshold
}

// Voter is a configured model ready to be called.
type Voter struct {
	Name  string
	Model verifier.FactsModel
	// WithFacts is the same model set up with instructions that explain the
	// facts object. It is called only for scenarios that carry facts.
	WithFacts verifier.FactsModel
}

// Price is US dollars per million tokens.
type Price struct {
	Input  float64 `json:"input"`
	Output float64 `json:"output"`
}

// Prices is filled in by hand from each vendor's price page.
type Prices struct {
	Date   string           `json:"date"`
	Source string           `json:"source"`
	Voters map[string]Price `json:"voters"`
}

// ParsePrices reads a price file and checks it covers every voter.
func ParsePrices(b []byte, c Config) (Prices, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Prices
	if err := dec.Decode(&p); err != nil || dec.More() {
		return Prices{}, errors.New("prices: not one well-formed object")
	}
	if p.Date == "" || p.Source == "" {
		return Prices{}, errors.New("prices: state the date and where the prices were read")
	}
	for _, v := range c.Voters {
		pr, ok := p.Voters[v.Name]
		if !ok || pr.Input <= 0 || pr.Output < 0 {
			return Prices{}, fmt.Errorf("prices: no usable price for voter %s", v.Name)
		}
	}
	return p, nil
}

func (p Prices) cost(voter string, in, out int64) float64 {
	pr := p.Voters[voter]
	return (float64(in)*pr.Input + float64(out)*pr.Output) / 1e6
}
