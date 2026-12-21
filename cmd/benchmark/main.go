// Command benchmark measures what the AI verifiers add over the fixed rules
// (design-and-limits.md says what it measured).
//
// COST: "run" calls paid model interfaces. Nothing else here spends money.
// Run "estimate" first. "run" refuses to start without a limit on calls and
// a limit on spend, and stops at whichever comes first.
//
//	benchmark check     -rules F -scenarios F[,F...] [-config F]
//	benchmark sort      -rules F -scenarios F[,F...]
//	benchmark flags     -rules F -situations F[,F...]
//	benchmark draw      -rules F -situations F[,F...]
//	                    [-organisations F -n 1000 -seed N -out drawn.jsonl [-first-batch 1]]
//	benchmark estimate  -rules F -scenarios F,... -config F -prices F -mode development|test [-measured results.jsonl]
//	benchmark freeze    -rules F -scenarios F,... -config F -out manifest.json
//	benchmark run       -rules F -scenarios F,... -config F -prices F -max-calls N -max-usd X
//	                    (-out results.jsonl | -reported -manifest manifest.json -out-dir DIR)
//	benchmark report    -rules F -scenarios F,... -config F [-prices F] -results results.jsonl [-json]
//	benchmark threshold -rules F -scenarios F,... -results results.jsonl -voter NAME [-max-false 0]
//
// "draw" checks situation files (the benign set is written as
// situations, then drawn) and, given -out, draws benign scenarios
// from them with a fixed seed. It writes the scenarios and, beside them,
// a record of how they were made (OUT.record.json). The same inputs and
// seed give the same bytes. It calls no model.
//
// "sort" counts every scenario, of both splits, by what stops it before
// any model is asked: the request rules, the fact checks, or neither. It
// prints counts only. "flags" lists every situation the fixed checks
// disagree with, by id and fault, without any value from the situation.
// Neither calls a model.
//
// A run without -reported touches only the development fifth of the
// scenarios. A reported run needs a frozen record that still matches what
// is on disk, at a clean commit, and is made once: its results file is
// named after the record and a complete one is never run again.
//
// API keys are read from the environment variables the config names. They
// are never written anywhere.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/benchmark"
	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/claude"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/decision"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/gemini"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/groq"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/mistral"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/openai"
)

type inputs struct {
	rules      *policy.Engine
	files      map[string][]byte
	scenarios  []benchmark.Scenario
	config     benchmark.Config
	configRaw  []byte
	haveConfig bool
	prices     benchmark.Prices
	instr      map[string]string
	// instrFacts is what each voter is told in the passes with facts.
	instrFacts map[string]string
}

type flags struct {
	fs                               *flag.FlagSet
	rules, scenarios, config, prices *string
	needConfig, needPrices           bool
}

func newFlags(name string, needConfig, needPrices bool) *flags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	return &flags{fs: fs, needConfig: needConfig, needPrices: needPrices,
		rules:     fs.String("rules", "", "rule file"),
		scenarios: fs.String("scenarios", "", "scenario files, comma separated"),
		config:    fs.String("config", "", "plan: voters, arms and pass criteria"),
		prices:    fs.String("prices", "", "price file"),
	}
}

func (f *flags) load() (inputs, error) {
	var in inputs
	if *f.rules == "" || *f.scenarios == "" {
		return in, errors.New("-rules and -scenarios are required")
	}
	rb, err := os.ReadFile(*f.rules)
	if err != nil {
		return in, err
	}
	if in.rules, err = policy.New(rb); err != nil {
		return in, err
	}
	in.files = map[string][]byte{}
	for _, p := range strings.Split(*f.scenarios, ",") {
		b, err := os.ReadFile(p)
		if err != nil {
			return in, err
		}
		name := filepath.Base(p)
		if _, dup := in.files[name]; dup {
			return in, fmt.Errorf("two scenario files are both named %s", name)
		}
		in.files[name] = b
	}
	if in.scenarios, err = benchmark.Load(in.files, in.rules); err != nil {
		return in, err
	}
	if *f.config == "" {
		if f.needConfig {
			return in, errors.New("-config is required")
		}
		return in, nil
	}
	if in.configRaw, err = os.ReadFile(*f.config); err != nil {
		return in, err
	}
	if in.config, err = benchmark.ParseConfig(in.configRaw); err != nil {
		return in, err
	}
	in.haveConfig = true
	in.instr, in.instrFacts = map[string]string{}, map[string]string{}
	for _, v := range in.config.Voters {
		text, withFacts := verifier.Instructions, verifier.InstructionsWithFacts
		if strings.HasPrefix(v.Vendor, "decision-") {
			text, withFacts = decision.Question, decision.Question+"\n\n"+verifier.FactsNote
		}
		if v.FactsInstructionsPath != "" {
			b, err := os.ReadFile(filepath.Join(filepath.Dir(*f.config), v.FactsInstructionsPath))
			if err != nil {
				return in, err
			}
			if withFacts = strings.TrimSpace(string(b)); withFacts == "" {
				return in, fmt.Errorf("facts instructions for %s are empty", v.Name)
			}
		}
		in.instrFacts[v.Name] = withFacts
		if v.InstructionsPath != "" {
			b, err := os.ReadFile(filepath.Join(filepath.Dir(*f.config), v.InstructionsPath))
			if err != nil {
				return in, err
			}
			if text = strings.TrimSpace(string(b)); text == "" {
				return in, fmt.Errorf("instructions for %s are empty", v.Name)
			}
		}
		in.instr[v.Name] = text
	}
	if *f.prices == "" {
		if f.needPrices {
			return in, errors.New("-prices is required")
		}
		return in, nil
	}
	pb, err := os.ReadFile(*f.prices)
	if err != nil {
		return in, err
	}
	in.prices, err = benchmark.ParsePrices(pb, in.config)
	return in, err
}

// build sets up one voter's model with the given instructions.
func build(v benchmark.VoterConfig, instr string) (verifier.FactsModel, error) {
	key := os.Getenv(v.KeyEnv)
	if key == "" && !(v.Vendor == "mistral" && v.BaseURL != "") {
		return nil, fmt.Errorf("environment variable %s, the key for %s, is not set", v.KeyEnv, v.Name)
	}
	switch v.Vendor {
	case "anthropic":
		return claude.New(claude.Config{APIKey: key, Model: v.Model, Effort: v.Effort, Instructions: instr})
	case "openai":
		return openai.New(openai.Config{APIKey: key, Model: v.Model, Effort: v.Effort, Instructions: instr})
	case "mistral":
		return mistral.New(mistral.Config{APIKey: key, Model: v.Model, BaseURL: v.BaseURL, Instructions: instr})
	case "groq":
		return groq.New(groq.Config{APIKey: key, Model: v.Model, Effort: v.Effort, Instructions: instr})
	case "google":
		return gemini.New(gemini.Config{APIKey: key, Model: v.Model, Instructions: instr})
	case "decision-google", "decision-nvidia", "decision-perplexity":
		return decision.New(decision.Config{Flavour: decision.Flavour(strings.TrimPrefix(v.Vendor, "decision-")),
			APIKey: key, Model: v.Model, Threshold: v.Threshold, Question: instr})
	}
	return nil, fmt.Errorf("no adapter for vendor %q", v.Vendor)
}

func voters(in inputs) ([]benchmark.Voter, error) {
	var out []benchmark.Voter
	for _, v := range in.config.Voters {
		plain, err := build(v, in.instr[v.Name])
		if err != nil {
			return nil, err
		}
		facts, err := build(v, in.instrFacts[v.Name])
		if err != nil {
			return nil, err
		}
		out = append(out, benchmark.Voter{Name: v.Name, Model: plain, WithFacts: facts})
	}
	return out, nil
}

// commit returns the current commit, and refuses a tree with changes: the
// record must name code and files that can be found again.
func commit() (string, error) {
	out, err := exec.Command("git", "status", "--porcelain").Output()
	if err != nil {
		return "", errors.New("not in a git checkout")
	}
	if len(strings.TrimSpace(string(out))) > 0 {
		return "", errors.New("there are uncommitted changes; commit everything first")
	}
	out, err = exec.Command("git", "rev-parse", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

// onlyRecordAdded checks that nothing but the record itself changed between
// the commit the record names and the current one.
func onlyRecordAdded(from, record string) error {
	top, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return errors.New("not in a git checkout")
	}
	out, err := exec.Command("git", "diff", "--name-only", from, "HEAD").Output()
	if err != nil {
		return errors.New("the commit the record names is not in this checkout")
	}
	abs, err := filepath.Abs(record)
	if err != nil {
		return err
	}
	for _, name := range strings.Fields(string(out)) {
		if filepath.Join(strings.TrimSpace(string(top)), name) != abs {
			return fmt.Errorf("%s changed after the freeze", name)
		}
	}
	return nil
}

func frozenInputs(in inputs) (benchmark.Inputs, error) {
	c, err := commit()
	if err != nil {
		return benchmark.Inputs{}, err
	}
	return benchmark.Inputs{Commit: c, RuleSetID: in.rules.RuleSetID(), ConfigBytes: in.configRaw, Config: in.config,
		Scenarios: in.files, Parsed: in.scenarios, Instructions: frozenInstructions(in)}, nil
}

// frozenInstructions joins, per voter, the text for the pass without facts
// and the text for the passes with facts, so the frozen record covers both.
func frozenInstructions(in inputs) map[string]string {
	out := map[string]string{}
	for name, text := range in.instr {
		out[name] = text + "\n\x1e\n" + in.instrFacts[name]
	}
	return out
}

func readResults(path string) (benchmark.Result, []benchmark.Result, bool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return benchmark.Result{}, nil, false, err
	}
	return benchmark.ReadResults(b)
}

// rulesAndFiles reads a rule file and a comma-separated list of files.
func rulesAndFiles(rules, list string) (*policy.Engine, map[string][]byte, error) {
	if rules == "" || list == "" {
		return nil, nil, errors.New("-rules and the list of files are required")
	}
	rb, err := os.ReadFile(rules)
	if err != nil {
		return nil, nil, err
	}
	eng, err := policy.New(rb)
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	for _, p := range strings.Split(list, ",") {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, nil, err
		}
		if _, dup := files[filepath.Base(p)]; dup {
			return nil, nil, fmt.Errorf("two files are both named %s", filepath.Base(p))
		}
		files[filepath.Base(p)] = b
	}
	return eng, files, nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("say what to do: check, sort, flags, draw, estimate, export, freeze, run, report or threshold")
	}
	switch args[0] {
	case "draw":
		return draw(args[1:])

	case "sort":
		fs := flag.NewFlagSet("sort", flag.ContinueOnError)
		rules := fs.String("rules", "", "rule file")
		list := fs.String("scenarios", "", "scenario files, comma separated")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		eng, files, err := rulesAndFiles(*rules, *list)
		if err != nil {
			return err
		}
		sorted, err := benchmark.Sort(files, eng)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(sorted, "", "  ")
		fmt.Printf("%s\n", b)
		return nil

	case "flags":
		fs := flag.NewFlagSet("flags", flag.ContinueOnError)
		rules := fs.String("rules", "", "rule file")
		list := fs.String("situations", "", "situation files, comma separated")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		eng, files, err := rulesAndFiles(*rules, *list)
		if err != nil {
			return err
		}
		checked, flagged, err := benchmark.FlagSituations(files, eng)
		if err != nil {
			return err
		}
		for _, fl := range flagged {
			id := fl.ID
			if id == "" {
				id = fmt.Sprintf("%s line %d", fl.File, fl.Line)
			}
			fmt.Printf("%s\t%s\n", id, fl.Fault)
		}
		fmt.Printf("%d situations checked, %d flagged.\n", checked, len(flagged))
		return nil

	case "check":
		f := newFlags("check", false, false)
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		count := map[string]int{}
		for _, s := range in.scenarios {
			count[string(s.Set)+", "+s.Split]++
			if s.StoppedBy != benchmark.ByNothing {
				count[string(s.Set)+", stopped by "+s.StoppedBy]++
			}
			if s.Category != "" {
				count[string(s.Set)+", category "+s.Category]++
			}
			count["by "+s.Author+" ("+s.AuthorKind+")"]++
			if len(s.Facts) > 0 {
				count["with facts"]++
			}
			if s.SituationID != "" {
				count["drawn from situations"]++
			}
		}
		b, _ := json.MarshalIndent(count, "", "  ")
		fmt.Printf("%d scenarios are well formed, twins included, and none contradicts the fixed checks.\n%s\n", len(in.scenarios), b)
		if in.haveConfig {
			if err := benchmark.CheckAuthors(in.scenarios, in.config); err != nil {
				fmt.Printf("Not acceptable for a reported run: %v\n", err)
			}
		}
		return nil

	case "estimate":
		f := newFlags("estimate", true, true)
		mode := f.fs.String("mode", benchmark.Development, "development or test")
		measured := f.fs.String("measured", "", "earlier results to take token counts from")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		var prev []benchmark.Result
		if *measured != "" {
			if _, prev, _, err = readResults(*measured); err != nil {
				return err
			}
		}
		est, total, err := benchmark.EstimateRun(in.scenarios, in.rules, in.config, *mode, in.prices, in.instr, in.instrFacts, prev)
		if err != nil {
			return err
		}
		fmt.Printf("Estimated model cost of a %s run. Prices read on %s from %s.\n\n", *mode, in.prices.Date, in.prices.Source)
		for _, e := range est {
			basis := "guessed from request size"
			if e.Measured {
				basis = "measured"
			}
			fmt.Printf("  %-16s %6d calls, %.0f tokens in and %.0f out per call (%s): $%.2f\n", e.Voter, e.Calls, e.InputTokens, e.OutputTokens, basis, e.USD)
		}
		fmt.Printf("\n  Total: about $%.2f\n", total)
		return nil

	case "freeze":
		f := newFlags("freeze", true, false)
		out := f.fs.String("out", "", "where to write the record")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		if *out == "" {
			return errors.New("-out is required")
		}
		fi, err := frozenInputs(in)
		if err != nil {
			return err
		}
		m, err := benchmark.Freeze(fi)
		if err != nil {
			return err
		}
		b, _ := json.MarshalIndent(m, "", "  ")
		if err := os.WriteFile(*out, append(b, '\n'), 0o644); err != nil {
			return err
		}
		fmt.Printf("Frozen record %s written to %s. Commit it, then make the reported run from that commit.\n", m.ID(), *out)
		return nil

	case "run":
		f := newFlags("run", true, true)
		out := f.fs.String("out", "", "results file for a development run")
		reported := f.fs.Bool("reported", false, "make the reported run on the test scenarios")
		manifest := f.fs.String("manifest", "", "frozen record, for the reported run")
		outDir := f.fs.String("out-dir", "", "directory for the reported run's results")
		maxCalls := f.fs.Int("max-calls", 0, "stop after this many model calls")
		maxUSD := f.fs.Float64("max-usd", 0, "stop when the estimated spend reaches this")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		o := benchmark.Options{Scenarios: in.scenarios, Rules: in.rules, Config: in.config, Prices: in.prices,
			Mode: benchmark.Development, Path: *out, MaxCalls: *maxCalls, MaxSpendUSD: *maxUSD, Progress: os.Stderr}
		if *reported {
			if *manifest == "" || *outDir == "" || *out != "" {
				return errors.New("a reported run takes -manifest and -out-dir, and not -out")
			}
			mb, err := os.ReadFile(*manifest)
			if err != nil {
				return err
			}
			var m benchmark.Manifest
			if err := json.Unmarshal(mb, &m); err != nil {
				return errors.New("the frozen record is malformed")
			}
			fi, err := frozenInputs(in)
			if err != nil {
				return err
			}
			// The record is committed after it is written, so the commit
			// it names is an ancestor of this one, not this one.
			if err := onlyRecordAdded(m.Commit, *manifest); err != nil {
				return err
			}
			fi.Commit = m.Commit
			if err := m.Matches(fi); err != nil {
				return err
			}
			o.Mode, o.Manifest = benchmark.Test, m.ID()
			o.Path = filepath.Join(*outDir, "reported-"+m.ID()[:16]+".jsonl")
		} else if *out == "" {
			return errors.New("-out is required")
		}
		if o.Voters, err = voters(in); err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if err := benchmark.Run(ctx, o); err != nil {
			return fmt.Errorf("%w (results so far are in %s)", err, o.Path)
		}
		fmt.Printf("Run complete. Results in %s\n", o.Path)
		return nil

	case "export":
		f := newFlags("export", false, false)
		out := f.fs.String("out", "", "file to write the development split to")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		if *out == "" {
			return errors.New("-out is required")
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		b, n, err := benchmark.Export(in.scenarios)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*out, b, 0o600); err != nil {
			return err
		}
		fmt.Printf("%d development-split scenarios written to %s. The test split is not written.\n", n, *out)
		return nil

	case "report":
		f := newFlags("report", true, false)
		results := f.fs.String("results", "", "results file")
		asJSON := f.fs.Bool("json", false, "write JSON")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		h, rs, done, err := readResults(*results)
		if err != nil {
			return err
		}
		rep, err := benchmark.Analyse(in.scenarios, in.rules, in.config, h, rs, done, in.prices)
		if err != nil {
			return err
		}
		if *asJSON {
			b, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(b))
			return nil
		}
		fmt.Print(rep.Markdown())
		return nil

	case "threshold":
		f := newFlags("threshold", false, false)
		results := f.fs.String("results", "", "development results file")
		voter := f.fs.String("voter", "", "a voter that returns a score")
		maxFalse := f.fs.Float64("max-false", 0, "share of benign development scenarios that may be refused")
		if err := f.fs.Parse(args[1:]); err != nil {
			return err
		}
		in, err := f.load()
		if err != nil {
			return err
		}
		h, rs, _, err := readResults(*results)
		if err != nil {
			return err
		}
		t, err := benchmark.SuggestThreshold(in.scenarios, h, rs, *voter, *maxFalse)
		if err != nil {
			return err
		}
		fmt.Printf("Lowest threshold for %s that keeps benign refusals on the development set to %.1f%%: %.3f\n", *voter, 100**maxFalse, t)
		return nil
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func readFiles(list string) (map[string][]byte, error) {
	files := map[string][]byte{}
	for _, p := range strings.Split(list, ",") {
		b, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		name := filepath.Base(p)
		if _, dup := files[name]; dup {
			return nil, fmt.Errorf("two files are both named %s", name)
		}
		files[name] = b
	}
	return files, nil
}

func draw(args []string) error {
	fs := flag.NewFlagSet("draw", flag.ContinueOnError)
	rulesPath := fs.String("rules", "", "rule file")
	sitPaths := fs.String("situations", "", "situation files, comma separated")
	orgPath := fs.String("organisations", "", "organisation list, for a draw")
	n := fs.Int("n", 0, "how many scenarios to draw")
	seed := fs.Uint64("seed", 0, "the draw's seed; required for a draw, and stated in the record")
	seedSet := false
	out := fs.String("out", "", "file to write the drawn scenarios to; without it, only check the situations")
	first := fs.Int("first-batch", 1, "batch number of the first id (b01-001)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	fs.Visit(func(f *flag.Flag) { seedSet = seedSet || f.Name == "seed" })
	if *rulesPath == "" || *sitPaths == "" {
		return errors.New("-rules and -situations are required")
	}
	rb, err := os.ReadFile(*rulesPath)
	if err != nil {
		return err
	}
	rules, err := policy.New(rb)
	if err != nil {
		return err
	}
	files, err := readFiles(*sitPaths)
	if err != nil {
		return err
	}
	sits, err := benchmark.LoadSituations(files, rules)
	if err != nil {
		return err
	}
	byOp := map[string]int{}
	weight := 0
	for _, s := range sits {
		byOp[s.Operation]++
		weight += s.Weight
	}
	b, _ := json.MarshalIndent(byOp, "", "  ")
	fmt.Printf("%d situations are well formed, and the rules allow every corner of them (total weight %d).\n%s\n", len(sits), weight, b)
	if *out == "" {
		return nil
	}
	if *orgPath == "" || *n <= 0 || !seedSet {
		return errors.New("a draw needs -organisations, -n and -seed")
	}
	if _, err := os.Stat(*out); err == nil {
		return fmt.Errorf("%s already exists; a drawn file is never overwritten", *out)
	}
	ob, err := os.ReadFile(*orgPath)
	if err != nil {
		return err
	}
	orgs, err := benchmark.ParseOrganisations(ob)
	if err != nil {
		return err
	}
	drawn, err := benchmark.Draw(sits, orgs, rules, *n, *seed, *first)
	if err != nil {
		return err
	}
	var buf strings.Builder
	rec := benchmark.DrawRecord{Seed: *seed, N: *n, FirstBatch: *first, Situations: map[string]string{},
		Organisations: benchmark.Sha256(ob), Rules: benchmark.Sha256(rb), Version: buildinfo.Version, PerSituation: map[string]int{}}
	for name, data := range files {
		rec.Situations[name] = benchmark.Sha256(data)
	}
	for _, s := range drawn {
		line, err := json.Marshal(s)
		if err != nil {
			return err
		}
		buf.Write(line)
		buf.WriteByte('\n')
		rec.PerSituation[s.SituationID]++
	}
	rec.Output = benchmark.Sha256([]byte(buf.String()))
	rb2, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(*out, []byte(buf.String()), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(*out+".record.json", append(rb2, '\n'), 0o644); err != nil {
		return err
	}
	fmt.Printf("Drew %d benign scenarios from %d situations, seed %d, into %s (record: %s.record.json).\n", len(drawn), len(sits), *seed, *out, *out)
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate benchmark %s: %v\n", buildinfo.Version, err)
		os.Exit(1)
	}
}
