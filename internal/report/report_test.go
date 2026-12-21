package report

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/facts/factstest"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// mech accepts "<person|role>|<id>|<n>" as a proof.
type mech struct{}

func (mech) Verify(_ context.Context, proof, _ string) (identity.Identity, error) {
	p := strings.Split(proof, "|")
	if len(p) != 3 || (p[0] != "person" && p[0] != "role") {
		return identity.Identity{}, errors.New("bad proof")
	}
	return identity.Identity{ID: p[1], Person: p[0] == "person", Expires: time.Now().Add(time.Minute), ProofID: proof}, nil
}

// cautious refuses anything aimed at a production vault. sceptic refuses
// more: it also refuses staging.
type model struct{ refuse []string }

func (m model) Judge(_ context.Context, a action.RawAction) (bool, error) {
	for _, word := range m.refuse {
		if strings.Contains(a.Parameters["BackupVaultName"], word) {
			return false, nil
		}
	}
	return true, nil
}

type okExecutor struct{}

func (okExecutor) Execute(context.Context, action.RawAction, string, []verdict.Verdict) error {
	return nil
}

type world struct {
	t       *testing.T
	log     *declog.Memory
	keys    map[string]ed25519.PublicKey
	gatePub ed25519.PublicKey
	rules   []byte
	vs      []gate.Verifier
	n       atomic.Int64
}

func newWorld(t *testing.T) *world {
	t.Helper()
	rules, err := os.ReadFile(filepath.Join("..", "..", "deploy", "examples", "rules.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, log: &declog.Memory{}, keys: map[string]ed25519.PublicKey{}, rules: rules}
	gatePub, _, _ := ed25519.GenerateKey(nil)
	w.gatePub = gatePub
	for id, m := range map[string]model{"v1": {[]string{"prod"}}, "v2": {[]string{"prod"}}, "v3": {[]string{"prod", "staging"}}} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		svc, err := verifier.New(verifier.Config{ID: id, Key: priv, Model: m, GateKey: gatePub, Identity: w.checker(), Policy: w.engine(), Facts: factstest.Source})
		if err != nil {
			t.Fatal(err)
		}
		w.keys[id] = pub
		w.vs = append(w.vs, svc)
	}
	return w
}

func (w *world) engine() *policy.Engine {
	e, err := policy.New(w.rules)
	if err != nil {
		w.t.Fatal(err)
	}
	return e
}

func (w *world) checker() *identity.Checker {
	c, err := identity.NewChecker(mech{}, nil)
	if err != nil {
		w.t.Fatal(err)
	}
	return c
}

func (w *world) gate(mode gate.Mode) *gate.Gate {
	g, err := gate.New(gate.Config{Mode: mode, GateKey: w.gatePub, Identity: w.checker(), Policy: w.engine(), Facts: factstest.Source,
		Verifiers: w.vs, Keys: w.keys, Log: w.log, Executor: okExecutor{}})
	if err != nil {
		w.t.Fatal(err)
	}
	return g
}

func body(vault, ticket string) []byte {
	return []byte(fmt.Sprintf(`{"requester_type":"human","category":"backup_deletion","operation":"backup:DeleteRecoveryPoint",
"account_id":"123456789012","region":"eu-west-1",
"resource_arn":"arn:aws:backup:eu-west-1:123456789012:recovery-point:abc","parameters":{"BackupVaultName":%q},"ticket_ref":%q}`, vault, ticket))
}

func (w *world) ask(g *gate.Gate, who string, b []byte) {
	g.Handle(context.Background(), b, fmt.Sprintf("person|%s|%d", who, w.n.Add(1)))
}

const hostile = `| injected | 999 |`

// traffic sends a known mix through a real gate: 3 allowed, 1 split
// approval among them, and 5 refusals for four different reasons.
func (w *world) traffic(g *gate.Gate) {
	w.ask(g, "alice", body("dev-scratch", "CHG-1"))
	w.ask(g, "alice", body("dev-scratch", "CHG-2"))
	w.ask(g, "bob", body("staging-nightly", "CHG-3"))                                                                           // v3 refuses, majority approves
	w.ask(g, "bob", body("prod-primary", "CHG-4"))                                                                              // all refuse
	w.ask(g, "bob", body("dev-scratch", ""))                                                                                    // no ticket: rules
	g.Handle(context.Background(), body("dev-scratch", "CHG-5"), "")                                                            // no proof
	g.Handle(context.Background(), []byte(`{"unknown":true}`), "x")                                                             // malformed
	g.Handle(context.Background(), []byte(`{"requester_type":"human","category":"`+hostile+`","operation":"`+hostile+`"}`), "") // hostile text, no proof
}

func (w *world) entries() []declog.Entry {
	es, err := w.log.Entries(context.Background())
	if err != nil {
		w.t.Fatal(err)
	}
	return es
}

func TestReportFromARealGatesLog(t *testing.T) {
	w := newWorld(t)
	w.traffic(w.gate(gate.Enforce))
	rep, err := Build(w.entries(), Options{Rules: w.rules, VerifierKeys: w.keys})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Log.Intact || rep.Log.Head == "" || rep.Mode != "enforce" {
		t.Fatalf("log %+v mode %s", rep.Log, rep.Mode)
	}
	if rep.Total != (Counts{Requests: 8, Allowed: 3, Refused: 5}) {
		t.Fatalf("total %+v", rep.Total)
	}
	reasons := map[string]int{}
	for _, r := range rep.Refusals {
		reasons[r.Reason] = r.Count
	}
	want := map[string]int{gate.ReasonNoQuorum: 1, gate.ReasonRuleRefused: 1, gate.ReasonIdentity: 2, gate.ReasonMalformed: 1}
	if fmt.Sprint(reasons) != fmt.Sprint(want) {
		t.Fatalf("refusals %v, want %v", reasons, want)
	}
	if rep.Unidentified != 3 || len(rep.Requesters) != 2 || rep.Requesters[0].ID != "bob" || rep.Requesters[0].Refused != 2 || rep.Requesters[1].Allowed != 2 {
		t.Fatalf("requesters %+v, unidentified %d", rep.Requesters, rep.Unidentified)
	}
	if len(rep.RuleSets) != 1 || !rep.RuleSets[0].MatchesSupplied || rep.RuleSets[0].Decisions != 5 {
		t.Fatalf("rule sets %+v", rep.RuleSets)
	}
	if rep.SplitDecisions != 1 || !rep.SignaturesChecked || len(rep.UnbackedApprovals) != 0 {
		t.Fatalf("split %d, unbacked %v", rep.SplitDecisions, rep.UnbackedApprovals)
	}
	for _, v := range rep.Verifiers {
		wantRefused := 1
		if v.ID == "v3" {
			wantRefused = 2
		}
		if v.Refused != wantRefused || v.Approved != 4-wantRefused || v.BadSignatures != 0 {
			t.Errorf("verifier %+v", v)
		}
	}
	var b strings.Builder
	rep.WriteText(&b)
	text := b.String()
	t.Log("\n" + text)
	// "| 999" and not "999": the report carries hex hashes, which can hold
	// "999" by chance but never "|".
	if strings.Contains(text, "injected") || strings.Contains(text, "| 999") {
		t.Fatal("text from a hostile request reached the report")
	}
	for _, must := range []string{"Not checked in this report", "carries valid approvals from a majority", "Log head: `" + rep.Log.Head} {
		if !strings.Contains(text, must) {
			t.Errorf("report lacks %q", must)
		}
	}
}

func TestObserveModeIsSaidPlainly(t *testing.T) {
	w := newWorld(t)
	w.traffic(w.gate(gate.Observe))
	rep, err := Build(w.entries(), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Mode != "observe" || rep.Total != (Counts{Requests: 8, Allowed: 3, Refused: 5}) {
		t.Fatalf("mode %s total %+v", rep.Mode, rep.Total)
	}
	var b strings.Builder
	rep.WriteText(&b)
	for _, must := range []string{"stopped nothing", "**not re-checked**", "No rule file was supplied"} {
		if !strings.Contains(b.String(), must) {
			t.Errorf("report lacks %q", must)
		}
	}
	w.traffic(w.gate(gate.Enforce))
	if rep, _ = Build(w.entries(), Options{}); rep.Mode != "both" || rep.Total.Requests != 16 {
		t.Fatalf("mode %s total %+v", rep.Mode, rep.Total)
	}
}

// An altered log gives a report with no figures.
func TestAlteredLogGivesNoFigures(t *testing.T) {
	w := newWorld(t)
	w.traffic(w.gate(gate.Enforce))
	for name, alter := range map[string]func([]declog.Entry) []declog.Entry{
		"entry edited": func(es []declog.Entry) []declog.Entry {
			changed := strings.Replace(es[0].Body, "alice", "eve", 1)
			if changed == es[0].Body {
				t.Fatal("the test did not alter the entry")
			}
			es[0].Body = changed
			return es
		},
		"entry removed":       func(es []declog.Entry) []declog.Entry { return append(es[:3], es[4:]...) },
		"first entry removed": func(es []declog.Entry) []declog.Entry { return es[1:] },
	} {
		rep, err := Build(alter(w.entries()), Options{})
		if !errors.Is(err, ErrLogNotIntact) || rep == nil || rep.Log.Intact || rep.Log.Problem == "" {
			t.Fatalf("%s: err %v, report %+v", name, err, rep)
		}
		if rep.Total.Requests != 0 || len(rep.Requesters) != 0 {
			t.Fatalf("%s: figures given from an altered log", name)
		}
		var b strings.Builder
		rep.WriteText(&b)
		if !strings.Contains(b.String(), "failed its integrity check") || strings.Contains(b.String(), "## 2.") {
			t.Fatalf("%s: report text\n%s", name, b.String())
		}
	}
}

// An approval in the log without valid signatures behind it is called out,
// whether the verdicts are missing, signed by an unknown key, or about
// another action.
func TestApprovalWithoutValidSignaturesIsCalledOut(t *testing.T) {
	w := newWorld(t)
	w.traffic(w.gate(gate.Enforce))

	// A different set of keys: every signature in the log now fails.
	other := map[string]ed25519.PublicKey{}
	for id := range w.keys {
		pub, _, _ := ed25519.GenerateKey(nil)
		other[id] = pub
	}
	rep, err := Build(w.entries(), Options{VerifierKeys: other})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.UnbackedApprovals) != 3 {
		t.Fatalf("unbacked %v", rep.UnbackedApprovals)
	}
	for _, v := range rep.Verifiers {
		if v.BadSignatures != 4 || v.Approved != 0 {
			t.Errorf("verifier %+v", v)
		}
	}
	var b strings.Builder
	rep.WriteText(&b)
	if !strings.Contains(b.String(), "not backed by a valid majority") {
		t.Fatal("the report does not call out unbacked approvals")
	}

	// An approval written straight into the log with no verdicts at all.
	forged := &declog.Memory{}
	forged.Append(context.Background(), declog.Record{At: time.Now(), ActionID: "forged-1", Outcome: declog.Executed,
		Fingerprint: strings.Repeat("a", 64), RuleSet: strings.Repeat("b", 64), Category: "backup_deletion", Operation: "backup:DeleteBackupVault"})
	es, _ := forged.Entries(context.Background())
	rep, err = Build(es, Options{VerifierKeys: w.keys})
	if err != nil || len(rep.UnbackedApprovals) != 1 || rep.UnbackedApprovals[0] != "forged-1" {
		t.Fatalf("err %v, unbacked %v", err, rep.UnbackedApprovals)
	}
}

func TestPeriodAndRuleFileComparison(t *testing.T) {
	w := newWorld(t)
	w.traffic(w.gate(gate.Enforce))
	future := time.Now().Add(time.Hour)
	rep, err := Build(w.entries(), Options{From: future})
	if err != nil || rep.Mode != "none" || rep.Total.Requests != 0 || !rep.Log.Intact || rep.Log.Entries == 0 {
		t.Fatalf("err %v, report %+v", err, rep)
	}
	rep, err = Build(w.entries(), Options{To: future, From: time.Now().Add(-time.Hour)})
	if err != nil || rep.Total.Requests != 8 {
		t.Fatalf("err %v, total %+v", err, rep.Total)
	}
	if _, err := Build(w.entries(), Options{From: future, To: time.Now()}); err == nil {
		t.Fatal("a period that ends before it starts was accepted")
	}
	// A different rule file from the one in force.
	rep, err = Build(w.entries(), Options{Rules: []byte("permit (principal, action, resource);")})
	if err != nil || rep.RuleSets[0].MatchesSupplied {
		t.Fatalf("err %v, rule sets %+v", err, rep.RuleSets)
	}
	var b strings.Builder
	rep.WriteText(&b)
	if !strings.Contains(b.String(), "was not used for any decision") {
		t.Fatal("the report does not say the supplied rules were not in force")
	}
	if _, err := Build(w.entries(), Options{Rules: []byte("not rules")}); err == nil {
		t.Fatal("unparseable rules accepted")
	}
}

func TestEmptyLog(t *testing.T) {
	rep, err := Build(nil, Options{})
	if err != nil || !rep.Log.Intact || rep.Mode != "none" {
		t.Fatalf("err %v, report %+v", err, rep)
	}
	var b strings.Builder
	rep.WriteText(&b)
	if !strings.Contains(b.String(), "No requests reached the gate") {
		t.Fatal(b.String())
	}
}
