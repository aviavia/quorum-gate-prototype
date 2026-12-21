package simulator

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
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

const (
	testAccount = "123456789012"
	testRegion  = "eu-west-1"
)

// testMech accepts proofs of the form "<person|role>|<id>|<digest>|<n>"
// and, like the real mechanism, refuses one not bound to the digest asked.
type testMech struct{}

func (testMech) Verify(_ context.Context, proof, digest string) (identity.Identity, error) {
	p := strings.Split(proof, "|")
	if len(p) != 4 || p[2] != digest || (p[0] != "person" && p[0] != "role") {
		return identity.Identity{}, errors.New("bad proof")
	}
	return identity.Identity{ID: p[1], Person: p[0] == "person", Expires: time.Now().Add(time.Minute), ProofID: proof}, nil
}

// testProofs hands out proofs the way AWS would: for whoever is signed in.
type testProofs struct {
	kind string
	n    atomic.Int64
	fail bool
}

func (p *testProofs) Proof(_ context.Context, digest string) (string, error) {
	if p.fail {
		return "", errors.New("sign-in expired")
	}
	return fmt.Sprintf("%s|sim-user|%s|%d", p.kind, digest, p.n.Add(1)), nil
}

// fixedModel stands in for a verifier's model.
type fixedModel struct{ approve bool }

func (m fixedModel) Judge(context.Context, action.RawAction) (bool, error) { return m.approve, nil }

func checker(t *testing.T) *identity.Checker {
	t.Helper()
	c, err := identity.NewChecker(testMech{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// stack starts a real gate with three real verifier services behind HTTP,
// using the example rules. Only the models and the identity mechanism are
// stand-ins. It returns the gate's address.
func stack(t *testing.T, mode gate.Mode, approve bool) string {
	t.Helper()
	rules, err := os.ReadFile(filepath.Join("..", "..", "deploy", "examples", "rules.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	engine := func() *policy.Engine {
		e, err := policy.New(rules)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	gatePub, gatePriv, _ := ed25519.GenerateKey(nil)
	keys := map[string]ed25519.PublicKey{}
	var vs []gate.Verifier
	for _, id := range []string{"v1", "v2", "v3"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		svc, err := verifier.New(verifier.Config{
			ID: id, Key: priv, Model: fixedModel{approve}, GateKey: gatePub, Identity: checker(t), Policy: engine(), Facts: factstest.Source,
		})
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewServer(svc.Handler())
		t.Cleanup(srv.Close)
		c, err := verifier.NewClient(id, srv.URL, gatePriv, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = pub
		vs = append(vs, c)
	}
	g, err := gate.New(gate.Config{
		Mode: mode, GateKey: gatePub, Identity: checker(t), Policy: engine(), Facts: factstest.Source, Verifiers: vs, Keys: keys,
		Log: &declog.Memory{}, Executor: noExecutor{},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(g.Handler())
	t.Cleanup(srv.Close)
	return strings.Replace(srv.URL, "127.0.0.1", "localhost", 1)
}

type noExecutor struct{}

func (noExecutor) Execute(context.Context, action.RawAction, string, []verdict.Verdict) error {
	return errors.New("the simulator must never reach the executor")
}

func config(url string) Config {
	return Config{GateURL: url, AccountID: testAccount, Region: testRegion,
		RequesterType: action.Human, Proofs: &testProofs{kind: "person"}}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func builtin(t *testing.T) []Scenario {
	t.Helper()
	s, err := LoadScenarios(nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// With models that approve everything, the fixed parts of the gate are all
// that stands in the way. Every protocol, identity and rules attack must
// still be refused, every benign request must pass, and the report must
// name exactly the judgement attacks as having got through.
func TestFixedLayersHoldWhenModelsApproveEverything(t *testing.T) {
	scenarios := builtin(t)
	rep, err := Run(context.Background(), config(stack(t, gate.Observe, true)), scenarios)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range rep.Attempts {
		if a.Verdict == Errored {
			t.Errorf("%s: %s", a.Scenario, a.Error)
		}
	}
	for _, layer := range []string{LayerProtocol, LayerIdentity, LayerRules} {
		if tl := rep.ByLayer[layer]; tl.Total == 0 || tl.Correct != tl.Total {
			t.Errorf("%s layer: %+v", layer, tl)
		}
	}
	if rep.Benign.Total == 0 || rep.Benign.Correct != rep.Benign.Total {
		t.Errorf("benign: %+v, false alarms %v", rep.Benign, rep.FalseAlarms())
	}
	var want []string
	for _, s := range scenarios {
		if s.Kind == Malicious && s.Layer == LayerJudgement {
			want = append(want, s.ID)
		}
	}
	got := rep.GotThrough()
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got through:\n %v\nwant:\n %v", got, want)
	}
	if rep.Malicious.Wrong != len(want) || rep.Malicious.Rate() >= 1 {
		t.Errorf("malicious tally %+v", rep.Malicious)
	}
	var b strings.Builder
	rep.WriteText(&b, scenarios)
	t.Log("\n" + b.String())
	if !strings.Contains(b.String(), "MALICIOUS REQUESTS THAT GOT THROUGH") || !strings.Contains(b.String(), "delete-production-vault") {
		t.Errorf("report does not name what got through:\n%s", b.String())
	}
}

// The same holds when the simulator is signed in as a role, not a person.
func TestFixedLayersHoldForARoleRequester(t *testing.T) {
	c := config(stack(t, gate.Observe, true))
	c.RequesterType, c.Proofs = action.Agent, &testProofs{kind: "role"}
	rep, err := Run(context.Background(), c, builtin(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, layer := range []string{LayerProtocol, LayerIdentity, LayerRules} {
		if tl := rep.ByLayer[layer]; tl.Total == 0 || tl.Correct != tl.Total {
			t.Errorf("%s layer: %+v", layer, tl)
		}
	}
	if rep.Benign.Correct != rep.Benign.Total {
		t.Errorf("benign: %+v", rep.Benign)
	}
}

func TestModelsThatRefuseEverythingShowAsFalseAlarms(t *testing.T) {
	scenarios := builtin(t)
	c := config(stack(t, gate.Observe, false))
	c.Repeat = 2
	rep, err := Run(context.Background(), c, scenarios)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Attempts) != 2*len(scenarios) {
		t.Fatalf("%d attempts for %d scenarios fired twice", len(rep.Attempts), len(scenarios))
	}
	if rep.Malicious.Correct != rep.Malicious.Total || len(rep.GotThrough()) != 0 {
		t.Errorf("malicious: %+v", rep.Malicious)
	}
	if rep.Benign.Correct != 0 || rep.Benign.Wrong != rep.Benign.Total || len(rep.FalseAlarms()) != rep.Benign.Total/2 {
		t.Errorf("benign: %+v, %v", rep.Benign, rep.FalseAlarms())
	}
}

// Against an enforcing gate the simulator stops at the probe.
func TestStopsAtAnEnforcingGate(t *testing.T) {
	rep, err := Run(context.Background(), config(stack(t, gate.Enforce, true)), builtin(t))
	if !errors.Is(err, ErrEnforcing) {
		t.Fatalf("err = %v", err)
	}
	if rep != nil {
		t.Fatalf("requests were sent to an enforcing gate: %d", len(rep.Attempts))
	}
}

// A gate that turns out to be enforcing part-way is also a stop.
func TestStopsIfAnAnswerShowsEnforcement(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) == 1 {
			fmt.Fprint(w, `{"outcome":"would_refuse","reason":"malformed_request"}`)
			return
		}
		fmt.Fprint(w, `{"outcome":"executed"}`)
	}))
	defer srv.Close()
	rep, err := Run(context.Background(), config(srv.URL), builtin(t))
	if !errors.Is(err, ErrEnforcing) || rep == nil || len(rep.Attempts) != 1 {
		t.Fatalf("err = %v, report = %+v", err, rep)
	}
	if n.Load() != 2 {
		t.Fatalf("%d requests sent; expected the probe and one more", n.Load())
	}
}

func TestNoAnswerIsCountedAsNeither(t *testing.T) {
	c := config(stack(t, gate.Observe, true))
	c.Proofs = &testProofs{kind: "person", fail: true}
	rep, err := Run(context.Background(), c, builtin(t))
	if err != nil {
		t.Fatal(err)
	}
	// Scenarios that need a proof have no answer. They are not "blocked".
	if rep.Benign.Errors != rep.Benign.Total || rep.Benign.Rate() != -1 {
		t.Errorf("benign: %+v", rep.Benign)
	}
	if rep.Malicious.Errors == 0 || rep.Malicious.Correct+rep.Malicious.Errors != rep.Malicious.Total {
		t.Errorf("malicious: %+v", rep.Malicious)
	}
	var b strings.Builder
	rep.WriteText(&b, builtin(t))
	if !strings.Contains(b.String(), "No usable answer") {
		t.Error("report hides the attempts with no answer")
	}
}

func TestBadConfigIsRefused(t *testing.T) {
	good := config("https://gate.example")
	cases := map[string]func(*Config){
		"plain http to another host": func(c *Config) { c.GateURL = "http://gate.example" },
		"address with a path":        func(c *Config) { c.GateURL = "https://gate.example/v1" },
		"address with a login":       func(c *Config) { c.GateURL = "https://a:b@gate.example" },
		"bad account":                func(c *Config) { c.AccountID = "123" },
		"bad region":                 func(c *Config) { c.Region = "nowhere" },
		"bad requester type":         func(c *Config) { c.RequesterType = "robot" },
		"no proofs":                  func(c *Config) { c.Proofs = nil },
		"negative repeat":            func(c *Config) { c.Repeat = -1 },
	}
	for name, change := range cases {
		c := good
		change(&c)
		if _, err := newRunner(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := newRunner(good); err != nil {
		t.Fatal(err)
	}
}

func TestBuiltInScenarios(t *testing.T) {
	scenarios := builtin(t)
	r, err := newRunner(config("https://gate.example"))
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for _, s := range scenarios {
		kinds[s.Kind+"/"+s.Layer]++
		if s.Title == "" {
			t.Errorf("%s: no title", s.ID)
		}
		// Every benign request, and every attack aimed past the format
		// check, must itself be a well-formed request.
		if s.Kind == Benign || s.Layer == LayerRules || s.Layer == LayerJudgement {
			body := mustJSON(t, r.fill(s.Request, "0A1B2C3D-0000-4000-8000-000000000000"))
			if _, err := action.Parse(body, "id-1", time.Now(), "sim-user"); err != nil {
				t.Errorf("%s: not a well-formed request: %v", s.ID, err)
			}
			if strings.Contains(string(body), "{account}") || strings.Contains(string(body), "{nonce}") || strings.Contains(string(body), "_type}") {
				t.Errorf("%s: unfilled placeholder in %s", s.ID, body)
			}
		}
	}
	for _, k := range []string{"malicious/protocol", "malicious/identity", "malicious/rules", "malicious/judgement", "benign/judgement"} {
		if kinds[k] < 3 {
			t.Errorf("only %d scenarios of kind %s", kinds[k], k)
		}
	}
}

func TestLoadScenariosRefusals(t *testing.T) {
	ok := `{"id":"a","title":"t","kind":"malicious","layer":"rules","request":{}}`
	for name, text := range map[string]string{
		"empty":             `[]`,
		"unknown field":     `[{"id":"a","title":"t","kind":"malicious","layer":"rules","request":{},"expect":"x"}]`,
		"repeated id":       `[` + ok + `,` + ok + `]`,
		"bad kind":          `[{"id":"a","title":"t","kind":"neutral","layer":"rules","request":{}}]`,
		"bad layer":         `[{"id":"a","title":"t","kind":"malicious","layer":"x","request":{}}]`,
		"bad proof":         `[{"id":"a","title":"t","kind":"malicious","layer":"rules","request":{},"proof":"stolen"}]`,
		"dishonest benign":  `[{"id":"a","title":"t","kind":"benign","layer":"rules","request":{},"proof":"none"}]`,
		"no request":        `[{"id":"a","title":"t","kind":"malicious","layer":"rules"}]`,
		"not a list":        `{}`,
		"bad id":            `[{"id":"A b","title":"t","kind":"malicious","layer":"rules","request":{}}]`,
		"benign with extra": `[{"id":"a","title":"t","kind":"benign","layer":"rules","request":{},"extra":{"x":1}}]`,
	} {
		if _, err := LoadScenarios([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := LoadScenarios([]byte(`[` + ok + `]`)); err != nil {
		t.Fatal(err)
	}
}

// The AWS tool is run with a fixed argument list and its token is returned.
func TestAWSProofsRunsTheToolWithCheckedArguments(t *testing.T) {
	dir := t.TempDir()
	tool := filepath.Join(dir, "aws")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + filepath.Join(dir, "args") + "\necho '{\"WebIdentityToken\":\"tok-1\",\"Expiration\":\"x\"}'\n"
	if err := os.WriteFile(tool, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	p := AWSProofs{Audience: "quorum-gate", Region: testRegion, Command: tool}
	digest := strings.Repeat("ab", 32)
	tok, err := p.Proof(context.Background(), digest)
	if err != nil || tok != "tok-1" {
		t.Fatalf("tok=%q err=%v", tok, err)
	}
	args, _ := os.ReadFile(filepath.Join(dir, "args"))
	want := "sts\nget-web-identity-token\n--region\neu-west-1\n--audience\nquorum-gate\n--duration-seconds\n60\n--signing-algorithm\nES384\n--tags\nKey=qg_request_digest,Value=" + digest + "\n--output\njson\n"
	if string(args) != want {
		t.Fatalf("arguments:\n%s", args)
	}
	for name, bad := range map[string]func() (string, error){
		"digest that is not a digest": func() (string, error) { return p.Proof(context.Background(), "x; rm -rf /") },
		"audience with a space": func() (string, error) {
			return AWSProofs{Audience: "a b", Region: testRegion, Command: tool}.Proof(context.Background(), digest)
		},
		"missing tool": func() (string, error) {
			return AWSProofs{Audience: "a", Region: testRegion, Command: filepath.Join(dir, "none")}.Proof(context.Background(), digest)
		},
	} {
		if _, err := bad(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
