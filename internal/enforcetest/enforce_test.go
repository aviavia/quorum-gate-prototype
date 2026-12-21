package enforcetest

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/awsconn"
	"github.com/aviavia/quorum-gate-prototype/internal/checker"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/facts/factstest"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

const account = "123456789012"

type mech struct{}

func (mech) Verify(_ context.Context, proof, digest string) (identity.Identity, error) {
	p := strings.Split(proof, "|")
	if len(p) != 3 || p[1] != digest {
		return identity.Identity{}, errors.New("bad proof")
	}
	return identity.Identity{ID: p[0], Person: true, Expires: time.Now().Add(time.Minute), ProofID: proof}, nil
}

type model struct{ approve *atomic.Bool }

func (m model) Judge(context.Context, action.RawAction) (bool, error) { return m.approve.Load(), nil }

// cloud stands in for AWS. It accepts only a token signed by the checker's
// key, as AWS does after reading the published key, and a session only
// from such an exchange. It records what the session was held to.
type cloud struct {
	pub     *ecdsa.PublicKey
	exists  bool
	calls   []string
	held    map[string]map[string][]string // session token -> labels
	reads   int
	refused int

	mu sync.Mutex
	// hold, when set, runs before a call is performed and may make it wait.
	hold func()
	// done, when set, is told of every call performed.
	done func(awsconn.Call)
}

func (c *cloud) Exists(context.Context, awsconn.Call) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reads++
	return c.exists, nil
}
func (c *cloud) PlanSelections(context.Context, string, string) ([]string, error) {
	return nil, nil
}

func (c *cloud) Exchange(_ context.Context, _, role, session, token string) (awsconn.Session, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		c.refused++
		return awsconn.Session{}, err
	}
	var claims map[string]any
	if err := t.Claims(c.pub, &claims); err != nil {
		c.refused++
		return awsconn.Session{}, err
	}
	roles, _ := claims[rolepin.ClaimRoles].([]any)
	if len(roles) != 1 || roles[0] != role || claims[rolepin.ClaimSessionName] != session {
		c.refused++
		return awsconn.Session{}, errors.New("AccessDenied")
	}
	labels := map[string][]string{}
	b, _ := json.Marshal(claims[rolepin.ClaimTags].(map[string]any)["principal_tags"])
	json.Unmarshal(b, &labels)
	s := fmt.Sprintf("session-%d", len(c.held))
	c.held[s] = labels
	return awsconn.Session{KeyID: "k", Secret: "s", Token: s}, nil
}

// Do allows a call only if it is the one the session's labels name.
func (c *cloud) Do(_ context.Context, s awsconn.Session, call awsconn.Call) (bool, error) {
	if c.hold != nil {
		c.hold()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l, ok := c.held[s.Token]
	if !ok || l[rolepin.TagOperation][0] != call.Op || !strings.HasSuffix(call.Target, ":"+l[rolepin.TagTarget][0]) || l[rolepin.TagRegion][0] != call.Region {
		return true, errors.New("AccessDeniedException")
	}
	c.calls = append(c.calls, call.Op+" "+call.Target)
	if c.done != nil {
		c.done(call)
	}
	return false, nil
}

type stack struct {
	t        *testing.T
	gate     *gate.Gate
	log      *declog.Memory
	cloud    *cloud
	conn     *awsconn.Connector
	approve  *atomic.Bool
	keyAsked *atomic.Int32
	// simVerifiers are the same verifiers as a second, simulation gate
	// would reach them: same signing keys, asked by another gate key.
	simVerifiers []*verifier.Service
	// kept so that a test can build a second gate over the same verifiers
	gatePub   ed25519.PublicKey
	identity  func() *identity.Checker
	engine    func() *policy.Engine
	verifiers []gate.Verifier
	keys      map[string]ed25519.PublicKey
	n         int
}

func newStack(t *testing.T) *stack { return newStackWith(t, []string{"v1", "v2", "v3"}, nil) }

// newStackWith builds the stack with the given verifier ids. answers, when
// given, fixes each verifier's answer; otherwise all follow st.approve.
func newStackWith(t *testing.T, ids []string, answers []bool) *stack {
	return build(t, ids, answers, factstest.Source, factstest.Source)
}

// newStackWithFacts gives the gate and the verifiers different readers.
func newStackWithFacts(t *testing.T, gateFacts, verifierFacts facts.Source) *stack {
	return build(t, []string{"v1", "v2", "v3"}, nil, gateFacts, verifierFacts)
}

func build(t *testing.T, ids []string, answers []bool, gateFacts, verifierFacts facts.Source) *stack {
	t.Helper()
	return buildEach(t, ids, answers, gateFacts, func(string) facts.Source { return verifierFacts })
}

// buildEach gives every verifier a reader of its own, as in the product.
func buildEach(t *testing.T, ids []string, answers []bool, gateFacts facts.Source, factsOf func(id string) facts.Source) *stack {
	t.Helper()
	rules, err := os.ReadFile("../../deploy/examples/rules.cedar")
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
	idc := func() *identity.Checker {
		c, err := identity.NewChecker(mech{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	st := &stack{t: t, log: &declog.Memory{}, approve: &atomic.Bool{}, keyAsked: &atomic.Int32{}}
	st.approve.Store(true)
	gatePub, gatePriv, _ := ed25519.GenerateKey(nil)
	simPub, _, _ := ed25519.GenerateKey(nil)
	keys := map[string]ed25519.PublicKey{}
	trusted := map[string]string{}
	var vs []gate.Verifier
	for i, id := range ids {
		verifierFacts := factsOf(id)
		pub, priv, _ := ed25519.GenerateKey(nil)
		m := model{st.approve}
		if answers != nil {
			fixed := &atomic.Bool{}
			fixed.Store(answers[i])
			m = model{fixed}
		}
		svc, err := verifier.New(verifier.Config{ID: id, Key: priv, Model: m, GateKey: gatePub, Identity: idc(), Policy: engine(), Facts: verifierFacts})
		if err != nil {
			t.Fatal(err)
		}
		sim, err := verifier.New(verifier.Config{ID: id, Key: priv, Model: model{st.approve}, GateKey: simPub, Identity: idc(), Policy: engine(), Facts: verifierFacts})
		if err != nil {
			t.Fatal(err)
		}
		st.simVerifiers = append(st.simVerifiers, sim)
		srv := httptest.NewServer(svc.Handler())
		t.Cleanup(srv.Close)
		c, err := verifier.NewClient(id, srv.URL, gatePriv, nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = pub
		trusted[id] = base64.StdEncoding.EncodeToString(pub)
		vs = append(vs, c)
	}

	// The checker, with its settings as they would be built into the image.
	settings, _ := json.Marshal(map[string]any{"verifiers": trusted, "gate": gateauth.KeyID(gatePub), "accounts": []string{account},
		"issuer": "https://keys.example.org/qg", "audience": "quorum-gate", "subject": "quorum-gate-checker", "role_name": "qg-gate",
		"token_key_id": "k1", "pending_window_days": 30})
	trust, err := checker.ParseTrust(settings)
	if err != nil {
		t.Fatal(err)
	}
	signing, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(signing)
	enclave := &checker.Server{Trust: trust, Decrypt: func(checker.KeyRequest) ([]byte, error) { st.keyAsked.Add(1); return der, nil }}
	client := &checker.Client{
		Dial: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go enclave.ServeConn(b)
			return a, nil
		},
		Key: func(context.Context) (checker.KeyRequest, error) {
			return checker.KeyRequest{KMSKeyID: "k", Ciphertext: "QUJD"}, nil
		},
	}

	st.cloud = &cloud{pub: &signing.PublicKey, exists: true, held: map[string]map[string][]string{}}
	st.conn, err = awsconn.New(awsconn.Config{Signer: client, AWS: st.cloud, RoleName: "qg-gate", Accounts: []string{account},
		CheckerRefused: func(err error) bool { return errors.Is(err, checker.ErrRefused) }})
	if err != nil {
		t.Fatal(err)
	}
	st.gatePub, st.identity, st.engine, st.verifiers, st.keys = gatePub, idc, engine, vs, keys
	st.gate, err = gate.New(gate.Config{Mode: gate.Enforce, GateKey: gatePub, Identity: idc(), Policy: engine(), Facts: gateFacts, Verifiers: vs, Keys: keys,
		Log: st.log, Executor: st.conn})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func body(vault string) []byte {
	return []byte(fmt.Sprintf(`{"requester_type":"human","category":"backup_deletion","operation":"backup:DeleteBackupVault",
"account_id":%q,"region":"us-east-1","resource_arn":"arn:aws:backup:us-east-1:%s:backup-vault:%s","parameters":{},"ticket_ref":"OPS-1"}`, account, account, vault))
}

func (st *stack) ask(vault string) gate.Result {
	st.t.Helper()
	b := body(vault)
	req, err := action.ParseRequest(b)
	if err != nil {
		st.t.Fatal(err)
	}
	digest, _ := req.Digest()
	st.n++
	return st.gate.Handle(context.Background(), b, fmt.Sprintf("admin-1|%s|%d", digest, st.n))
}

func (st *stack) lastReason() string {
	es, _ := st.log.Entries(context.Background())
	if err := declog.VerifyChain(es); err != nil {
		st.t.Fatal(err)
	}
	rec, err := es[len(es)-1].Record()
	if err != nil {
		st.t.Fatal(err)
	}
	return rec.Outcome + "/" + rec.Reason
}

func TestAnApprovedRequestIsPerformedOnItsTargetAndNothingElse(t *testing.T) {
	st := newStack(t)
	res := st.ask("dev-scratch")
	if res.Outcome != declog.Executed {
		t.Fatalf("outcome %s, reason %s", res.Outcome, res.Reason)
	}
	want := "backup:DeleteBackupVault arn:aws:backup:us-east-1:" + account + ":backup-vault:dev-scratch"
	if len(st.cloud.calls) != 1 || st.cloud.calls[0] != want {
		t.Fatalf("AWS calls: %v", st.cloud.calls)
	}
	for _, labels := range st.cloud.held {
		if labels[rolepin.TagTarget][0] != "backup-vault:dev-scratch" || labels[rolepin.TagOperation][0] != "backup:DeleteBackupVault" {
			t.Fatalf("the session was held to %v", labels)
		}
	}
	if got := st.lastReason(); got != declog.Executed+"/" {
		t.Fatalf("log ends with %s", got)
	}
}

func TestARefusedRequestNeverReachesTheCheckerOrAWS(t *testing.T) {
	st := newStack(t)
	st.approve.Store(false)
	if res := st.ask("dev-scratch"); res.Outcome != declog.Refused || res.Reason != gate.ReasonNoQuorum {
		t.Fatalf("%+v", res)
	}
	if st.cloud.reads != 0 || len(st.cloud.held) != 0 || st.keyAsked.Load() != 0 {
		t.Fatal("a refused request reached AWS or the signing key")
	}
}

func TestAMissingTargetIsLoggedAsThatAndNoTokenIsMade(t *testing.T) {
	st := newStack(t)
	st.cloud.exists = false
	if res := st.ask("dev-scratch"); res.Outcome != declog.ExecutionFailed || res.Reason != gate.ReasonTargetNotFound {
		t.Fatalf("%+v", res)
	}
	if len(st.cloud.held) != 0 || st.keyAsked.Load() != 0 {
		t.Fatal("a token was made for a target that does not exist")
	}
	if got := st.lastReason(); got != declog.ExecutionFailed+"/"+gate.ReasonTargetNotFound {
		t.Fatalf("log ends with %s", got)
	}
}

// genuine returns real approvals for one action, from the given verifiers.
func genuine(t *testing.T, vs []*verifier.Service, a action.RawAction, proof string) []verdict.Verdict {
	t.Helper()
	var out []verdict.Verdict
	for _, v := range vs {
		vd, err := v.Judge(context.Background(), a, proof)
		if err != nil || !vd.Approve {
			t.Fatalf("no approval: %+v %v", vd, err)
		}
		out = append(out, vd)
	}
	return out
}

func rawAction(t *testing.T, vault, id string) (action.RawAction, string) {
	t.Helper()
	req, err := action.ParseRequest(body(vault))
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := req.Digest()
	a, err := req.Action(id, time.Now(), "admin-1")
	if err != nil {
		t.Fatal(err)
	}
	return a, "admin-1|" + digest + "|" + id
}

func TestATakenOverGateCannotTurnAnApprovalIntoAnotherAction(t *testing.T) {
	st := newStack(t)
	// Real approvals for deleting dev-scratch are taken from the production
	// gate's own log. A taken-over gate presents them for prod-main.
	approved, _ := rawAction(t, "dev-scratch", "req-a")
	res := st.ask("dev-scratch")
	if res.Outcome != declog.Executed {
		t.Fatal(res)
	}
	es, _ := st.log.Entries(context.Background())
	var real []verdict.Verdict
	for _, e := range es {
		if rec, err := e.Record(); err == nil && rec.Outcome == declog.Allowed {
			real = rec.Verdicts
		}
	}
	if len(real) < 2 {
		t.Fatal("no real verdicts in the log")
	}
	calls := len(st.cloud.calls)

	swapped, _ := rawAction(t, "prod-main", res.ActionID)
	if err := st.conn.Execute(context.Background(), swapped, "", real); !errors.Is(err, awsconn.ErrCheckerRefused) {
		t.Fatalf("approvals for one vault were accepted for another: %v", err)
	}
	// The same approvals with a later time: also another action.
	replay := approved
	replay.ID = res.ActionID
	replay.RequestedAt = replay.RequestedAt.Add(time.Hour)
	if err := st.conn.Execute(context.Background(), replay, "", real); !errors.Is(err, awsconn.ErrCheckerRefused) {
		t.Fatalf("approvals were accepted for a re-timed action: %v", err)
	}
	if len(st.cloud.calls) != calls {
		t.Fatal("AWS was called")
	}
}

func TestApprovalsObtainedThroughAnotherGateOpenNothing(t *testing.T) {
	st := newStack(t)
	a, proof := rawAction(t, "prod-main", "req-sim")
	sim := genuine(t, st.simVerifiers, a, proof)
	if err := st.conn.Execute(context.Background(), a, "", sim); !errors.Is(err, awsconn.ErrCheckerRefused) {
		t.Fatalf("three real approvals asked for by a simulation gate were accepted: %v", err)
	}
	if len(st.cloud.held) != 0 || len(st.cloud.calls) != 0 || st.keyAsked.Load() != 0 {
		t.Fatal("a session or the signing key was reached")
	}
}

func TestATokenForOneTargetCannotBeSpentOnAnother(t *testing.T) {
	st := newStack(t)
	if res := st.ask("dev-scratch"); res.Outcome != declog.Executed {
		t.Fatal(res)
	}
	// Whoever holds the session tries another vault with it.
	for s := range st.cloud.held {
		denied, _ := st.cloud.Do(context.Background(), awsconn.Session{Token: s}, awsconn.Call{Op: "backup:DeleteBackupVault", Region: "us-east-1",
			Target: "arn:aws:backup:us-east-1:" + account + ":backup-vault:prod-main"})
		if !denied {
			t.Fatal("the stand-in AWS let a session act on another target; the test proves nothing")
		}
	}
}

// A fact rule holds in the gate and in every verifier, each from its own
// reading. Whoever cannot read the fact refuses.
func TestAFactRuleRefusesWhereverTheFactCannotBeRead(t *testing.T) {
	st := newStack(t)
	// The gate's own reader fails: refused by the rules, before any verifier.
	blind := *st
	g, err := gate.New(gate.Config{Mode: gate.Enforce, GateKey: st.gatePub, Identity: st.identity(), Policy: st.engine(), Verifiers: st.verifiers,
		Keys: st.keys, Log: st.log, Executor: st.conn,
		Facts: facts.SourceFunc(func(context.Context, action.RawAction) (facts.Facts, error) {
			return nil, errors.New("AWS unreachable")
		})})
	if err != nil {
		t.Fatal(err)
	}
	blind.gate = g
	if res := blind.ask("dev-scratch"); res.Outcome != declog.Refused || res.Reason != gate.ReasonRuleRefused {
		t.Fatalf("a gate that could not read the facts did not refuse by rule: %+v", res)
	}
	// The gate reads "empty"; the verifiers, reading for themselves, see a
	// vault that holds backups. A gate that lies about the facts gets
	// nowhere.
	lying := newStackWithFacts(t, factstest.Source, facts.SourceFunc(func(_ context.Context, a action.RawAction) (facts.Facts, error) {
		f := factstest.Harmless(a.ResourceARN)
		f["recovery_points_held"] = "212"
		return f, nil
	}))
	if res := lying.ask("dev-scratch"); res.Outcome != declog.Refused || res.Reason != gate.ReasonNoQuorum {
		t.Fatalf("the verifiers approved a vault their own reading shows is not empty: %+v", res)
	}
	if len(lying.cloud.calls) != 0 || lying.keyAsked.Load() != 0 {
		t.Fatal("AWS or the signing key was reached")
	}
}

// A deciding fact that no rule uses still stops the gate when it cannot
// be read: here, a key whose last use is unknown.
func TestTheGateRefusesWhenADecidingFactCannotBeRead(t *testing.T) {
	partial := facts.SourceFunc(func(_ context.Context, a action.RawAction) (facts.Facts, error) {
		f := factstest.Harmless(a.ResourceARN)
		delete(f, "last_used_days_ago")
		return f, nil
	})
	b := []byte(fmt.Sprintf(`{"requester_type":"human","category":"key_destruction","operation":"kms:DisableKey",
"account_id":%q,"region":"us-east-1","resource_arn":"arn:aws:kms:us-east-1:%s:key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18","parameters":{},"ticket_ref":"OPS-1"}`, account, account))
	req, err := action.ParseRequest(b)
	if err != nil {
		t.Fatal(err)
	}
	digest, _ := req.Digest()
	st := newStackWithFacts(t, partial, factstest.Source)
	res := st.gate.Handle(context.Background(), b, "admin-1|"+digest+"|k1")
	if res.Outcome != declog.Refused || res.Reason != gate.ReasonFactUnreadable {
		t.Fatalf("%+v", res)
	}
	es, _ := st.log.Entries(context.Background())
	rec, _ := es[len(es)-1].Record()
	if len(rec.Verdicts) != 0 || len(st.cloud.calls) != 0 {
		t.Fatal("a verifier or AWS was reached")
	}
	// With every deciding fact read, the same request goes through.
	if res := newStack(t).gate.Handle(context.Background(), b, "admin-1|"+digest+"|k2"); res.Outcome != declog.Executed {
		t.Fatalf("the same request with readable facts: %+v", res)
	}
}
