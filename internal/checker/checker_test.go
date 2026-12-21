package checker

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
	"net"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

const account = "111122223333"

var (
	gateID    = strings.Repeat("1", 64)
	simGate   = strings.Repeat("2", 64)
	ruleSet   = strings.Repeat("a", 64)
	otherRule = strings.Repeat("b", 64)
	at        = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
)

type world struct {
	t     *testing.T
	trust *Trust
	keys  map[string]ed25519.PrivateKey
	raw   map[string]any
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, keys: map[string]ed25519.PrivateKey{}}
	vs := map[string]string{}
	for _, id := range []string{"v1", "v2", "v3"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		w.keys[id] = priv
		vs[id] = base64.StdEncoding.EncodeToString(pub)
	}
	w.raw = map[string]any{"verifiers": vs, "gate": gateID, "accounts": []string{account}, "issuer": "https://keys.example.org/qg",
		"audience": "quorum-gate", "subject": "quorum-gate-checker", "role_name": "qg-gate", "token_key_id": "k1", "pending_window_days": 30}
	w.trust = w.parse(w.raw)
	return w
}

func (w *world) parse(m map[string]any) *Trust {
	b, _ := json.Marshal(m)
	tr, err := ParseTrust(b)
	if err != nil {
		w.t.Fatal(err)
	}
	return tr
}

func vault(id string) action.RawAction {
	return action.RawAction{ID: id, RequesterID: "aws-sso:u-1", RequesterType: action.Human, Category: action.BackupDeletion,
		Operation: "backup:DeleteBackupVault", AccountID: account, Region: "us-east-1",
		ResourceARN: "arn:aws:backup:us-east-1:" + account + ":backup-vault:dev-scratch", Parameters: map[string]string{},
		TicketRef: "OPS-1", RequestedAt: at}
}

func (w *world) sign(id, gate string, a action.RawAction, rs string, approve bool) verdict.Verdict {
	fp, err := a.Fingerprint()
	if err != nil {
		w.t.Fatal(err)
	}
	v, err := verdict.Sign(w.keys[id], id, gate, fp, rs, approve)
	if err != nil {
		w.t.Fatal(err)
	}
	return v
}

func (w *world) approvals(a action.RawAction, ids ...string) []verdict.Verdict {
	var out []verdict.Verdict
	for _, id := range ids {
		out = append(out, w.sign(id, gateID, a, ruleSet, true))
	}
	return out
}

func TestAMajorityForTheExactActionGetsATokenThatNamesIt(t *testing.T) {
	w := newWorld(t)
	a := vault("req-1")
	claims, err := w.trust.Claims(Request{Action: a, Verdicts: w.approvals(a, "v1", "v3")})
	if err != nil {
		t.Fatal(err)
	}
	tags := claims[rolepin.ClaimTags].(map[string]any)["principal_tags"].(map[string][]string)
	if tags[rolepin.TagOperation][0] != "backup:DeleteBackupVault" || tags[rolepin.TagTarget][0] != "backup-vault:dev-scratch" || tags[rolepin.TagRegion][0] != "us-east-1" {
		t.Errorf("labels: %v", tags)
	}
	if claims[rolepin.ClaimSessionName] != "req-1" || claims[rolepin.ClaimDuration] != 900 || claims[rolepin.ClaimRoles].([]string)[0] != "arn:aws:iam::"+account+":role/qg-gate" {
		t.Errorf("session limits: %v", claims)
	}
	// The times are the action's, not a clock's.
	if claims["iat"] != at.Unix() || claims["exp"] != at.Add(time.Minute).Unix() {
		t.Errorf("times: iat %v exp %v", claims["iat"], claims["exp"])
	}
}

func TestWhatMustNotGetAToken(t *testing.T) {
	w := newWorld(t)
	a := vault("req-1")
	other := vault("req-1")
	other.ResourceARN = "arn:aws:backup:us-east-1:" + account + ":backup-vault:prod-main"
	later := vault("req-1")
	later.RequestedAt = at.Add(time.Hour)
	outsider := newWorld(t)

	edited := w.sign("v2", gateID, a, ruleSet, false)
	edited.Approve = true
	cases := map[string]Request{
		"one approval":                        {a, w.approvals(a, "v1")},
		"the same verifier twice":             {a, w.approvals(a, "v1", "v1")},
		"approvals for another target":        {other, w.approvals(a, "v1", "v2", "v3")},
		"approvals for another time":          {later, w.approvals(a, "v1", "v2", "v3")},
		"an approval and a refusal":           {a, []verdict.Verdict{w.sign("v1", gateID, a, ruleSet, true), w.sign("v2", gateID, a, ruleSet, false)}},
		"a refusal edited into an approval":   {a, []verdict.Verdict{w.sign("v1", gateID, a, ruleSet, true), edited}},
		"asked by the simulation gate":        {a, []verdict.Verdict{w.sign("v1", simGate, a, ruleSet, true), w.sign("v2", simGate, a, ruleSet, true)}},
		"one asked by each gate":              {a, []verdict.Verdict{w.sign("v1", gateID, a, ruleSet, true), w.sign("v2", simGate, a, ruleSet, true)}},
		"split across two rule sets":          {a, []verdict.Verdict{w.sign("v1", gateID, a, ruleSet, true), w.sign("v2", gateID, a, otherRule, true)}},
		"signed by keys the image never knew": {a, outsider.approvals(a, "v1", "v2", "v3")},
		"no verdicts":                         {a, nil},
		"a flood of verdicts":                 {a, append(w.approvals(a, "v1", "v2"), make([]verdict.Verdict, 20)...)},
	}
	for name, r := range cases {
		if _, err := w.trust.Claims(r); err == nil {
			t.Errorf("%s: got a token", name)
		}
	}
	// Approved by everyone, but not something the gate performs.
	for name, change := range map[string]func(*action.RawAction){
		"an operation that is not gated": func(a *action.RawAction) {
			a.Category, a.Operation, a.ResourceARN = action.AdminRightsChange, "iam:AttachUserPolicy", "arn:aws:iam::"+account+":user/x"
		},
		"an account this checker does not serve": func(a *action.RawAction) {
			a.AccountID, a.ResourceARN = "999900001111", "arn:aws:backup:us-east-1:999900001111:backup-vault:dev-scratch"
		},
		"a target in another region than stated": func(a *action.RawAction) {
			a.ResourceARN = "arn:aws:backup:eu-west-1:" + account + ":backup-vault:dev-scratch"
		},
		"a wildcard in the target": func(a *action.RawAction) { a.ResourceARN = "arn:aws:backup:us-east-1:" + account + ":backup-vault:*" },
		"a key deletion with a short wait": func(a *action.RawAction) {
			a.Category, a.Operation = action.KeyDestruction, action.OpScheduleKeyDeletion
			a.ResourceARN = "arn:aws:kms:us-east-1:" + account + ":key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18"
			a.Parameters = map[string]string{action.ParamPendingWindow: "7"}
		},
	} {
		b := vault("req-2")
		change(&b)
		var vs []verdict.Verdict
		if fp, err := b.Fingerprint(); err == nil {
			for _, id := range []string{"v1", "v2", "v3"} {
				v, _ := verdict.Sign(w.keys[id], id, gateID, fp, ruleSet, true)
				vs = append(vs, v)
			}
		}
		if _, err := w.trust.Claims(Request{Action: b, Verdicts: vs}); err == nil {
			t.Errorf("%s: got a token", name)
		}
	}
	var none *Trust
	if _, err := none.Claims(Request{Action: a, Verdicts: w.approvals(a, "v1", "v2")}); err == nil {
		t.Error("a checker with no settings gave a token")
	}
}

func TestDoubtfulSettingsDoNotStart(t *testing.T) {
	w := newWorld(t)
	vs := w.raw["verifiers"].(map[string]string)
	bad := map[string]func(m map[string]any){
		"two verifiers": func(m map[string]any) { m["verifiers"] = map[string]string{"v1": vs["v1"], "v2": vs["v2"]} },
		"one key under two names": func(m map[string]any) {
			m["verifiers"] = map[string]string{"v1": vs["v1"], "v2": vs["v2"], "v3": vs["v1"]}
		},
		"a bad key": func(m map[string]any) {
			m["verifiers"] = map[string]string{"v1": vs["v1"], "v2": vs["v2"], "v3": "AAAA"}
		},
		"a bad verifier id": func(m map[string]any) {
			m["verifiers"] = map[string]string{"v1": vs["v1"], "v2": vs["v2"], "V 3": vs["v3"]}
		},
		"no gate":            func(m map[string]any) { m["gate"] = "" },
		"no account":         func(m map[string]any) { m["accounts"] = []string{} },
		"a wildcard account": func(m map[string]any) { m["accounts"] = []string{"*"} },
		"an http issuer":     func(m map[string]any) { m["issuer"] = "http://keys.example.org" },
		"a wildcard role":    func(m map[string]any) { m["role_name"] = "qg-*" },
		"no waiting period":  func(m map[string]any) { delete(m, "pending_window_days") },
		"no token key id":    func(m map[string]any) { delete(m, "token_key_id") },
		"an unknown setting": func(m map[string]any) { m["debug"] = true },
	}
	for name, change := range bad {
		m := map[string]any{}
		for k, v := range w.raw {
			m[k] = v
		}
		change(m)
		b, _ := json.Marshal(m)
		if _, err := ParseTrust(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseTrust([]byte(`{}{}`)); err == nil {
		t.Error("two objects accepted")
	}
}

func pair(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, der
}

func client(s *Server) *Client {
	return &Client{
		Dial: func(context.Context) (net.Conn, error) {
			a, b := net.Pipe()
			go s.ServeConn(b)
			return a, nil
		},
		Key: func(context.Context) (KeyRequest, error) {
			return KeyRequest{Region: "us-east-1", KMSKeyID: "k", Ciphertext: "QUJD", SecretAccessKey: "server-secret"}, nil
		},
	}
}

func TestOverTheWireTheKeyIsTouchedOnlyAfterApprovalAndNeverReturned(t *testing.T) {
	w := newWorld(t)
	key, der := pair(t)
	asked := 0
	s := &Server{Trust: w.trust, Decrypt: func(KeyRequest) ([]byte, error) { asked++; return der, nil }}
	c := client(s)
	a := vault("req-1")

	if _, err := c.Token(context.Background(), a, w.approvals(a, "v1")); !errors.Is(err, ErrRefused) {
		t.Fatalf("one approval: %v", err)
	}
	if asked != 0 {
		t.Fatal("the key service was asked for the key on a refused request")
	}
	tok, err := c.Token(context.Background(), a, w.approvals(a, "v2", "v3"))
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.ParseSigned(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	var claims map[string]any
	if err := parsed.Claims(&key.PublicKey, &claims); err != nil {
		t.Fatalf("the token is not signed by the released key: %v", err)
	}
	if claims["jti"] != "req-1" || parsed.Headers[0].KeyID != "k1" {
		t.Errorf("token: %v, key id %q", claims, parsed.Headers[0].KeyID)
	}
	if strings.Contains(tok, "server-secret") {
		t.Fatal("the token carries the server's credentials")
	}
	b := vault("req-2")
	if _, err := c.Token(context.Background(), b, w.approvals(b, "v1", "v2")); err != nil {
		t.Fatal(err)
	}
	if asked != 1 {
		t.Fatalf("the key service was asked %d times for one stored key", asked)
	}
}

func TestOverTheWireFailuresGiveNoToken(t *testing.T) {
	w := newWorld(t)
	a := vault("req-1")
	ok := w.approvals(a, "v1", "v2")
	_, der := pair(t)
	rsaLike := []byte("not a key")
	for name, d := range map[string]Decrypter{
		"the key service refuses":          func(KeyRequest) ([]byte, error) { return nil, errors.New("AccessDenied") },
		"the released bytes are not a key": func(KeyRequest) ([]byte, error) { return rsaLike, nil },
		"the tool panics":                  func(KeyRequest) ([]byte, error) { panic("bug") },
	} {
		tok, err := client(&Server{Trust: w.trust, Decrypt: d}).Token(context.Background(), a, ok)
		if err == nil || tok != "" || errors.Is(err, ErrRefused) {
			t.Errorf("%s: token %q, err %v", name, tok, err)
		}
	}
	s := &Server{Trust: w.trust, Decrypt: func(KeyRequest) ([]byte, error) { return der, nil }}
	// A request with a field the checker does not know is refused whole.
	x, y := net.Pipe()
	go s.ServeConn(y)
	x.Write([]byte(`{"action":{},"verdicts":[],"key":{},"skip_checks":true}` + "\n"))
	var r Reply
	json.NewDecoder(x).Decode(&r)
	if r.Token != "" || !r.Refused {
		t.Errorf("unknown field: %+v", r)
	}
	if err := (&Server{}).Serve(nil); err == nil {
		t.Error("an unconfigured checker served")
	}
}
