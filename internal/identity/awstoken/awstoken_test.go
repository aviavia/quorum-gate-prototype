package awstoken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
)

const (
	acctA    = "111111111111"
	acctB    = "222222222222"
	audience = "quorum-gate"
	userID   = "3448d448-5091-7039-2eb1-9883053ab17b"
	ssoRole  = "arn:aws:iam::111111111111:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_6bb96a3d2d6b382c"
	pipeRole = "arn:aws:iam::111111111111:role/deploy-pipeline"
)

var t0 = time.Date(2026, 12, 18, 14, 0, 0, 0, time.UTC)

// issuer is a stand-in for one account's AWS token issuer.
type issuer struct {
	srv     *httptest.Server
	ec      *ecdsa.PrivateKey
	rsa     *rsa.PrivateKey
	fetches atomic.Int32
	down    atomic.Bool
	// jwksURI overrides the key set address in the discovery document.
	jwksURI atomic.Value
	discIss atomic.Value
}

func newIssuer(t *testing.T) *issuer {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	is := &issuer{ec: ec, rsa: rk}
	is.srv = httptest.NewTLSServer(http.HandlerFunc(is.serve))
	t.Cleanup(is.srv.Close)
	return is
}

func (is *issuer) url() string { return is.srv.URL }

func (is *issuer) serve(w http.ResponseWriter, r *http.Request) {
	if is.down.Load() {
		http.Error(w, "down", http.StatusServiceUnavailable)
		return
	}
	switch r.URL.Path {
	case "/.well-known/openid-configuration":
		ju, _ := is.jwksURI.Load().(string)
		if ju == "" {
			ju = is.url() + "/.well-known/jwks.json"
		}
		di, _ := is.discIss.Load().(string)
		if di == "" {
			di = is.url()
		}
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": di, "jwks_uri": ju,
			"id_token_signing_alg_values_supported": []string{"RS256", "ES384"},
		})
	case "/.well-known/jwks.json":
		is.fetches.Add(1)
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &is.rsa.PublicKey, KeyID: "RSA_0", Algorithm: "RS256", Use: "sig"},
			{Key: &is.ec.PublicKey, KeyID: "EC384_0", Algorithm: "ES384", Use: "sig"},
		}})
	default:
		http.NotFound(w, r)
	}
}

// claims returns a single sign-on token's claims in the shape observed in
// the live check, bound to digest.
func (is *issuer) claims(digest string) map[string]any {
	iat := t0.Add(-5 * time.Second)
	return map[string]any{
		"aud": audience,
		"sub": ssoRole,
		awsNamespace: map[string]any{
			"org_id":                 "o-exampleorg1",
			"aws_account":            acctA,
			"ou_path":                []string{"o-exampleorg1/r-ab12/"},
			"request_tags":           map[string]any{DigestTag: digest},
			"original_session_exp":   "2026-12-18T18:17:08Z",
			"source_region":          "us-east-1",
			"principal_id":           ssoRole,
			"identity_store_user_id": userID,
		},
		"iss": is.url(),
		"exp": iat.Add(60 * time.Second).Unix(),
		"iat": iat.Unix(),
		"jti": "0e6e130b-4abf-449f-ae12-c364d60db6d3",
	}
}

// pipelineClaims are a plain role's claims: no person.
func (is *issuer) pipelineClaims(digest string) map[string]any {
	c := is.claims(digest)
	c["sub"] = pipeRole
	a := c[awsNamespace].(map[string]any)
	a["principal_id"] = pipeRole
	delete(a, "identity_store_user_id")
	return c
}

func (is *issuer) sign(t *testing.T, alg jose.SignatureAlgorithm, kid string, c map[string]any) string {
	if t != nil {
		t.Helper()
	}
	fail := func(err error) {
		if t == nil {
			panic(err)
		}
		t.Fatal(err)
	}
	var key any = is.ec
	if alg == jose.RS256 {
		key = is.rsa
	}
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: jose.JSONWebKey{Key: key, KeyID: kid}},
		(&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		fail(err)
	}
	tok, err := jwt.Signed(s).Claims(c).Serialize()
	if err != nil {
		fail(err)
	}
	return tok
}

func (is *issuer) es(t *testing.T, c map[string]any) string {
	if t != nil {
		t.Helper()
	}
	return is.sign(t, jose.ES384, "EC384_0", c)
}

type env struct {
	a, b *issuer
	m    *Mechanism
	now  *time.Time
}

func setup(t *testing.T) *env {
	t.Helper()
	a, b := newIssuer(t), newIssuer(t)
	now := t0
	client := a.srv.Client()
	// Trust both stand-in issuers' test certificates.
	client.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(b.srv.Certificate())
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	m, err := New(Config{
		Audience:   audience,
		Issuers:    map[string]string{acctA: a.url(), acctB: b.url()},
		HTTPClient: client,
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	return &env{a: a, b: b, m: m, now: &now}
}

const digest = "0dcda4bec1a0c0d814484364219479c893ba30ae12406d5f48fe00c3346d5299"

func TestPersonToken(t *testing.T) {
	e := setup(t)
	id, err := e.m.Verify(context.Background(), e.a.es(t, e.a.claims(digest)), digest)
	if err != nil {
		t.Fatal(err)
	}
	if !id.Person || id.ID != PersonPrefix+userID {
		t.Fatalf("got %+v", id)
	}
	if want := t0.Add(55 * time.Second); !id.Expires.Equal(want) {
		t.Fatalf("expires %v, want %v", id.Expires, want)
	}
}

func TestPipelineToken(t *testing.T) {
	e := setup(t)
	id, err := e.m.Verify(context.Background(), e.a.es(t, e.a.pipelineClaims(digest)), digest)
	if err != nil {
		t.Fatal(err)
	}
	if id.Person || id.ID != pipeRole {
		t.Fatalf("got %+v", id)
	}
}

func TestRS256Token(t *testing.T) {
	e := setup(t)
	if _, err := e.m.Verify(context.Background(), e.a.sign(t, jose.RS256, "RSA_0", e.a.claims(digest)), digest); err != nil {
		t.Fatal(err)
	}
}

// Forged identity, in every place the live check showed a requester can
// write: request labels, session tags and source identity. None of them may
// make a role token count as a person.
func TestForgedPersonFieldsAreIgnored(t *testing.T) {
	e := setup(t)
	c := e.a.pipelineClaims(digest)
	a := c[awsNamespace].(map[string]any)
	a["request_tags"] = map[string]any{
		DigestTag:                               digest,
		"identity_store_user_id":                userID,
		"sub":                                   userID,
		awsNamespace + "identity_store_user_id": userID,
	}
	a["principal_tags"] = map[string]any{"identity_store_user_id": userID}
	a["source_identity"] = "avi"
	id, err := e.m.Verify(context.Background(), e.a.es(t, c), digest)
	if err != nil {
		t.Fatal(err)
	}
	if id.Person || id.ID != pipeRole {
		t.Fatalf("forged fields were believed: %+v", id)
	}
}

func TestRefusals(t *testing.T) {
	other := strings.Repeat("a", 64)
	cases := map[string]func(e *env, c map[string]any) string{
		"wrong digest": func(e *env, c map[string]any) string {
			c[awsNamespace].(map[string]any)["request_tags"] = map[string]any{DigestTag: other}
			return ""
		},
		"no digest label": func(e *env, c map[string]any) string {
			delete(c[awsNamespace].(map[string]any), "request_tags")
			return ""
		},
		"wrong audience": func(e *env, c map[string]any) string { c["aud"] = "someone-else"; return "" },
		"two audiences":  func(e *env, c map[string]any) string { c["aud"] = []string{audience, "other"}; return "" },
		"no audience":    func(e *env, c map[string]any) string { delete(c, "aud"); return "" },
		"unknown issuer": func(e *env, c map[string]any) string { c["iss"] = "https://example.invalid"; return "" },
		"other account's issuer": func(e *env, c map[string]any) string {
			c["iss"] = e.b.url()
			return ""
		},
		"unconfigured account": func(e *env, c map[string]any) string {
			c[awsNamespace].(map[string]any)["aws_account"] = "333333333333"
			return ""
		},
		// Claims account B and its issuer, but signed with A's key.
		"signed by another account's key": func(e *env, c map[string]any) string {
			c["iss"] = e.b.url()
			a := c[awsNamespace].(map[string]any)
			a["aws_account"] = acctB
			return e.a.es(nil, c)
		},
		"expired": func(e *env, c map[string]any) string { *e.now = t0.Add(2 * time.Minute); return "" },
		"issued in the future": func(e *env, c map[string]any) string {
			c["iat"] = t0.Add(time.Minute).Unix()
			c["exp"] = t0.Add(2 * time.Minute).Unix()
			return ""
		},
		"lifetime over a minute": func(e *env, c map[string]any) string {
			c["exp"] = c["iat"].(int64) + 300
			return ""
		},
		"no expiry":   func(e *env, c map[string]any) string { delete(c, "exp"); return "" },
		"no iat":      func(e *env, c map[string]any) string { delete(c, "iat"); return "" },
		"no token id": func(e *env, c map[string]any) string { delete(c, "jti"); return "" },
		"principal differs from sub": func(e *env, c map[string]any) string {
			c["sub"] = pipeRole
			return ""
		},
		"principal in another account": func(e *env, c map[string]any) string {
			r := strings.Replace(pipeRole, acctA, acctB, 1)
			c["sub"] = r
			c[awsNamespace].(map[string]any)["principal_id"] = r
			return ""
		},
		"account root": func(e *env, c map[string]any) string {
			r := "arn:aws:iam::" + acctA + ":root"
			c["sub"] = r
			c[awsNamespace].(map[string]any)["principal_id"] = r
			return ""
		},
		"malformed directory id": func(e *env, c map[string]any) string {
			c[awsNamespace].(map[string]any)["identity_store_user_id"] = "avi"
			return ""
		},
		"unknown key id": func(e *env, c map[string]any) string { return e.a.sign(nil, jose.ES384, "EC384_9", c) },
		"key id of the other algorithm": func(e *env, c map[string]any) string {
			return e.a.sign(nil, jose.ES384, "RSA_0", c)
		},
		"tampered signature": func(e *env, c map[string]any) string {
			tok := e.a.es(nil, c)
			i := strings.LastIndex(tok, ".") + 1
			b := []byte(tok)
			if b[i] == 'A' {
				b[i] = 'B'
			} else {
				b[i] = 'A'
			}
			return string(b)
		},
		"tampered claims": func(e *env, c map[string]any) string {
			tok := e.a.es(nil, c)
			parts := strings.Split(tok, ".")
			c2 := e.a.pipelineClaims(digest)
			c2[awsNamespace].(map[string]any)["identity_store_user_id"] = userID
			body, _ := json.Marshal(c2)
			parts[1] = b64(body)
			return strings.Join(parts, ".")
		},
		"unsigned token": func(e *env, c map[string]any) string {
			body, _ := json.Marshal(c)
			return b64([]byte(`{"alg":"none","kid":"EC384_0"}`)) + "." + b64(body) + "."
		},
		"wrong typ": func(e *env, c map[string]any) string {
			s, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES384, Key: jose.JSONWebKey{Key: e.a.ec, KeyID: "EC384_0"}},
				(&jose.SignerOptions{}).WithType("at+jwt"))
			tok, _ := jwt.Signed(s).Claims(c).Serialize()
			return tok
		},
		"issuer keys unavailable": func(e *env, c map[string]any) string { e.a.down.Store(true); return "" },
		"key set on another origin": func(e *env, c map[string]any) string {
			e.a.jwksURI.Store(e.b.url() + "/.well-known/jwks.json")
			return ""
		},
		"discovery names another issuer": func(e *env, c map[string]any) string {
			e.a.discIss.Store(e.b.url())
			return ""
		},
		"not a token": func(e *env, c map[string]any) string { return "not-a-token" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			c := e.a.claims(digest)
			tok := mutate(e, c)
			if tok == "" {
				tok = e.a.es(t, c)
			}
			id, err := e.m.Verify(context.Background(), tok, digest)
			if err == nil {
				t.Fatalf("accepted: %+v", id)
			}
			t.Log(err)
		})
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestKeysAreCachedAndRefetchIsLimited(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := e.m.Verify(ctx, e.a.es(t, e.a.claims(digest)), digest); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.a.fetches.Load(); n != 1 {
		t.Fatalf("fetched keys %d times, want 1", n)
	}
	// Unknown key ids within a minute of the last fetch do not refetch.
	for i := 0; i < 5; i++ {
		e.m.Verify(ctx, e.a.sign(t, jose.ES384, "nope", e.a.claims(digest)), digest)
	}
	if n := e.a.fetches.Load(); n != 1 {
		t.Fatalf("unknown key ids caused %d fetches", n)
	}
	// After an hour the keys are fetched again.
	*e.now = t0.Add(time.Hour + time.Second)
	c := e.a.claims(digest)
	iat := e.now.Add(-time.Second)
	c["iat"], c["exp"] = iat.Unix(), iat.Add(time.Minute).Unix()
	if _, err := e.m.Verify(ctx, e.a.es(t, c), digest); err != nil {
		t.Fatal(err)
	}
	if n := e.a.fetches.Load(); n != 2 {
		t.Fatalf("fetched keys %d times, want 2", n)
	}
}

func TestStaleKeysAreNotUsedWhenIssuerIsDown(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	if _, err := e.m.Verify(ctx, e.a.es(t, e.a.claims(digest)), digest); err != nil {
		t.Fatal(err)
	}
	e.a.down.Store(true)
	*e.now = t0.Add(time.Hour + time.Second)
	c := e.a.claims(digest)
	iat := e.now.Add(-time.Second)
	c["iat"], c["exp"] = iat.Unix(), iat.Add(time.Minute).Unix()
	if _, err := e.m.Verify(ctx, e.a.es(t, c), digest); err == nil {
		t.Fatal("accepted with stale keys while the issuer was down")
	}
}

// Through identity.Checker: the token is recomputed against the request,
// matched to the requester type, and accepted once.
func TestWithChecker(t *testing.T) {
	e := setup(t)
	r := action.Request{
		RequesterType: action.Human, Category: action.BackupDeletion, Operation: "backup:DeleteRecoveryPoint",
		AccountID: acctA, Region: "us-east-1",
		ResourceARN: "arn:aws:backup:us-east-1:111111111111:recovery-point:abc",
		Parameters:  map[string]string{"BackupVaultName": "prod"}, TicketRef: "CHG-1",
	}
	d, err := r.Digest()
	if err != nil {
		t.Fatal(err)
	}
	chk, err := identity.NewChecker(e.m, func() time.Time { return *e.now })
	if err != nil {
		t.Fatal(err)
	}
	tok := e.a.es(t, e.a.claims(d))
	if _, err := chk.Verify(context.Background(), tok, r); err != nil {
		t.Fatal(err)
	}
	if _, err := chk.Verify(context.Background(), tok, r); err == nil {
		t.Fatal("replay accepted")
	}
	// A role token cannot stand behind a request that claims a person.
	if _, err := chk.Verify(context.Background(), e.a.es(t, e.a.pipelineClaims(d)), r); err == nil {
		t.Fatal("role token accepted for a person request")
	}
	// A token for this request does not authorise a changed one.
	r2 := r
	r2.Parameters = map[string]string{"BackupVaultName": "other"}
	c := e.a.claims(d)
	c["jti"] = "another"
	if _, err := chk.Verify(context.Background(), e.a.es(t, c), r2); err == nil {
		t.Fatal("token accepted for a different request")
	}
}

func TestNewRefusesBadConfig(t *testing.T) {
	good := "https://abc.tokens.sts.global.api.aws"
	bad := []Config{
		{Issuers: map[string]string{acctA: good}},
		{Audience: audience},
		{Audience: audience, Issuers: map[string]string{"12345": good}},
		{Audience: audience, Issuers: map[string]string{acctA: "http://abc.tokens.sts.global.api.aws"}},
		{Audience: audience, Issuers: map[string]string{acctA: good + "/path"}},
		{Audience: audience, Issuers: map[string]string{acctA: good + "?q=1"}},
		{Audience: audience, Issuers: map[string]string{acctA: "https://user@abc.example"}},
	}
	for i, c := range bad {
		if _, err := New(c); err == nil {
			t.Errorf("config %d accepted", i)
		}
	}
	if _, err := New(Config{Audience: audience, Issuers: map[string]string{acctA: good}}); err != nil {
		t.Fatal(err)
	}
}

func TestLoadIssuers(t *testing.T) {
	dir := t.TempDir()
	write := func(s string) string {
		p := filepath.Join(dir, "issuers.json")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	m, err := LoadIssuers(write(`[{"account":"111111111111","issuer":"https://a.example"}]`))
	if err != nil || m[acctA] != "https://a.example" {
		t.Fatalf("%v %v", m, err)
	}
	for _, s := range []string{
		`[]`,
		`[{"account":"111111111111","issuer":"https://a"},{"account":"111111111111","issuer":"https://b"}]`,
		`[{"account":"111111111111","issuer":"https://a","extra":1}]`,
		`[{"account":"111111111111","issuer":"https://a"}] []`,
	} {
		if _, err := LoadIssuers(write(s)); err == nil {
			t.Errorf("accepted %s", s)
		}
	}
}

// An ES384 signature (r, s) stays valid as (r, n-s), so a captured token
// can be re-encoded into different bytes that still verify. The copy must
// be refused as already used.
func TestAlteredCopyOfAUsedTokenIsRefused(t *testing.T) {
	e := setup(t)
	r := action.Request{
		RequesterType: action.Human, Category: action.BackupDeletion, Operation: "backup:DeleteRecoveryPoint",
		AccountID: acctA, Region: "us-east-1",
		ResourceARN: "arn:aws:backup:us-east-1:111111111111:recovery-point:abc",
		Parameters:  map[string]string{"BackupVaultName": "prod"}, TicketRef: "CHG-1",
	}
	d, err := r.Digest()
	if err != nil {
		t.Fatal(err)
	}
	tok := e.a.es(t, e.a.claims(d))
	parts := strings.Split(tok, ".")
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 96 {
		t.Fatalf("unexpected signature: %v, %d bytes", err, len(sig))
	}
	s := new(big.Int).SetBytes(sig[48:])
	s.Sub(elliptic.P384().Params().N, s).FillBytes(sig[48:])
	altered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sig)
	if altered == tok {
		t.Fatal("the token was not altered")
	}
	// The altered copy is a valid token in its own right.
	if _, err := e.m.Verify(context.Background(), altered, d); err != nil {
		t.Fatalf("the altered copy should still verify: %v", err)
	}
	chk, err := identity.NewChecker(e.m, func() time.Time { return *e.now })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := chk.Verify(context.Background(), tok, r); err != nil {
		t.Fatal(err)
	}
	if _, err := chk.Verify(context.Background(), altered, r); err == nil {
		t.Fatal("an altered copy of a used token was accepted")
	}
}
