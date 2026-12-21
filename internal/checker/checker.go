// Package checker is the signature checker: the enforcement point of the
// gate. It runs inside an AWS Nitro enclave. Given one raw action and the
// verifiers' signed verdicts, it confirms that a majority of the known
// verifiers approved exactly that action, under one rule set, when asked by
// the production gate. Only then does it write the token that AWS will
// exchange for a session held to that one operation on that one target.
//
// It is kept as small as it can be. It makes no network call, reads no
// clock and holds no state between requests. Everything it trusts is in a
// settings file built into the enclave image, so the image's measurement
// covers it: the server outside cannot change which verifiers count.
//
// No cryptography is implemented here. Verdict signatures are Ed25519 from
// the Go standard library (package verdict); the token is signed with
// go-jose (package rolepin).
package checker

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Trust is everything the checker trusts. It is fixed when the enclave
// image is built. Nothing in it is secret.
type Trust struct {
	// Verifiers maps each verifier's id to its Ed25519 public key, base64.
	Verifiers map[string]string `json:"verifiers"`
	// Gate is the production gate's key id (gateauth.KeyID). Verdicts
	// asked for by any other gate count for nothing.
	Gate string `json:"gate"`
	// Accounts are the AWS accounts whose privileged role a token may be
	// for.
	Accounts []string `json:"accounts"`
	// The token settings, exactly as the role's trust policy expects them.
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	Subject  string `json:"subject"`
	RoleName string `json:"role_name"`
	// TokenKeyID names the signing key at the published key address.
	TokenKeyID string `json:"token_key_id"`
	// PendingWindowDays is the one waiting period a key deletion may use.
	PendingWindowDays int `json:"pending_window_days"`

	keys map[string]ed25519.PublicKey
}

// MinVerifiers is the fewest verifiers a checker will start with. With
// fewer than three, one verifier alone is the majority or a tie.
const MinVerifiers = 3

var (
	hex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	keyIDRe   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
)

// ParseTrust reads and checks the settings. Unknown fields, a missing
// field or a bad key refuse the whole file: a checker with doubtful
// settings must not start.
func ParseTrust(b []byte) (*Trust, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var t Trust
	if err := dec.Decode(&t); err != nil || dec.More() {
		return nil, errors.New("checker settings: not one well-formed object")
	}
	if len(t.Verifiers) < MinVerifiers {
		return nil, fmt.Errorf("checker settings: at least %d verifiers are required", MinVerifiers)
	}
	t.keys = map[string]ed25519.PublicKey{}
	seen := map[string]bool{}
	for id, enc := range t.Verifiers {
		raw, err := base64.StdEncoding.DecodeString(enc)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("checker settings: verifier %q has no valid key", id)
		}
		// Two names for one key would let one verifier vote twice.
		if seen[enc] {
			return nil, errors.New("checker settings: two verifiers share a key")
		}
		seen[enc] = true
		t.keys[id] = ed25519.PublicKey(raw)
	}
	if !hex64Re.MatchString(t.Gate) {
		return nil, errors.New("checker settings: no production gate")
	}
	if len(t.Accounts) == 0 {
		return nil, errors.New("checker settings: no account")
	}
	for _, a := range t.Accounts {
		if !accountRe.MatchString(a) {
			return nil, errors.New("checker settings: invalid account")
		}
		// The role policies for every account must be well formed too.
		if _, err := rolepin.TrustPolicy(t.role(a)); err != nil {
			return nil, fmt.Errorf("checker settings: %w", err)
		}
	}
	if !keyIDRe.MatchString(t.TokenKeyID) {
		return nil, errors.New("checker settings: no token key id")
	}
	if t.PendingWindowDays < 7 || t.PendingWindowDays > 30 {
		return nil, errors.New("checker settings: the waiting period must be stated, 7 to 30 days")
	}
	for id := range t.keys {
		if !verdict.ValidVerifierID(id) {
			return nil, fmt.Errorf("checker settings: invalid verifier id %q", id)
		}
		if err := verdict.RefuseStandIn(id); err != nil {
			return nil, fmt.Errorf("checker settings: verifier %q: %w", id, err)
		}
	}
	return &t, nil
}

func (t *Trust) role(account string) rolepin.Config {
	return rolepin.Config{AccountID: account, Issuer: t.Issuer, Audience: t.Audience, Subject: t.Subject, RoleName: t.RoleName, PendingWindowDays: t.PendingWindowDays}
}

// Request is what the gate hands the checker: the action and every verdict
// it collected. The gate's own count is not trusted; the checker counts
// again.
type Request struct {
	Action   action.RawAction  `json:"action"`
	Verdicts []verdict.Verdict `json:"verdicts"`
}

// ErrNoQuorum means the verdicts do not amount to an approval.
var ErrNoQuorum = errors.New("no majority of valid approvals for this exact action from the production gate")

// Claims decides. It returns the token's contents only when a majority of
// the known verifiers validly approved exactly this action, all naming one
// rule set, all asked by the production gate, and the action is one of the
// gated operations in an account this checker serves.
//
// The token's times come from the action, whose request time is inside the
// fingerprint the verifiers signed. The enclave's own clock is not read.
func (t *Trust) Claims(r Request) (map[string]any, error) {
	if t == nil || len(t.keys) < MinVerifiers {
		return nil, errors.New("checker: no settings")
	}
	if err := r.Action.Validate(); err != nil {
		return nil, fmt.Errorf("checker: invalid action: %w", err)
	}
	fp, err := r.Action.Fingerprint()
	if err != nil {
		return nil, fmt.Errorf("checker: %w", err)
	}
	if len(r.Verdicts) > 4*len(t.keys) {
		return nil, errors.New("checker: too many verdicts")
	}
	if _, ok := verdict.Quorum(t.keys, t.Gate, fp, r.Verdicts); !ok {
		return nil, ErrNoQuorum
	}
	served := false
	for _, a := range t.Accounts {
		served = served || a == r.Action.AccountID
	}
	if !served {
		return nil, errors.New("checker: the action is for an account this checker does not serve")
	}
	return rolepin.Claims(t.role(r.Action.AccountID), r.Action, r.Action.RequestedAt)
}

// Token decides and, on approval, signs.
func (t *Trust) Token(r Request, key *ecdsa.PrivateKey) (string, error) {
	if key == nil {
		return "", errors.New("checker: no signing key")
	}
	claims, err := t.Claims(r)
	if err != nil {
		return "", err
	}
	return signClaims(claims, key, t.TokenKeyID)
}

func signClaims(claims map[string]any, key *ecdsa.PrivateKey, keyID string) (string, error) {
	return rolepin.Sign(claims, key, keyID)
}
