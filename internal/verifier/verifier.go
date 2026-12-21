// Package verifier is one independent verifier: it asks one model to judge a
// raw action and signs the answer with its own key.
//
// Before asking its model, a verifier runs the fixed rules itself, with the
// same rule engine the gate uses and no model involved, and refuses if any
// rule fails. Its signature names the rule set it ran. This is what enforces
// the rules: a caller that skipped the gate still meets them here, at a
// majority of independent verifiers.
//
// A verifier never trusts the gate's fingerprint. It recomputes the
// fingerprint from the action it was shown, so its signature covers exactly
// what its model judged. It sees only the structured raw action; there is no
// field through which a requester's explanation could reach the model.
//
// Fail closed: if the model errors, times out or declines to answer, the
// verifier returns an error and no verdict. The gate counts that as
// unreachable, never as approval.
package verifier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Model is one vendor's model behind a small adapter. Judge returns true only
// when the model approves the action. Any error means there is no answer.
// An adapter must not fall back to a different model.
type Model interface {
	Judge(ctx context.Context, a action.RawAction) (approve bool, err error)
}

// DefaultMaxClockSkew is how far an action's request time may be from this
// verifier's clock. The role token takes its time from the action, so this
// check is what keeps a stale or post-dated action from being approved.
const DefaultMaxClockSkew = 2 * time.Minute

// MaxClockSkewLimit is the largest allowance a verifier will start with.
// An approval can be used for the allowance, plus the token's minute, plus
// the 15-minute session. The hold that keeps two copies of one resource
// from being deleted together lasts 30 minutes (factread.HoldFor) and must
// outlast every approval, so the allowance cannot be set freely.
const MaxClockSkewLimit = 5 * time.Minute

// Config is everything one verifier needs. Nothing in it is shared with
// another verifier.
type Config struct {
	ID    string
	Key   ed25519.PrivateKey
	Model Model
	// GateKey is the gate's public key. Requests over HTTP are accepted only
	// with the gate's signature.
	GateKey ed25519.PublicKey
	// Identity checks the requester's proof for this verifier, independently
	// of the gate.
	Identity *identity.Checker
	// Policy is this verifier's own copy of the fixed rules.
	Policy *policy.Engine
	// Facts is this verifier's own reader of facts about a target. It is
	// never the gate's. Without it the verifier has no facts, and every
	// rule that needs one refuses.
	Facts        facts.Source
	MaxClockSkew time.Duration    // zero means DefaultMaxClockSkew
	Now          func() time.Time // nil means time.Now
}

// Service judges raw actions and signs the result.
type Service struct {
	id      string
	key     ed25519.PrivateKey
	model   Model
	gateKey ed25519.PublicKey
	gateID  string
	ident   *identity.Checker
	policy  *policy.Engine
	facts   facts.Source
	ruleSet string
	maxSkew time.Duration
	now     func() time.Time
}

// New checks the configuration. A verifier with a missing part does not start.
func New(c Config) (*Service, error) {
	if c.Model == nil {
		return nil, errors.New("verifier: no model")
	}
	if err := verdict.RefuseStandIn(c.ID); err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}
	if len(c.Key) != ed25519.PrivateKeySize {
		return nil, errors.New("verifier: invalid signing key")
	}
	if len(c.GateKey) != ed25519.PublicKeySize {
		return nil, errors.New("verifier: no gate public key")
	}
	if c.Identity == nil {
		return nil, errors.New("verifier: no identity check")
	}
	if c.Policy == nil {
		return nil, errors.New("verifier: no rules")
	}
	ruleSet := c.Policy.RuleSetID()
	// Signing a dummy verdict validates the id with the same rule the
	// signature uses.
	if _, err := verdict.Sign(c.Key, c.ID, gateauth.KeyID(c.GateKey), fmt.Sprintf("%064x", 0), ruleSet, false); err != nil {
		return nil, fmt.Errorf("verifier: %w", err)
	}
	if c.MaxClockSkew < 0 {
		return nil, errors.New("verifier: negative clock skew")
	}
	if c.MaxClockSkew > MaxClockSkewLimit {
		return nil, errors.New("verifier: the clock allowance may be at most 5 minutes")
	}
	if c.MaxClockSkew == 0 {
		c.MaxClockSkew = DefaultMaxClockSkew
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return &Service{id: c.ID, key: c.Key, model: c.Model, gateKey: c.GateKey, gateID: gateauth.KeyID(c.GateKey), ident: c.Identity, policy: c.Policy, facts: c.Facts, ruleSet: ruleSet, maxSkew: c.MaxClockSkew, now: c.Now}, nil
}

// ID is the verifier's name, which is part of every signature it makes.
func (s *Service) ID() string { return s.id }

// RuleSet identifies the fixed rules this verifier enforces.
func (s *Service) RuleSet() string { return s.ruleSet }

// Judge validates the action, confirms who is asking, runs the fixed rules,
// asks the model and signs the answer. The identity proof is checked here
// and goes no further: it is never given to the model. A signed
// refusal is a normal result. An error means no verdict at all.
func (s *Service) Judge(ctx context.Context, a action.RawAction, identityProof string) (verdict.Verdict, error) {
	return s.JudgeShown(ctx, a, nil, identityProof)
}

// JudgeShown is Judge with the facts the gate says it read. The verifier
// never decides on them: it reads the facts itself, and uses the gate's
// only to refuse when a deciding fact differs from its own reading.
func (s *Service) JudgeShown(ctx context.Context, a action.RawAction, shown facts.Facts, identityProof string) (v verdict.Verdict, err error) {
	defer func() {
		if r := recover(); r != nil {
			v, err = verdict.Verdict{}, errors.New("verifier: internal error")
		}
	}()
	if err := a.Validate(); err != nil {
		return verdict.Verdict{}, fmt.Errorf("verifier: invalid action: %w", err)
	}
	fp, err := a.Fingerprint()
	if err != nil {
		return verdict.Verdict{}, fmt.Errorf("verifier: fingerprint: %w", err)
	}
	// The requester named in the action must be the one the proof
	// identifies, for exactly this request. A gate that invents a requester
	// or reuses a proof is refused here.
	// One line per judgement says which step decided. It names the
	// action's fingerprint and nothing the requester wrote.
	decided := func(step string) { log.Printf("verifier %s: action %.16s: %s", s.id, fp, step) }
	// One deletion per resource at a time. The hold is taken before the
	// facts are read, so that no other deletion for the same resource can
	// be approved between this verifier's reading and its answer. It is
	// kept only if this verifier approves.
	var holdErr error
	if h, ok := s.facts.(facts.Holder); ok {
		var release func(bool)
		if release, holdErr = h.Hold(ctx, a); holdErr == nil {
			defer func() { release(err == nil && v.Approve) }()
		}
	}
	// This verifier's own reading of the facts. What cannot be read stays
	// absent; no default is put in its place. The fingerprint of what was
	// read goes into every verdict below.
	var known facts.Facts
	digest := verdict.NoFacts
	if s.facts != nil {
		if f, err := s.facts.Read(ctx, a); err == nil && f.Validate() == nil {
			known = f
		}
		digest = facts.Digest(known)
	}
	sign := func(approve bool) (verdict.Verdict, error) {
		return verdict.SignWithFacts(s.key, s.id, s.gateID, fp, s.ruleSet, digest, approve)
	}
	who, err := s.ident.Verify(ctx, identityProof, a.Request())
	if err != nil || who.ID != a.RequesterID {
		decided("refused: the identity proof did not match")
		return sign(false)
	}
	// From here on the requester is known to be who the action says. Every
	// decision is added to this verifier's own record, if it keeps one.
	// Before this point it is not: a request with a false name must not
	// write itself into that requester's history.
	plain := sign
	sign = func(approve bool) (verdict.Verdict, error) {
		if rec, ok := s.facts.(facts.Recorder); ok {
			rec.Record(ctx, a, approve)
		}
		return plain(approve)
	}
	if holdErr != nil {
		decided("refused: " + holdErr.Error())
		return sign(false)
	}
	// The fixed rules come next and involve no model. A failed or errored
	// rule is a signed refusal.
	if d := s.policy.EvaluateWithFacts(a, known); !d.Allowed {
		decided("refused by the fixed rules")
		return sign(false)
	}
	// A verifier that reads facts refuses, in fixed code, when a fact that
	// settles whether the action can be undone could not be read, or when
	// its own reading differs from what the gate showed.
	if kind, ok := facts.KindOf(a.ResourceARN); s.facts != nil && ok {
		for _, name := range facts.Decides(kind) {
			own, have := known[name]
			if !have {
				decided("refused: a deciding fact could not be read: " + name)
				return sign(false)
			}
			if theirs, told := shown[name]; told && theirs != own {
				decided("refused: a deciding fact differs from what the gate showed: " + name)
				return sign(false)
			}
		}
	}
	// A request time far from this verifier's own clock is refused without
	// asking the model.
	gap := s.now().Sub(a.RequestedAt)
	if gap < 0 {
		gap = -gap
	}
	if gap > s.maxSkew {
		decided("refused: request time too far from this verifier's clock")
		return sign(false)
	}
	// The model is shown this verifier's own facts, never the gate's.
	var approve bool
	if fm, ok := s.model.(FactsModel); ok && known != nil {
		var ans Answer
		ans, err = fm.JudgeWithFacts(ctx, a, known)
		approve = ans.Approve
	} else {
		approve, err = s.model.Judge(ctx, a)
	}
	if err != nil {
		decided("no verdict: " + err.Error())
		return verdict.Verdict{}, fmt.Errorf("verifier: model gave no answer: %w", err)
	}
	decided(map[bool]string{true: "the model approved", false: "the model refused"}[approve])
	return sign(approve)
}

// LoadKey reads an Ed25519 private key from a PEM file in PKCS#8 form, the
// format written by `openssl genpkey -algorithm ed25519`. The file must not
// be readable by group or others.
func LoadKey(path string) (ed25519.PrivateKey, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("signing key: file is readable by group or others")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return nil, errors.New("signing key: expected one PKCS#8 PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("signing key: not a valid PKCS#8 key")
	}
	key, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("signing key: not an Ed25519 key")
	}
	return key, nil
}

// LoadPublicKey reads a verifier's Ed25519 public key from a PEM file in
// PKIX form, the format written by `openssl pkey -pubout`.
func LoadPublicKey(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("public key: %w", err)
	}
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("public key: expected one PKIX PEM block")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, errors.New("public key: not a valid PKIX key")
	}
	key, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key: not an Ed25519 key")
	}
	return key, nil
}
