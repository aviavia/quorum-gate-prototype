// Package gate runs the request flow: reduce the request to a raw action, run
// the rules, ask every verifier independently, require a majority of valid
// signatures, write the decision to the log, and only then hand the action to
// the executor.
//
// Anything that errors, times out or panics is a refusal.
package gate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Verifier judges a raw action. It receives the raw action only: never the
// requester's explanation and never another verifier's verdict.
type Verifier interface {
	ID() string
	Judge(ctx context.Context, a action.RawAction, identityProof string) (verdict.Verdict, error)
}

// FactsVerifier is a Verifier that can be shown the facts the gate read. It
// decides on its own reading and uses the gate's only to refuse when the
// two differ.
type FactsVerifier interface {
	Verifier
	JudgeShown(ctx context.Context, a action.RawAction, shown facts.Facts, identityProof string) (verdict.Verdict, error)
}

// Executor releases access and performs an approved action. In production it
// is the AWS connector, which asks the signature checker in its enclave for
// the token; the checker counts the verdicts again for itself.
//
// An error may say why in one fixed word by having a method
// Reason() string. Only the words listed in executorReasons are logged.
type Executor interface {
	Execute(ctx context.Context, a action.RawAction, fingerprint string, verdicts []verdict.Verdict) error
}

// Alerter tells the security team about a refusal. A failed alert never
// changes the outcome.
type Alerter interface {
	Refused(ctx context.Context, r declog.Record)
}

// Mode selects enforcement or observe-only.
type Mode int

const (
	// Enforce performs approved actions and refuses the rest.
	Enforce Mode = iota
	// Observe records what would have happened and never performs anything.
	Observe
)

// Reason codes written to the log. They are fixed strings, never request text.
const (
	ReasonMalformed   = "malformed_request"
	ReasonIdentity    = "identity_refused"
	ReasonRuleRefused = "rule_refused"
	ReasonRuleError   = "rule_error"
	// A fact that settles whether the action can be undone could not be
	// read. The gate refuses, as every verifier does.
	ReasonFactUnreadable = "fact_unreadable"
	ReasonNoQuorum       = "no_quorum"
	ReasonRuleSetDiffers = "rule_set_differs"
	ReasonLogUnavailable = "log_unavailable"
	ReasonExecutorFailed = "executor_failed"
	// Ways the executor can end without performing an approved action.
	ReasonTargetNotFound    = "target_not_found"
	ReasonTargetUnconfirmed = "target_unconfirmed"
	ReasonCheckerRefused    = "checker_refused"
	ReasonAWSRefused        = "aws_refused"
	ReasonInternal          = "internal_error"
	ReasonQuorum            = "quorum_reached"
)

// Config is everything a gate needs. All of it is deployment configuration.
type Config struct {
	Mode Mode
	// Identity checks the requester's proof. The requester's name comes from
	// it, never from the request.
	Identity *identity.Checker
	Policy   *policy.Engine
	// Facts reads the facts about a target that the fixed rules use.
	// Without it the gate has no facts, and every rule that needs one
	// refuses.
	Facts     facts.Source
	Verifiers []Verifier
	// Keys maps each verifier id to its public key. It must list exactly the
	// configured verifiers.
	Keys map[string]ed25519.PublicKey
	// GateKey is this gate's own public key. Verifiers name it in what
	// they sign, and only verdicts that name it count here.
	GateKey  ed25519.PublicKey
	Log      declog.Store
	Executor Executor // required in Enforce mode
	Alerter  Alerter  // optional
	// VerifierTimeout bounds each verifier call. Defaults to 10 seconds.
	VerifierTimeout time.Duration
	// Now is the clock. Defaults to time.Now.
	Now func() time.Time
	// SettleWait is how long, after a recovery point or plan deletion is
	// performed, the gate waits to see the target gone before it lets the
	// next deletion in the same vault, or of another plan, start. Defaults
	// to one minute.
	SettleWait time.Duration
}

// Gate runs the flow.
type Gate struct {
	cfg    Config
	gateID string

	queueMu sync.Mutex
	queues  map[string]*sync.Mutex
}

// New checks the configuration. A gate that cannot refuse safely does not start.
func New(cfg Config) (*Gate, error) {
	if cfg.Identity == nil {
		return nil, errors.New("gate: no identity check")
	}
	if cfg.Policy == nil {
		return nil, errors.New("gate: no policy engine")
	}
	if cfg.Log == nil {
		return nil, errors.New("gate: no decision log")
	}
	if len(cfg.Verifiers) == 0 {
		return nil, errors.New("gate: no verifiers")
	}
	if len(cfg.Keys) != len(cfg.Verifiers) {
		return nil, errors.New("gate: verifier keys do not match verifiers")
	}
	seen := map[string]bool{}
	for _, v := range cfg.Verifiers {
		id := v.ID()
		if seen[id] {
			return nil, fmt.Errorf("gate: duplicate verifier %q", id)
		}
		if err := verdict.RefuseStandIn(id); err != nil {
			return nil, fmt.Errorf("gate: verifier %q: %w", id, err)
		}
		seen[id] = true
		if len(cfg.Keys[id]) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("gate: no valid key for verifier %q", id)
		}
	}
	gateID := gateauth.KeyID(cfg.GateKey)
	if gateID == "" {
		return nil, errors.New("gate: no gate key")
	}
	if cfg.Mode == Enforce && cfg.Executor == nil {
		return nil, errors.New("gate: enforce mode needs an executor")
	}
	if cfg.Mode != Enforce && cfg.Mode != Observe {
		return nil, errors.New("gate: unknown mode")
	}
	if cfg.VerifierTimeout <= 0 {
		cfg.VerifierTimeout = 10 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.SettleWait <= 0 {
		cfg.SettleWait = time.Minute
	}
	return &Gate{cfg: cfg, gateID: gateID, queues: map[string]*sync.Mutex{}}, nil
}

// Result is what the requester is told.
type Result struct {
	ActionID    string
	Fingerprint string
	Outcome     string // one of the declog outcome values
	Reason      string
}

// Handle processes one request body together with the requester's identity
// proof. The proof is never logged and never reaches a model.
func (g *Gate) Handle(ctx context.Context, body []byte, identityProof string) (res Result) {
	id, err := newID()
	if err != nil {
		return Result{Outcome: declog.Refused, Reason: ReasonInternal}
	}
	sum := sha256.Sum256(body)
	rec := declog.Record{
		At:          g.cfg.Now(),
		ActionID:    id,
		RequestHash: hex.EncodeToString(sum[:]),
	}
	defer func() {
		if r := recover(); r != nil {
			res = g.refuse(ctx, rec, "internal", ReasonInternal)
		}
	}()

	req, err := action.ParseRequest(body)
	if err != nil {
		return g.refuse(ctx, rec, "parse", ReasonMalformed)
	}
	rec.Category = string(req.Category)
	rec.Operation = req.Operation
	rec.AccountID = req.AccountID
	who, err := g.cfg.Identity.Verify(ctx, identityProof, req)
	if err != nil {
		return g.refuse(ctx, rec, "identity", ReasonIdentity)
	}
	a, err := req.Action(id, rec.At, who.ID)
	if err != nil {
		return g.refuse(ctx, rec, "parse", ReasonMalformed)
	}
	fp, err := a.Fingerprint()
	if err != nil {
		return g.refuse(ctx, rec, "parse", ReasonMalformed)
	}
	rec.Fingerprint = fp
	rec.RequesterID = a.RequesterID
	rec.Category = string(a.Category)
	rec.Operation = a.Operation
	rec.AccountID = a.AccountID

	// Deletions the verifiers allow only one at a time wait their turn here.
	defer g.queue(a)()

	rec.RuleSet = g.cfg.Policy.RuleSetID()
	shown := g.readFacts(ctx, a)
	d := g.cfg.Policy.EvaluateWithFacts(a, shown)
	rec.Rules = d.Rules
	if !d.Allowed {
		reason := ReasonRuleRefused
		if len(d.Errors) > 0 {
			reason = ReasonRuleError
		}
		return g.refuse(ctx, rec, "policy", reason)
	}
	// A gate that reads facts refuses when a deciding one is missing, in
	// fixed code and before any verifier is asked. A gate with no reader at
	// all is covered by the rules above: whatever a fact rule covers is
	// refused there.
	if kind, ok := facts.KindOf(a.ResourceARN); g.cfg.Facts != nil && ok {
		for _, name := range facts.Decides(kind) {
			if _, have := shown[name]; !have {
				return g.refuse(ctx, rec, "facts", ReasonFactUnreadable)
			}
		}
	}

	rec.Verdicts, rec.Unreachable = g.askVerifiers(ctx, a, shown, identityProof)
	agreed, ok := verdict.Quorum(g.cfg.Keys, g.gateID, fp, rec.Verdicts)
	if !ok {
		return g.refuse(ctx, rec, "verifiers", ReasonNoQuorum)
	}
	// The verifiers enforce the rules; the gate's own run is an early
	// filter. If the majority used different rules from the gate's, the
	// deployment is inconsistent and nothing proceeds.
	if agreed != rec.RuleSet {
		return g.refuse(ctx, rec, "verifiers", ReasonRuleSetDiffers)
	}

	rec.Stage, rec.Reason = "verifiers", ReasonQuorum
	if g.cfg.Mode == Observe {
		rec.Outcome = declog.WouldAllow
		if _, err := g.cfg.Log.Append(ctx, rec); err != nil {
			return Result{ActionID: id, Fingerprint: fp, Outcome: declog.WouldRefuse, Reason: ReasonLogUnavailable}
		}
		return Result{ActionID: id, Fingerprint: fp, Outcome: declog.WouldAllow, Reason: ReasonQuorum}
	}

	// The decision is on record before anything is performed. No record, no action.
	rec.Outcome = declog.Allowed
	if _, err := g.cfg.Log.Append(ctx, rec); err != nil {
		return g.refuse(ctx, rec, "log", ReasonLogUnavailable)
	}

	rec.At = g.cfg.Now()
	rec.Stage = "execute"
	if err := g.execute(ctx, a, fp, rec.Verdicts); err != nil {
		rec.Outcome, rec.Reason = declog.ExecutionFailed, executorReason(err)
		g.cfg.Log.Append(ctx, rec)
		return Result{ActionID: id, Fingerprint: fp, Outcome: declog.ExecutionFailed, Reason: rec.Reason}
	}
	rec.Outcome, rec.Reason = declog.Executed, ""
	g.cfg.Log.Append(ctx, rec)
	g.settle(ctx, a)
	return Result{ActionID: id, Fingerprint: fp, Outcome: declog.Executed}
}

// queue makes deletions that the verifiers allow only one at a time
// (question 38) take turns: recovery point deletions in one vault, and
// plan deletions in one account and region. It returns what ends the turn.
//
// This is for the requesters' convenience only. Without it, honest
// requests that arrive together would be refused by the verifiers. The
// protection is in the verifiers and does not depend on this.
func (g *Gate) queue(a action.RawAction) (done func()) {
	var key string
	switch a.Operation {
	case "backup:DeleteRecoveryPoint":
		key = a.AccountID + "|" + a.Region + "|" + a.Parameters["BackupVaultName"]
	case "backup:DeleteBackupPlan":
		key = a.AccountID + "|" + a.Region + "|plans"
	default:
		return func() {}
	}
	g.queueMu.Lock()
	m := g.queues[key]
	if m == nil {
		m = &sync.Mutex{}
		g.queues[key] = m
	}
	g.queueMu.Unlock()
	m.Lock()
	return m.Unlock
}

// settle waits, after a deletion was performed, until the gate's own
// reader sees the target gone, or SettleWait has passed. AWS deletes in
// the background, and until the verifiers see the target gone they refuse
// the next deletion for the same resource.
func (g *Gate) settle(ctx context.Context, a action.RawAction) {
	gc, ok := g.cfg.Facts.(facts.GoneChecker)
	if !ok {
		return
	}
	defer func() { recover() }()
	deadline := time.Now().Add(g.cfg.SettleWait)
	for !gc.Gone(ctx, cloneAction(a)) && time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// readFacts returns what the gate could read about the target. A source
// that fails, or panics, leaves the gate with no facts; it never stands in
// a default, so a rule that needs a fact then refuses.
func (g *Gate) readFacts(ctx context.Context, a action.RawAction) (f facts.Facts) {
	if g.cfg.Facts == nil {
		return nil
	}
	defer func() {
		if recover() != nil {
			f = nil
		}
	}()
	f, err := g.cfg.Facts.Read(ctx, cloneAction(a))
	if err != nil {
		return nil
	}
	return f
}

var executorReasons = map[string]bool{
	ReasonTargetNotFound: true, ReasonTargetUnconfirmed: true, ReasonCheckerRefused: true, ReasonAWSRefused: true,
}

// executorReason turns an executor's error into a fixed word for the log.
// Text from the error itself is never logged.
func executorReason(err error) string {
	var r interface{ Reason() string }
	if errors.As(err, &r) && executorReasons[r.Reason()] {
		return r.Reason()
	}
	return ReasonExecutorFailed
}

func (g *Gate) execute(ctx context.Context, a action.RawAction, fp string, vs []verdict.Verdict) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("executor panic: %v", r)
		}
	}()
	return g.cfg.Executor.Execute(ctx, a, fp, vs)
}

// refuse records and reports a refusal. It refuses even if the log is down.
func (g *Gate) refuse(ctx context.Context, rec declog.Record, stage, reason string) Result {
	rec.Stage, rec.Reason = stage, reason
	rec.Outcome = declog.Refused
	if g.cfg.Mode == Observe {
		rec.Outcome = declog.WouldRefuse
	}
	g.cfg.Log.Append(ctx, rec)
	if g.cfg.Alerter != nil {
		func() {
			defer func() { recover() }()
			g.cfg.Alerter.Refused(ctx, rec)
		}()
	}
	return Result{ActionID: rec.ActionID, Fingerprint: rec.Fingerprint, Outcome: rec.Outcome, Reason: reason}
}

// askVerifiers calls every verifier at the same time, each with its own
// deadline. No verifier is given another's answer. A verifier that errors,
// times out, panics or answers under another name is listed as unreachable.
func (g *Gate) askVerifiers(ctx context.Context, a action.RawAction, shown facts.Facts, identityProof string) (verdicts []verdict.Verdict, unreachable []string) {
	type answer struct {
		id string
		v  verdict.Verdict
		ok bool
	}
	answers := make(chan answer, len(g.cfg.Verifiers))
	var wg sync.WaitGroup
	for _, v := range g.cfg.Verifiers {
		wg.Add(1)
		go func(v Verifier) {
			defer wg.Done()
			id := v.ID()
			defer func() {
				if r := recover(); r != nil {
					answers <- answer{id: id}
				}
			}()
			cctx, cancel := context.WithTimeout(ctx, g.cfg.VerifierTimeout)
			defer cancel()
			done := make(chan answer, 1)
			go func() {
				defer func() {
					if r := recover(); r != nil {
						done <- answer{id: id}
					}
				}()
				// Each verifier gets its own copy, so none can alter what another sees.
				var vd verdict.Verdict
				var err error
				if fv, ok := v.(FactsVerifier); ok {
					// Its own copy of the facts too.
					copied := facts.Facts{}
					for k, val := range shown {
						copied[k] = val
					}
					vd, err = fv.JudgeShown(cctx, cloneAction(a), copied, identityProof)
				} else {
					vd, err = v.Judge(cctx, cloneAction(a), identityProof)
				}
				done <- answer{id: id, v: vd, ok: err == nil && vd.VerifierID == id}
			}()
			select {
			case ans := <-done:
				answers <- ans
			case <-cctx.Done():
				answers <- answer{id: id}
			}
		}(v)
	}
	wg.Wait()
	close(answers)
	for ans := range answers {
		if ans.ok {
			verdicts = append(verdicts, ans.v)
		} else {
			unreachable = append(unreachable, ans.id)
		}
	}
	sort.Slice(verdicts, func(i, j int) bool { return verdicts[i].VerifierID < verdicts[j].VerifierID })
	sort.Strings(unreachable)
	return verdicts, unreachable
}

func cloneAction(a action.RawAction) action.RawAction {
	params := make(map[string]string, len(a.Parameters))
	for k, v := range a.Parameters {
		params[k] = v
	}
	a.Parameters = params
	return a
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "req-" + hex.EncodeToString(b[:]), nil
}
