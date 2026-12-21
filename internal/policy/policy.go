// Package policy is the deterministic rules engine. It evaluates customer
// rules written in Cedar against a raw action.
//
// It makes no model calls and no network calls. It fails closed: no rules, no
// matching permit, any forbid, any rule that errors, or any panic is a
// refusal.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"

	cedar "github.com/cedar-policy/cedar-go"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// Decision is the outcome of evaluating the rules for one action.
type Decision struct {
	Allowed bool
	// Rules lists the ids of the rules that determined the outcome.
	Rules []string
	// Errors lists rules that failed to evaluate. Any entry forces a refusal.
	Errors []string
}

// Engine holds one parsed, immutable set of rules.
type Engine struct {
	set *cedar.PolicySet
	id  string
}

const ruleSetDomain = "quorum-gate/rule-set/v1\n"

// RuleSetID identifies the exact rule text this engine was built from: a
// SHA-256 over the bytes, in hex. Two engines agree on it only if their rule
// files are byte-for-byte the same. A nil engine has no id.
func (e *Engine) RuleSetID() string {
	if e == nil {
		return ""
	}
	return e.id
}

// New parses rule text. Unparseable or empty rules are an error, so a gate
// can never start with rules that silently mean something else.
func New(rules []byte) (*Engine, error) {
	set, err := cedar.NewPolicySetFromBytes("rules.cedar", rules)
	if err != nil {
		return nil, fmt.Errorf("parse rules: %w", err)
	}
	if len(set.Map()) == 0 {
		return nil, errors.New("no rules defined")
	}
	sum := sha256.Sum256(append([]byte(ruleSetDomain), rules...))
	return &Engine{set: set, id: hex.EncodeToString(sum[:])}, nil
}

// Evaluate runs the rules against the action with no facts about its
// target. A rule that needs a fact then does not allow.
func (e *Engine) Evaluate(a action.RawAction) Decision { return e.EvaluateWithFacts(a, nil) }

// EvaluateWithFacts runs the rules against the action and the facts known
// about its target. A nil engine refuses.
//
// A rule reads a fact as context.facts.<name>. Facts that are numbers
// reach the rules as numbers; the rest as text. A fact that is absent is
// simply absent: a rule must ask "context.facts has <name>" first, and a
// permit written that way does not allow when the fact is missing. So a
// missing fact refuses.
func (e *Engine) EvaluateWithFacts(a action.RawAction, f facts.Facts) (d Decision) {
	defer func() {
		if r := recover(); r != nil {
			d = Decision{Allowed: false, Errors: []string{fmt.Sprintf("engine panic: %v", r)}}
		}
	}()
	if e == nil || e.set == nil {
		return Decision{Errors: []string{"no rules loaded"}}
	}
	if err := a.Validate(); err != nil {
		return Decision{Errors: []string{"invalid action: " + err.Error()}}
	}

	params := cedar.RecordMap{}
	for k, v := range a.Parameters {
		params[cedar.String(k)] = cedar.String(v)
	}
	if err := f.Validate(); err != nil {
		return Decision{Errors: []string{"invalid facts: " + err.Error()}}
	}
	// The refusals no rules file can loosen come first.
	if name := floor(a, f); name != "" {
		return Decision{Rules: []string{name}}
	}
	known := cedar.RecordMap{}
	for k, v := range f {
		if n, ok := facts.Number(k, v); ok {
			known[cedar.String(k)] = cedar.Long(n)
		} else {
			known[cedar.String(k)] = cedar.String(v)
		}
	}
	at := a.RequestedAt.UTC()
	req := cedar.Request{
		Principal: cedar.NewEntityUID("Requester", cedar.String(a.RequesterID)),
		Action:    cedar.NewEntityUID("Action", cedar.String(a.Operation)),
		Resource:  cedar.NewEntityUID("Resource", cedar.String(a.ResourceARN)),
		Context: cedar.NewRecord(cedar.RecordMap{
			"requester_type": cedar.String(a.RequesterType),
			"category":       cedar.String(a.Category),
			"account_id":     cedar.String(a.AccountID),
			"region":         cedar.String(a.Region),
			"has_ticket":     cedar.Boolean(a.TicketRef != ""),
			"parameters":     cedar.NewRecord(params),
			"facts":          cedar.NewRecord(known),
			"hour_utc":       cedar.Long(at.Hour()),
			"weekday_utc":    cedar.Long(int(at.Weekday())),
		}),
	}

	decision, diag := e.set.IsAuthorized(cedar.EntityMap{}, req)
	for _, r := range diag.Reasons {
		d.Rules = append(d.Rules, string(r.PolicyID))
	}
	for _, er := range diag.Errors {
		d.Errors = append(d.Errors, string(er.PolicyID)+": "+er.Message)
	}
	sort.Strings(d.Rules)
	sort.Strings(d.Errors)
	// Cedar skips a rule that errors. A skipped forbid would let a request
	// through, so any rule error is a refusal here.
	d.Allowed = decision == cedar.Allow && len(d.Errors) == 0
	return d
}
