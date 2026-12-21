// Package report builds the evidence report from the decision log.
//
// It reads the log and writes nothing to it. Every figure comes from log
// entries; nothing is estimated. Before counting anything it re-checks the
// log's hash chain, and if the chain is broken it reports that and gives no
// figures, because figures from an altered log are not evidence.
//
// Text in the log that came from a request (category, operation) is shown
// only when it has the strict form of a real value. Anything else is
// counted as unrecognised and never printed, so a hostile request cannot
// write its own lines into a report meant for a board or an auditor.
package report

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Options select what the report covers and what it is checked against.
type Options struct {
	// From and To bound the period: From <= time < To. A zero value leaves
	// that side open.
	From, To time.Time
	// Rules, if given, is the rule file the customer believes is in force.
	// The report says whether the log's decisions used exactly it.
	Rules []byte
	// VerifierKeys, if given, are the verifiers' public keys. With them the
	// report re-checks every signature in the period and confirms that
	// each approval was backed by a valid majority.
	VerifierKeys map[string]ed25519.PublicKey
	// GateID, if given, is the id of the gate whose log this is
	// (gateauth.KeyID). Approvals asked for by any other gate then do not
	// back an approval. Without it, the gate the verdicts themselves name
	// is used, which checks only that they agree with each other.
	GateID string
	// Version is the product version to print.
	Version string
	Now     func() time.Time
}

// Unrecognised stands in for request text that is not a well-formed value.
const Unrecognised = "(unrecognised)"

// Counts are requests by final result.
type Counts struct {
	Requests int `json:"requests"`
	Allowed  int `json:"allowed"`
	Refused  int `json:"refused"`
	// Failed are requests that were approved but could not be performed.
	Failed int `json:"failed"`
}

// Integrity is the result of re-checking the log's hash chain.
type Integrity struct {
	Entries int  `json:"entries"`
	Intact  bool `json:"intact"`
	// Problem says what is wrong when Intact is false.
	Problem string `json:"problem,omitempty"`
	// Head is the hash of the newest entry. Anyone holding an earlier copy
	// of this value can confirm the log has only grown since.
	Head string `json:"head,omitempty"`
}

// RefusalCount is refusals for one reason.
type RefusalCount struct {
	Reason  string `json:"reason"`
	Meaning string `json:"meaning"`
	Count   int    `json:"count"`
}

// OperationCount is requests for one operation.
type OperationCount struct {
	Category  string `json:"category"`
	Operation string `json:"operation"`
	Counts
}

// RequesterCount is requests from one identified requester.
type RequesterCount struct {
	ID string `json:"id"`
	Counts
}

// RuleSetUse is one rule set seen in the period.
type RuleSetUse struct {
	ID        string    `json:"id"`
	Decisions int       `json:"decisions"`
	First     time.Time `json:"first"`
	Last      time.Time `json:"last"`
	// MatchesSupplied is true when this is the rule file given in Options.
	MatchesSupplied bool `json:"matches_supplied_rules"`
}

// VerifierStat is one verifier's record in the period.
type VerifierStat struct {
	ID          string `json:"id"`
	Approved    int    `json:"approved"`
	Refused     int    `json:"refused"`
	Unreachable int    `json:"unreachable"`
	// BadSignatures counts verdicts whose signature did not check. Only
	// meaningful when signatures were checked.
	BadSignatures int `json:"bad_signatures"`
}

// Report is the evidence report.
type Report struct {
	Generated time.Time `json:"generated"`
	Version   string    `json:"version,omitempty"`
	From      time.Time `json:"from"`
	To        time.Time `json:"to"`
	Log       Integrity `json:"log"`
	// Mode is "observe", "enforce", "both" or "none" for the period.
	Mode       string           `json:"mode"`
	Total      Counts           `json:"total"`
	Refusals   []RefusalCount   `json:"refusals"`
	Operations []OperationCount `json:"operations"`
	// Requesters lists the most active identified requesters.
	Requesters      []RequesterCount `json:"requesters"`
	OtherRequesters int              `json:"other_requesters"`
	// Unidentified are requests refused before anyone was identified.
	Unidentified int            `json:"unidentified_requests"`
	RuleSets     []RuleSetUse   `json:"rule_sets"`
	SuppliedRule string         `json:"supplied_rule_set,omitempty"`
	Verifiers    []VerifierStat `json:"verifiers"`
	// SplitDecisions are requests on which the verifiers that answered did
	// not all agree.
	// StandInVerdicts counts verdicts signed by stand-in approvers: verifier
	// services with a fixed answer in place of a model. Any above zero
	// means the period holds a test of the token path, not of the AI.
	StandInVerdicts   int  `json:"stand_in_verdicts"`
	SplitDecisions    int  `json:"split_decisions"`
	SignaturesChecked bool `json:"signatures_checked"`
	// UnbackedApprovals lists approved actions whose logged verdicts do
	// not contain a valid majority. It must be empty.
	UnbackedApprovals []string `json:"unbacked_approvals"`
	// UnreadableEntries are entries in the period whose content could not
	// be decoded.
	UnreadableEntries int `json:"unreadable_entries"`
	// StandingRights is always "not_checked" for now: confirming that no
	// login keeps standing rights needs a read of the AWS account, which
	// this report does not do.
	StandingRights string `json:"standing_rights"`
}

// ErrLogNotIntact is returned, with a report that carries no figures, when
// the log's hash chain does not check.
var ErrLogNotIntact = errors.New("report: the decision log failed its integrity check")

const maxRequesters = 20

var (
	operationRe = regexp.MustCompile(`^[a-z0-9-]{1,32}:[A-Za-z0-9]{1,64}$`)
	requesterRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/+=-]{0,255}$`)
	hexRe       = regexp.MustCompile(`^[0-9a-f]{64}$`)
	actionIDRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	verifierRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

var meanings = map[string]string{
	gate.ReasonMalformed:      "The request was not in the required form",
	gate.ReasonIdentity:       "The requester could not prove who they were",
	gate.ReasonRuleRefused:    "The fixed rules refused it",
	gate.ReasonRuleError:      "A fixed rule could not be evaluated",
	gate.ReasonNoQuorum:       "The verifiers did not approve it by majority",
	gate.ReasonRuleSetDiffers: "The verifiers and the gate were not using the same rules",
	gate.ReasonLogUnavailable: "The decision could not be recorded",
	gate.ReasonInternal:       "An internal error",
	gate.ReasonExecutorFailed: "Approved, but the action could not be performed",
}

// one request, reduced to its last log entry
type request struct {
	rec      declog.Record
	approved bool // an allowed/would_allow/executed entry exists
	final    string
}

// Build makes the report. On a broken chain it returns a report with only
// the integrity section filled in, together with ErrLogNotIntact.
func Build(entries []declog.Entry, o Options) (*Report, error) {
	now := time.Now
	if o.Now != nil {
		now = o.Now
	}
	if !o.From.IsZero() && !o.To.IsZero() && !o.From.Before(o.To) {
		return nil, errors.New("report: the period ends before it starts")
	}
	rep := &Report{
		Generated: now().UTC(), Version: o.Version, From: o.From.UTC(), To: o.To.UTC(),
		Mode: "none", StandingRights: "not_checked",
		Log: Integrity{Entries: len(entries)},
	}
	if err := declog.VerifyChain(entries); err != nil {
		rep.Log.Problem = err.Error()
		return rep, ErrLogNotIntact
	}
	rep.Log.Intact = true
	if len(entries) > 0 {
		rep.Log.Head = entries[len(entries)-1].Hash
	}
	if o.Rules != nil {
		e, err := policy.New(o.Rules)
		if err != nil {
			return nil, fmt.Errorf("report: the supplied rules do not parse: %w", err)
		}
		rep.SuppliedRule = e.RuleSetID()
	}
	rep.SignaturesChecked = len(o.VerifierKeys) > 0

	// Group the period's entries into requests, in log order.
	byAction := map[string]*request{}
	var order []string
	for _, e := range entries {
		rec, err := e.Record()
		if err != nil || !actionIDRe.MatchString(rec.ActionID) {
			rep.UnreadableEntries++
			continue
		}
		if (!o.From.IsZero() && rec.At.Before(o.From)) || (!o.To.IsZero() && !rec.At.Before(o.To)) {
			continue
		}
		rq, ok := byAction[rec.ActionID]
		if !ok {
			rq = &request{}
			byAction[rec.ActionID] = rq
			order = append(order, rec.ActionID)
		}
		switch rec.Outcome {
		case declog.Allowed, declog.WouldAllow, declog.Executed:
			rq.approved = true
		}
		// Keep the verdicts of the approving entry when a later entry
		// (the execution record) carries them too; either is fine.
		rq.rec, rq.final = rec, rec.Outcome
	}

	observe, enforce := false, false
	refusals := map[string]int{}
	ops := map[[2]string]*Counts{}
	who := map[string]*Counts{}
	rules := map[string]*RuleSetUse{}
	vstats := map[string]*VerifierStat{}
	vstat := func(id string) *VerifierStat {
		if !verifierRe.MatchString(id) {
			id = Unrecognised
		}
		if vstats[id] == nil {
			vstats[id] = &VerifierStat{ID: id}
		}
		return vstats[id]
	}
	for id := range o.VerifierKeys {
		vstat(id)
	}

	for _, id := range order {
		rq := byAction[id]
		rec := rq.rec
		var c Counts
		c.Requests = 1
		switch rq.final {
		case declog.WouldAllow, declog.WouldRefuse:
			observe = true
		default:
			enforce = true
		}
		switch rq.final {
		case declog.WouldAllow, declog.Executed, declog.Allowed:
			c.Allowed = 1
		case declog.ExecutionFailed:
			c.Failed = 1
		case declog.Refused, declog.WouldRefuse:
			c.Refused = 1
			reason := rec.Reason
			if _, known := meanings[reason]; !known {
				reason = Unrecognised
			}
			refusals[reason]++
		default:
			rep.UnreadableEntries++
			continue
		}
		add(&rep.Total, c)

		cat, op := Unrecognised, Unrecognised
		if action.Category(rec.Category).Known() {
			cat = rec.Category
		}
		if operationRe.MatchString(rec.Operation) {
			op = rec.Operation
		}
		k := [2]string{cat, op}
		if ops[k] == nil {
			ops[k] = &Counts{}
		}
		add(ops[k], c)

		// A requester id is in the log only after the proof was checked.
		if rec.RequesterID == "" || !requesterRe.MatchString(rec.RequesterID) {
			rep.Unidentified++
		} else {
			if who[rec.RequesterID] == nil {
				who[rec.RequesterID] = &Counts{}
			}
			add(who[rec.RequesterID], c)
		}

		if hexRe.MatchString(rec.RuleSet) {
			u := rules[rec.RuleSet]
			if u == nil {
				u = &RuleSetUse{ID: rec.RuleSet, First: rec.At.UTC(), MatchesSupplied: rec.RuleSet == rep.SuppliedRule}
				rules[rec.RuleSet] = u
			}
			u.Decisions++
			u.Last = rec.At.UTC()
		}

		approvals, refusalsSeen := 0, 0
		for _, v := range rec.Verdicts {
			if verdict.IsStandIn(v.VerifierID) {
				rep.StandInVerdicts++
			}
			s := vstat(v.VerifierID)
			if rep.SignaturesChecked {
				key, known := o.VerifierKeys[v.VerifierID]
				if !known || v.Fingerprint != rec.Fingerprint || !verdict.Valid(key, v) {
					s.BadSignatures++
					continue
				}
			}
			if v.Approve {
				s.Approved++
				approvals++
			} else {
				s.Refused++
				refusalsSeen++
			}
		}
		for _, id := range rec.Unreachable {
			vstat(id).Unreachable++
		}
		if approvals > 0 && refusalsSeen > 0 {
			rep.SplitDecisions++
		}
		if rep.SignaturesChecked && (rq.approved || c.Allowed == 1 || c.Failed == 1) {
			asker := o.GateID
			if asker == "" && len(rec.Verdicts) > 0 {
				asker = rec.Verdicts[0].Gate
			}
			ruleSet, ok := verdict.Quorum(o.VerifierKeys, asker, rec.Fingerprint, rec.Verdicts)
			if !ok || ruleSet != rec.RuleSet {
				rep.UnbackedApprovals = append(rep.UnbackedApprovals, rec.ActionID)
			}
		}
	}

	switch {
	case observe && enforce:
		rep.Mode = "both"
	case observe:
		rep.Mode = "observe"
	case enforce:
		rep.Mode = "enforce"
	}
	for reason, n := range refusals {
		m := meanings[reason]
		if reason == Unrecognised {
			m = "A reason this version of the report does not know"
		}
		rep.Refusals = append(rep.Refusals, RefusalCount{Reason: reason, Meaning: m, Count: n})
	}
	sort.Slice(rep.Refusals, func(i, j int) bool {
		a, b := rep.Refusals[i], rep.Refusals[j]
		return a.Count > b.Count || (a.Count == b.Count && a.Reason < b.Reason)
	})
	for k, c := range ops {
		rep.Operations = append(rep.Operations, OperationCount{Category: k[0], Operation: k[1], Counts: *c})
	}
	sort.Slice(rep.Operations, func(i, j int) bool {
		a, b := rep.Operations[i], rep.Operations[j]
		if a.Category != b.Category {
			return a.Category < b.Category
		}
		return a.Requests > b.Requests || (a.Requests == b.Requests && a.Operation < b.Operation)
	})
	for id, c := range who {
		rep.Requesters = append(rep.Requesters, RequesterCount{ID: id, Counts: *c})
	}
	sort.Slice(rep.Requesters, func(i, j int) bool {
		a, b := rep.Requesters[i], rep.Requesters[j]
		return a.Requests > b.Requests || (a.Requests == b.Requests && a.ID < b.ID)
	})
	if len(rep.Requesters) > maxRequesters {
		rep.OtherRequesters = len(rep.Requesters) - maxRequesters
		rep.Requesters = rep.Requesters[:maxRequesters]
	}
	for _, u := range rules {
		rep.RuleSets = append(rep.RuleSets, *u)
	}
	sort.Slice(rep.RuleSets, func(i, j int) bool { return rep.RuleSets[i].First.Before(rep.RuleSets[j].First) })
	for _, s := range vstats {
		rep.Verifiers = append(rep.Verifiers, *s)
	}
	sort.Slice(rep.Verifiers, func(i, j int) bool { return rep.Verifiers[i].ID < rep.Verifiers[j].ID })
	return rep, nil
}

func add(to *Counts, c Counts) {
	to.Requests += c.Requests
	to.Allowed += c.Allowed
	to.Refused += c.Refused
	to.Failed += c.Failed
}

// WriteText writes the report as Markdown for a person to read.
func (r *Report) WriteText(w io.Writer) {
	day := func(t time.Time, open string) string {
		if t.IsZero() {
			return open
		}
		return t.Format("2006-01-02 15:04 UTC")
	}
	fmt.Fprintf(w, "# Quorum Gate evidence report\n\n")
	if r.StandInVerdicts > 0 {
		fmt.Fprintf(w, "**THIS IS A TEST OF THE TOKEN PATH, NOT OF THE AI.** %d verdicts in this period were signed by stand-in approvers: verifier services whose answer was fixed in advance. No AI model judged those requests. Nothing in this report says how well the verifiers judge. It shows only what happens after an approval: the checker, the token, and what AWS then allows.\n\n", r.StandInVerdicts)
	}
	fmt.Fprintf(w, "- Period: %s to %s\n", day(r.From, "the start of the log"), day(r.To, "the end of the log"))
	fmt.Fprintf(w, "- Generated: %s", r.Generated.Format("2006-01-02 15:04 UTC"))
	if r.Version != "" {
		fmt.Fprintf(w, ", by version %s", r.Version)
	}
	fmt.Fprintf(w, "\n\n## 1. Is the record trustworthy?\n\n")
	if !r.Log.Intact {
		fmt.Fprintf(w, "**No. The decision log failed its integrity check: %s.**\n\n", r.Log.Problem)
		fmt.Fprintf(w, "The log holds %d entries. Each entry is chained to the one before it, and the chain does not hold, which means an entry was changed, removed or inserted. This report gives no figures, because figures from an altered log are not evidence.\n", r.Log.Entries)
		return
	}
	fmt.Fprintf(w, "Yes, as far as the log itself can show. All %d entries in the decision log were re-checked. Each is chained to the one before it, and the chain is unbroken from the first entry to the last.\n\n", r.Log.Entries)
	if r.Log.Head != "" {
		fmt.Fprintf(w, "Log head: `%s`. Keep this value. A later report whose log still contains it proves that nothing before this point was changed.\n\n", r.Log.Head)
	}
	fmt.Fprintf(w, "Limit: the chain shows that entries were not altered one by one. It does not by itself show that the whole log was not replaced. Comparing the log head with a copy kept elsewhere closes that gap.\n\n")
	if r.UnreadableEntries > 0 {
		fmt.Fprintf(w, "**%d entries could not be read and are not counted below.**\n\n", r.UnreadableEntries)
	}

	fmt.Fprintf(w, "## 2. What was requested and what was stopped\n\n")
	switch r.Mode {
	case "none":
		fmt.Fprintf(w, "No requests reached the gate in this period.\n\n")
	case "observe":
		fmt.Fprintf(w, "**The gate was in observe-only mode for the whole period. It recorded what it would have decided and stopped nothing.** \"Refused\" below means \"would have been refused\".\n\n")
	case "both":
		fmt.Fprintf(w, "**The gate was in observe-only mode for part of the period.** In that part it recorded what it would have decided and stopped nothing.\n\n")
	}
	if r.Mode != "none" {
		fmt.Fprintf(w, "| | Requests |\n|---|---|\n")
		fmt.Fprintf(w, "| Total | %d |\n| Allowed | %d |\n| Refused | %d |\n", r.Total.Requests, r.Total.Allowed, r.Total.Refused)
		if r.Total.Failed > 0 {
			fmt.Fprintf(w, "| Approved but not performed | %d |\n", r.Total.Failed)
		}
		if len(r.Refusals) > 0 {
			fmt.Fprintf(w, "\nWhy requests were refused:\n\n| Reason | Requests |\n|---|---|\n")
			for _, x := range r.Refusals {
				fmt.Fprintf(w, "| %s | %d |\n", x.Meaning, x.Count)
			}
		}
		fmt.Fprintf(w, "\nBy protected action:\n\n| Category | Operation | Requests | Allowed | Refused |\n|---|---|---|---|---|\n")
		for _, x := range r.Operations {
			fmt.Fprintf(w, "| %s | %s | %d | %d | %d |\n", categoryName(x.Category), x.Operation, x.Requests, x.Allowed, x.Refused)
		}
		fmt.Fprintf(w, "\n\"%s\" covers requests whose category or operation was not a well-formed value. Their text is not shown.\n", Unrecognised)
		fmt.Fprintf(w, "\nWho asked:\n\n| Requester | Requests | Allowed | Refused |\n|---|---|---|---|\n")
		for _, x := range r.Requesters {
			fmt.Fprintf(w, "| `%s` | %d | %d | %d |\n", x.ID, x.Requests, x.Allowed, x.Refused)
		}
		if r.OtherRequesters > 0 {
			fmt.Fprintf(w, "| %d other requesters | | | |\n", r.OtherRequesters)
		}
		fmt.Fprintf(w, "| Not identified (refused before anyone was identified) | %d | 0 | %d |\n", r.Unidentified, r.Unidentified)
		fmt.Fprintf(w, "\nA person appears as their sign-in directory id, not a name.\n\n")
	}

	fmt.Fprintf(w, "## 3. What is gated\n\n")
	fmt.Fprintf(w, "The gate protects two kinds of action: deleting backups, and destroying or disabling encryption keys. It does not gate changes of administrator rights; a request for one is refused by the rules. Which operations are accepted, and on what conditions, is set by the customer's rule file. A rule file is identified by a fingerprint of its exact text.\n\n")
	if len(r.RuleSets) == 0 {
		fmt.Fprintf(w, "No decision in this period reached the rules.\n\n")
	} else {
		fmt.Fprintf(w, "| Rule file fingerprint | Decisions | First used | Last used |\n|---|---|---|---|\n")
		for _, u := range r.RuleSets {
			mark := ""
			if u.MatchesSupplied {
				mark = " (the rule file supplied for this report)"
			}
			fmt.Fprintf(w, "| `%s`%s | %d | %s | %s |\n", u.ID, mark, u.Decisions, day(u.First, ""), day(u.Last, ""))
		}
		fmt.Fprintf(w, "\n")
		if len(r.RuleSets) > 1 {
			fmt.Fprintf(w, "**The rules changed during the period.** Each change should match an approved change on the customer's side.\n\n")
		}
	}
	if r.SuppliedRule != "" {
		matched := false
		for _, u := range r.RuleSets {
			matched = matched || u.MatchesSupplied
		}
		if !matched {
			fmt.Fprintf(w, "**The rule file supplied for this report (`%s`) was not used for any decision in the period.**\n\n", r.SuppliedRule)
		}
	} else {
		fmt.Fprintf(w, "No rule file was supplied for this report, so the fingerprints above were not compared with one.\n\n")
	}

	fmt.Fprintf(w, "## 4. Were approvals backed by independent verifiers?\n\n")
	if len(r.Verifiers) == 0 {
		fmt.Fprintf(w, "No request reached the verifiers in this period.\n\n")
	} else {
		fmt.Fprintf(w, "| Verifier | Approved | Refused | Did not answer |")
		if r.SignaturesChecked {
			fmt.Fprintf(w, " Signatures that failed |")
		}
		fmt.Fprintf(w, "\n|---|---|---|---|")
		if r.SignaturesChecked {
			fmt.Fprintf(w, "---|")
		}
		fmt.Fprintf(w, "\n")
		for _, s := range r.Verifiers {
			fmt.Fprintf(w, "| `%s` | %d | %d | %d |", s.ID, s.Approved, s.Refused, s.Unreachable)
			if r.SignaturesChecked {
				fmt.Fprintf(w, " %d |", s.BadSignatures)
			}
			fmt.Fprintf(w, "\n")
		}
		fmt.Fprintf(w, "\nRequests on which the verifiers disagreed: %d.\n\n", r.SplitDecisions)
	}
	switch {
	case !r.SignaturesChecked:
		fmt.Fprintf(w, "The verifiers' signatures were **not re-checked** for this report, because their public keys were not supplied. The counts above are as the gate recorded them.\n\n")
	case len(r.UnbackedApprovals) == 0:
		fmt.Fprintf(w, "Every verifier signature in the period was re-checked against that verifier's public key. Every allowed request (%d) carries valid approvals from a majority of the verifiers, all naming the rule file the gate used.\n\n", r.Total.Allowed+r.Total.Failed)
	default:
		fmt.Fprintf(w, "**%d allowed requests are not backed by a valid majority of verifier signatures.** This should never happen and needs investigation. Action ids: %s.\n\n",
			len(r.UnbackedApprovals), "`"+strings.Join(r.UnbackedApprovals, "`, `")+"`")
	}

	fmt.Fprintf(w, "## 5. Do any logins keep standing rights?\n\n")
	fmt.Fprintf(w, "**Not checked in this report.** Confirming that no login can delete backups or destroy encryption keys without the gate, and listing the open routes to administrator rights, needs a read of the AWS account itself. This report is built from the decision log only and makes no statement about it.\n")
}

func categoryName(c string) string {
	switch c {
	case string(action.BackupDeletion):
		return "Backup deletion"
	case string(action.AdminRightsChange):
		return "Administrator rights"
	case string(action.KeyDestruction):
		return "Encryption keys"
	}
	return c
}
