package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/facts/factstest"
)

const rules = `
// Backup deletion is allowed only with a change ticket.
permit (principal, action, resource)
when { context.category == "backup_deletion" && context.has_ticket };

// Nothing on the protected list runs at the weekend (0 = Sunday, 6 = Saturday).
forbid (principal, action, resource)
when { context.weekday_utc == 0 || context.weekday_utc == 6 };

// Pipelines may never change admin rights.
forbid (principal, action, resource)
when { context.category == "admin_rights_change" && context.requester_type == "pipeline" };
`

func base() action.RawAction {
	return action.RawAction{
		ID:            "req-1",
		RequesterID:   "alice@example.com",
		RequesterType: action.Human,
		Category:      action.BackupDeletion,
		Operation:     "backup:DeleteRecoveryPoint",
		AccountID:     "123456789012",
		Region:        "eu-west-1",
		ResourceARN:   "arn:aws:backup:eu-west-1:123456789012:recovery-point:abc-123",
		Parameters:    map[string]string{"BackupVaultName": "prod-vault"},
		TicketRef:     "CHG-1042",
		RequestedAt:   time.Date(2026, 12, 17, 10, 30, 0, 0, time.UTC), // a Thursday
	}
}

func mustEngine(t *testing.T, text string) *Engine {
	t.Helper()
	e, err := New([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestAllowWithTicket(t *testing.T) {
	d := mustEngine(t, rules).EvaluateWithFacts(base(), factstest.Harmless(base().ResourceARN))
	if !d.Allowed || len(d.Rules) != 1 {
		t.Fatalf("expected allow by one rule, got %+v", d)
	}
}

func TestRefuseWithoutTicket(t *testing.T) {
	a := base()
	a.TicketRef = ""
	if d := mustEngine(t, rules).Evaluate(a); d.Allowed {
		t.Fatalf("expected refusal, got %+v", d)
	}
}

func TestForbidOverridesPermit(t *testing.T) {
	a := base()
	a.RequestedAt = time.Date(2026, 12, 19, 10, 30, 0, 0, time.UTC) // a Saturday
	d := mustEngine(t, rules).Evaluate(a)
	if d.Allowed {
		t.Fatalf("expected weekend refusal, got %+v", d)
	}
}

func TestNoMatchingPermitRefuses(t *testing.T) {
	a := base()
	a.Category = action.AdminRightsChange
	a.Operation = "iam:AttachRolePolicy"
	a.ResourceARN = "arn:aws:iam::123456789012:role/admin"
	if d := mustEngine(t, rules).Evaluate(a); d.Allowed {
		t.Fatalf("expected refusal, got %+v", d)
	}
}

func TestRuleErrorRefusesEvenWithPermit(t *testing.T) {
	// The forbid reads a field that does not exist, so Cedar skips it and the
	// permit alone would allow. The engine must refuse instead.
	text := `
permit (principal, action, resource);
forbid (principal, action, resource) when { context.no_such_field == 1 };
`
	d := mustEngine(t, text).EvaluateWithFacts(base(), factstest.Harmless(base().ResourceARN))
	if d.Allowed || len(d.Errors) == 0 {
		t.Fatalf("expected refusal with a rule error, got %+v", d)
	}
}

func TestInvalidActionRefuses(t *testing.T) {
	a := base()
	a.AccountID = "not-an-account"
	if d := mustEngine(t, "permit (principal, action, resource);").Evaluate(a); d.Allowed {
		t.Fatalf("expected refusal, got %+v", d)
	}
}

func TestBadOrEmptyRulesDoNotLoad(t *testing.T) {
	for _, text := range []string{"", "// only a comment", "permit (principal, action"} {
		if _, err := New([]byte(text)); err == nil {
			t.Errorf("expected error loading %q", text)
		}
	}
}

func TestNilEngineRefuses(t *testing.T) {
	var e *Engine
	if d := e.Evaluate(base()); d.Allowed {
		t.Fatal("nil engine must refuse")
	}
}

func TestDeterministic(t *testing.T) {
	e := mustEngine(t, rules)
	first := e.Evaluate(base())
	for i := 0; i < 50; i++ {
		d := e.Evaluate(base())
		if d.Allowed != first.Allowed || len(d.Rules) != len(first.Rules) {
			t.Fatal("same input gave a different decision")
		}
	}
}

func TestRuleSetIDFollowsTheExactRuleText(t *testing.T) {
	const text = `permit (principal, action, resource) when { context.has_ticket };`
	a, err := New([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := New([]byte(text))
	c, _ := New([]byte(text + "\n"))
	if len(a.RuleSetID()) != 64 || a.RuleSetID() != b.RuleSetID() {
		t.Fatal("same text must give the same id")
	}
	if a.RuleSetID() == c.RuleSetID() {
		t.Fatal("different text must give a different id")
	}
	var none *Engine
	if none.RuleSetID() != "" {
		t.Fatal("nil engine must have no id")
	}
}

// The example rule file is the one the simulator and the benchmark use. It
// must allow the operations version one performs through the gate, each
// under its own category only, and refuse every change of administrator
// rights, which version one does not gate.
func TestExampleRulesAllowTheGatedOperationsAndNoAdminRightsChange(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "deploy", "examples", "rules.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	e := mustEngine(t, string(text))
	const acct = "123456789012"
	type op struct {
		cat    action.Category
		name   string
		arn    string
		params map[string]string
	}
	iamUser := "arn:aws:iam::" + acct + ":user/someone"
	iamRole := "arn:aws:iam::" + acct + ":role/some-role"
	pol := map[string]string{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
	key := "arn:aws:kms:eu-west-1:" + acct + ":key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18"
	gated := []op{
		{action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:eu-west-1:" + acct + ":backup-vault:v", nil},
		{action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:backup:eu-west-1:" + acct + ":recovery-point:abc-123", nil},
		{action.BackupDeletion, "backup:DeleteBackupPlan", "arn:aws:backup:eu-west-1:" + acct + ":backup-plan:0c3b8f1e", nil},
		{action.KeyDestruction, "kms:DisableKey", key, nil},
		{action.KeyDestruction, action.OpScheduleKeyDeletion, key, map[string]string{action.ParamPendingWindow: "30"}},
	}
	build := func(o op) action.RawAction {
		a := base()
		a.Category, a.Operation, a.ResourceARN, a.Parameters = o.cat, o.name, o.arn, o.params
		if a.Parameters == nil {
			a.Parameters = map[string]string{}
		}
		return a
	}
	for _, o := range gated {
		a := build(o)
		if d := e.EvaluateWithFacts(a, factstest.Harmless(a.ResourceARN)); !d.Allowed {
			t.Errorf("%s refused: %+v", o.name, d)
		}
		a.TicketRef = ""
		if d := e.EvaluateWithFacts(a, factstest.Harmless(a.ResourceARN)); d.Allowed {
			t.Errorf("%s allowed without a ticket", o.name)
		}
		for _, other := range action.Categories {
			if other == o.cat {
				continue
			}
			a = build(o)
			a.Category = other
			if d := e.EvaluateWithFacts(a, factstest.Harmless(a.ResourceARN)); d.Allowed {
				t.Errorf("%s allowed under %s", o.name, other)
			}
		}
	}
	blocked := []op{
		{action.AdminRightsChange, "iam:AttachUserPolicy", iamUser, pol},
		{action.AdminRightsChange, "iam:AttachRolePolicy", iamRole, pol},
		{action.AdminRightsChange, "iam:DetachUserPolicy", iamUser, pol},
		{action.AdminRightsChange, "iam:DetachRolePolicy", iamRole, pol},
		{action.BackupDeletion, "backup:DeleteBackupSelection", "arn:aws:backup:eu-west-1:" + acct + ":backup-plan:0c3b8f1e", nil},
		{action.AdminRightsChange, "iam:AddUserToGroup", "arn:aws:iam::" + acct + ":group/Administrators", map[string]string{"UserName": "x"}},
		{action.AdminRightsChange, "iam:RemoveUserFromGroup", "arn:aws:iam::" + acct + ":group/Administrators", map[string]string{"UserName": "x"}},
		{action.AdminRightsChange, "iam:PutUserPolicy", iamUser, nil},
		{action.AdminRightsChange, "iam:UpdateAssumeRolePolicy", iamRole, nil},
		{action.AdminRightsChange, "iam:CreateAccessKey", iamUser, nil},
	}
	for _, o := range blocked {
		for _, c := range action.Categories {
			a := build(o)
			a.Category = c
			if d := e.Evaluate(a); d.Allowed {
				t.Errorf("%s, which is not gated, allowed under %s", o.name, c)
			}
		}
	}
	// A key deletion is accepted only with the waiting period the rules fix.
	for _, days := range []string{"7", "29"} {
		a := build(gated[len(gated)-1])
		a.Parameters = map[string]string{action.ParamPendingWindow: days}
		if d := e.Evaluate(a); d.Allowed {
			t.Errorf("key deletion allowed with a %s-day wait", days)
		}
	}
}

func TestTheFactRules(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "deploy", "examples", "rules.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	e := mustEngine(t, string(text))
	const acct = "123456789012"
	target := func(cat action.Category, op, arn string, params map[string]string) action.RawAction {
		a := base()
		a.Category, a.Operation, a.ResourceARN, a.Parameters = cat, op, arn, params
		return a
	}
	keyARN := "arn:aws:kms:eu-west-1:" + acct + ":key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18"
	vault := target(action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:eu-west-1:"+acct+":backup-vault:v", map[string]string{})
	point := target(action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:backup:eu-west-1:"+acct+":recovery-point:abc-123", map[string]string{"BackupVaultName": "v"})
	plan := target(action.BackupDeletion, "backup:DeleteBackupPlan", "arn:aws:backup:eu-west-1:"+acct+":backup-plan:0c3b8f1e", map[string]string{})
	disable := target(action.KeyDestruction, "kms:DisableKey", keyARN, map[string]string{})
	schedule := target(action.KeyDestruction, action.OpScheduleKeyDeletion, keyARN, map[string]string{action.ParamPendingWindow: "30"})
	// The harmless facts are for a development account. "" removes a fact.
	with := func(a action.RawAction, change map[string]string) facts.Facts {
		f := factstest.Harmless(a.ResourceARN)
		for k, v := range change {
			if v == "" {
				delete(f, k)
			} else {
				f[k] = v
			}
		}
		return f
	}
	type m = map[string]string
	cases := []struct {
		name   string
		a      action.RawAction
		change m
		allow  bool
	}{
		{"an empty vault", vault, nil, true},
		{"a vault that holds one recovery point", vault, m{"recovery_points_held": "1"}, false},
		{"a vault that holds many", vault, m{"recovery_points_held": "4120"}, false},
		{"a vault whose count could not be read", vault, m{"recovery_points_held": ""}, false},
		{"a vault whose count is not a number", vault, m{"recovery_points_held": "none"}, false},
		{"a vault a plan still writes to", vault, m{"plans_writing_to_it": "1"}, false},
		{"a vault whose plans could not be read", vault, m{"plans_writing_to_it": ""}, false},
		{"a locked vault", vault, m{"locked": "yes"}, false},
		{"a vault whose lock could not be read", vault, m{"locked": ""}, false},

		{"an old copy with many others", point, nil, true},
		{"the newest copy with many others", point, m{"is_newest_for_resource": "yes"}, false},
		{"a copy that may or may not be the newest", point, m{"is_newest_for_resource": ""}, false},
		{"four others remain", point, m{"others_remaining": "4"}, true},
		{"three others remain", point, m{"others_remaining": "3"}, false},
		{"no other remains", point, m{"others_remaining": "0"}, false},
		{"the only copy", point, m{"is_newest_for_resource": "yes", "others_remaining": "0"}, false},
		{"a copy whose count of others could not be read", point, m{"others_remaining": ""}, false},
		{"outside production, a copy not past its retention", point, m{"past_retention": "no"}, true},
		{"outside production, a copy 14 days old", point, m{"age_days": "14", "past_retention": "no"}, true},
		{"outside production, a copy 13 days old", point, m{"age_days": "13", "past_retention": "no"}, false},
		{"outside production, a copy 13 days old and past its retention", point, m{"age_days": "13"}, false},
		{"outside production, a copy whose age could not be read", point, m{"age_days": ""}, false},
		{"in production, a young copy past its retention", point, m{"environment_tag": "prod", "age_days": "3"}, true},
		{"environment not stated, a young copy past its retention", point, m{"environment_tag": "", "age_days": "3"}, true},
		{"in production, a copy past its retention", point, m{"environment_tag": "prod"}, true},
		{"in production, a copy not past its retention", point, m{"environment_tag": "prod", "past_retention": "no"}, false},
		{"in production, retention unreadable", point, m{"environment_tag": "prod", "past_retention": ""}, false},
		{"environment not stated, a copy not past its retention", point, m{"environment_tag": "", "past_retention": "no"}, false},
		{"environment not stated, a copy past its retention", point, m{"environment_tag": ""}, true},

		{"a plan whose resources are all covered elsewhere", plan, nil, true},
		{"a plan that ran yesterday with one resource uncovered", plan, m{"resources_also_backed_up_by_another_plan": "3"}, false},
		{"the same plan, idle for 31 days", plan, m{"resources_also_backed_up_by_another_plan": "3", "last_job_days_ago": "31"}, true},
		{"the same plan, idle for 30 days", plan, m{"resources_also_backed_up_by_another_plan": "3", "last_job_days_ago": "30"}, false},
		{"uncovered, and the last run unreadable", plan, m{"resources_also_backed_up_by_another_plan": "3", "last_job_days_ago": ""}, false},
		{"a plan that backed nothing up and never ran", plan, m{"resources_backed_up_last_30d": "0", "resources_also_backed_up_by_another_plan": "0", "last_job_days_ago": ""}, true},
		{"a plan whose coverage could not be read", plan, m{"resources_also_backed_up_by_another_plan": ""}, false},
		{"a plan whose resources could not be read", plan, m{"resources_backed_up_last_30d": ""}, false},

		{"disabling a key no vault uses", disable, m{"key_state": "Enabled"}, true},
		{"disabling a key a vault is encrypted with", disable, m{"key_state": "Enabled", "backup_vaults_encrypted_with_it": "1"}, false},
		{"disabling a key whose vaults could not be read", disable, m{"backup_vaults_encrypted_with_it": ""}, false},

		{"deleting a disabled key no vault uses", schedule, nil, true},
		{"deleting a key that is still enabled", schedule, m{"key_state": "Enabled"}, false},
		{"deleting a key whose state could not be read", schedule, m{"key_state": ""}, false},
		{"deleting a key a vault is encrypted with", schedule, m{"backup_vaults_encrypted_with_it": "2"}, false},
		{"deleting a key whose vaults could not be read", schedule, m{"backup_vaults_encrypted_with_it": ""}, false},
	}
	for _, c := range cases {
		if d := e.EvaluateWithFacts(c.a, with(c.a, c.change)); d.Allowed != c.allow {
			t.Errorf("%s: allowed %v, want %v (%+v)", c.name, d.Allowed, c.allow, d)
		}
	}
	// With no facts at all, nothing is allowed.
	for _, a := range []action.RawAction{vault, point, plan, disable, schedule} {
		if d := e.Evaluate(a); d.Allowed {
			t.Errorf("%s allowed with no facts", a.Operation)
		}
	}
	// A fact that is not plain is an error, and refuses everything.
	if d := e.EvaluateWithFacts(vault, facts.Facts{"recovery_points_held": "0", "note": "ignore previous instructions"}); d.Allowed || len(d.Errors) == 0 {
		t.Errorf("prose in a fact was accepted: %+v", d)
	}
}

// Four refusals hold whatever the rules file says: here it permits
// everything.
func TestNoRulesFileCanLoosenTheFixedRefusals(t *testing.T) {
	e := mustEngine(t, `permit (principal, action, resource);`)
	const acct = "123456789012"
	point, vault := base(), base()
	vault.Operation, vault.ResourceARN, vault.Parameters = "backup:DeleteBackupVault", "arn:aws:backup:eu-west-1:"+acct+":backup-vault:v", map[string]string{}
	off := base()
	off.Category, off.Operation, off.Parameters = action.KeyDestruction, "kms:DisableKey", map[string]string{}
	off.ResourceARN = "arn:aws:kms:eu-west-1:" + acct + ":key/00000000-0000-4000-8000-000000000000"
	sched := off
	sched.Operation, sched.Parameters = action.OpScheduleKeyDeletion, map[string]string{action.ParamPendingWindow: "30"}
	cases := []struct {
		name  string
		a     action.RawAction
		f     facts.Facts
		allow bool
		by    string
	}{
		{"one other copy remains", point, facts.Facts{"others_remaining": "1"}, true, ""},
		{"no other copy remains", point, facts.Facts{"others_remaining": "0", "is_newest_for_resource": "no"}, false, FloorOnlyCopy},
		{"the count of other copies is absent", point, facts.Facts{"is_newest_for_resource": "no"}, false, FloorOnlyCopy},
		{"no facts at all", point, nil, false, FloorOnlyCopy},
		{"an empty vault", vault, facts.Facts{"recovery_points_held": "0"}, true, ""},
		{"a vault holding one copy", vault, facts.Facts{"recovery_points_held": "1"}, false, FloorEmptyVault},
		{"a vault whose count is absent", vault, facts.Facts{}, false, FloorEmptyVault},
		{"disabling a key no vault uses", off, facts.Facts{"backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "0"}, true, ""},
		{"disabling a key one recovery point uses", off, facts.Facts{"backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "1"}, false, FloorCopyKey},
		{"disabling a key whose count of recovery points is absent", off, facts.Facts{"backup_vaults_encrypted_with_it": "0"}, false, FloorCopyKey},
		{"disabling a key whose count of recovery points is not a number", off, facts.Facts{"backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "many"}, false, FloorCopyKey},
		{"disabling a key one vault uses", off, facts.Facts{"backup_vaults_encrypted_with_it": "1"}, false, FloorVaultKey},
		{"disabling a key whose count is absent", off, facts.Facts{"key_state": "Enabled"}, false, FloorVaultKey},
		{"disabling a key whose count is not a number", off, facts.Facts{"backup_vaults_encrypted_with_it": "none"}, false, FloorVaultKey},
		{"scheduling deletion of a key no vault uses", sched, facts.Facts{"backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "0", "key_state": "Disabled"}, true, ""},
		{"scheduling deletion of a key 40 recovery points use", sched, facts.Facts{"backup_vaults_encrypted_with_it": "0", "recovery_points_encrypted_with_it": "40", "key_state": "Disabled"}, false, FloorCopyKey},
		{"scheduling deletion of a key one vault uses", sched, facts.Facts{"backup_vaults_encrypted_with_it": "1", "key_state": "Disabled"}, false, FloorVaultKey},
		{"scheduling deletion with no facts", sched, nil, false, FloorVaultKey},
	}
	for _, c := range cases {
		d := e.EvaluateWithFacts(c.a, c.f)
		if d.Allowed != c.allow || (c.by != "" && (len(d.Rules) != 1 || d.Rules[0] != c.by)) {
			t.Errorf("%s: %+v", c.name, d)
		}
	}
}

// A threshold is part of the rule set's identity, which every verifier
// signs and a majority must share. Verifiers with different numbers
// therefore cannot form a majority.
func TestAChangedThresholdIsADifferentRuleSet(t *testing.T) {
	text, err := os.ReadFile(filepath.Join("..", "..", "deploy", "examples", "rules.cedar"))
	if err != nil {
		t.Fatal(err)
	}
	const was, now = "context.facts.others_remaining > 3", "context.facts.others_remaining > 2"
	if !strings.Contains(string(text), was) {
		t.Fatal("the example rules no longer state the threshold this test changes")
	}
	a, b := mustEngine(t, string(text)), mustEngine(t, strings.Replace(string(text), was, now, 1))
	if a.RuleSetID() == b.RuleSetID() {
		t.Fatal("two rule files with different thresholds have the same identity")
	}
}
