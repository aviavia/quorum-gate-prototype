package stage1

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

const (
	headAcct   = "111111111111"
	memberAcct = "222222222222"
)

// orgFake stands in for AWS Organizations and one member account. It
// enforces the attached rule from the rule's own text, so the test checks
// what rolepin.OrgRule generates.
type orgFake struct {
	t          *testing.T
	ignoreRule bool // AWS as if the rule did nothing
	// keyExistenceFirst: the key service says a missing key does not exist
	// before it applies the rule, as AWS appeared to in the live run.
	keyExistenceFirst bool
	scpOn             bool
	rule              map[string]any
	attached          bool
	live              map[string]bool
	calls             []string
}

func newOrgFake(t *testing.T) *orgFake { return &orgFake{t: t, live: map[string]bool{}} }

func ok(body string) ([]byte, string, error) { return []byte(body), "", nil }

func creds(name string) string {
	return fmt.Sprintf(`{"Credentials":{"AccessKeyId":%q,"SecretAccessKey":"s","SessionToken":"t"}}`, name)
}

var gatedCmd = map[string]string{
	"backup delete-recovery-point":   "backup:DeleteRecoveryPoint",
	"backup delete-backup-selection": "backup:DeleteBackupSelection",
	"backup delete-backup-plan":      "backup:DeleteBackupPlan",
	"backup delete-backup-vault":     "backup:DeleteBackupVault",
	"kms disable-key":                "kms:DisableKey",
	"kms schedule-key-deletion":      "kms:ScheduleKeyDeletion",
}

// denies applies the attached rule to one principal and action.
func (f *orgFake) denies(principal, act string) bool {
	if f.ignoreRule || !f.attached {
		return false
	}
	st := f.rule["Statement"].([]any)[0].(map[string]any)
	listed := false
	for _, a := range st["Action"].([]any) {
		listed = listed || a == act
	}
	pattern := st["Condition"].(map[string]any)["ArnNotLike"].(map[string]any)["aws:PrincipalArn"].(string)
	arn := "arn:aws:iam::" + memberAcct + ":role/" + principal
	exempt := strings.TrimPrefix(pattern, "arn:aws:iam::*:") == strings.TrimPrefix(arn, "arn:aws:iam::"+memberAcct+":")
	return listed && !exempt
}

func (f *orgFake) Run(_ context.Context, c *Creds, args ...string) ([]byte, string, error) {
	cmd := args[0] + " " + args[1]
	f.calls = append(f.calls, cmd)
	if c == nil {
		return f.operator(cmd, args)
	}
	who := c.KeyID
	if act, gated := gatedCmd[cmd]; gated {
		if f.keyExistenceFirst && args[0] == "kms" && !f.isRealKey(args) {
			return fail("NotFoundException")
		}
		if f.denies(who, act) {
			return nil, "An error occurred (AccessDeniedException) with an explicit deny in a service control policy", fmt.Errorf("exit 254")
		}
		if who == "admin" || who == "OrganizationAccountAccessRole" || strings.HasPrefix(who, "qg-stage1-gate-") {
			return f.gatedEffect(cmd, args)
		}
		return fail("AccessDenied")
	}
	if who != "admin" {
		return fail("AccessDenied")
	}
	switch cmd {
	case "sts assume-role":
		name := arg(args, "--role-arn")[strings.LastIndex(arg(args, "--role-arn"), "/")+1:]
		if !f.live["role:"+name] {
			return fail("AccessDenied")
		}
		return ok(creds(name))
	case "iam create-role":
		f.live["role:"+arg(args, "--role-name")] = true
		return ok("{}")
	case "iam delete-role":
		for k := range f.live {
			if strings.HasPrefix(k, "rp:"+arg(args, "--role-name")+"/") {
				return fail("DeleteConflict")
			}
		}
		return f.remove("role:"+arg(args, "--role-name"), "NoSuchEntity")
	case "iam put-role-policy":
		f.live["rp:"+arg(args, "--role-name")+"/"+arg(args, "--policy-name")] = true
		return ok("{}")
	case "iam delete-role-policy":
		return f.remove("rp:"+arg(args, "--role-name")+"/"+arg(args, "--policy-name"), "NoSuchEntity")
	case "backup create-backup-vault":
		f.live["vault:"+arg(args, "--backup-vault-name")] = true
		return ok("{}")
	case "kms create-key":
		f.live["key"] = true
		return ok(`{"KeyMetadata":{"KeyId":"k1","Arn":"arn:aws:kms:us-east-1:` + memberAcct + `:key/k1"}}`)
	case "backup list-backup-vaults":
		var v []string
		for k := range f.live {
			if n, found := strings.CutPrefix(k, "vault:"); found {
				v = append(v, `{"BackupVaultName":"`+n+`"}`)
			}
		}
		return ok(`{"BackupVaultList":[` + strings.Join(v, ",") + `]}`)
	case "backup create-backup-plan":
		f.live["plan:p1"] = true
		return ok(`{"BackupPlanId":"p1"}`)
	case "backup create-backup-selection":
		if !f.live["rp:"+strings.TrimPrefix(memberRoleName(f), "")+"/tag-lookup"] {
			return nil, "IAM Role is not authorized to call tag:GetResources", fmt.Errorf("exit 254")
		}
		f.live["sel:s1"] = true
		return ok(`{"SelectionId":"s1"}`)
	}
	f.t.Errorf("fake: unexpected member call %q", cmd)
	return fail("Unexpected")
}

func (f *orgFake) isRealKey(args []string) bool {
	id := arg(args, "--key-id")
	return id == "k1" || strings.HasSuffix(id, ":key/k1")
}

// memberRoleName finds the AWS Backup test role.
func memberRoleName(f *orgFake) string {
	for k := range f.live {
		if n, found := strings.CutPrefix(k, "role:qg-stage1-backup-"); found {
			return "qg-stage1-backup-" + n
		}
	}
	return ""
}

func (f *orgFake) remove(key, missing string) ([]byte, string, error) {
	if !f.live[key] {
		return fail(missing)
	}
	delete(f.live, key)
	return ok("{}")
}

func (f *orgFake) gatedEffect(cmd string, args []string) ([]byte, string, error) {
	switch cmd {
	case "backup delete-recovery-point":
		return fail("ResourceNotFoundException")
	case "kms disable-key", "kms schedule-key-deletion":
		if !f.isRealKey(args) {
			return fail("NotFoundException")
		}
		if f.live["key-pending"] {
			return nil, "An error occurred (KMSInvalidStateException): key is pending deletion", fmt.Errorf("exit 254")
		}
		if cmd == "kms schedule-key-deletion" {
			delete(f.live, "key")
			f.live["key-pending"] = true
		}
		return ok("{}")
	case "backup delete-backup-selection":
		return f.remove("sel:"+arg(args, "--selection-id"), "ResourceNotFoundException")
	case "backup delete-backup-plan":
		if f.live["sel:s1"] {
			return fail("InvalidRequestException")
		}
		return f.remove("plan:"+arg(args, "--backup-plan-id"), "ResourceNotFoundException")
	default: // delete-backup-vault: AWS says AccessDenied for a missing vault
		return f.remove("vault:"+arg(args, "--backup-vault-name"), "AccessDeniedException")
	}
}

func (f *orgFake) operator(cmd string, args []string) ([]byte, string, error) {
	switch cmd {
	case "sts get-caller-identity":
		return ok(`{"Account":"` + headAcct + `"}`)
	case "organizations describe-account":
		if arg(args, "--account-id") != memberAcct {
			return fail("AccountNotFoundException")
		}
		return ok("{}")
	case "sts assume-role":
		return ok(creds("admin"))
	case "organizations list-roots":
		types := "[]"
		if f.scpOn {
			types = `[{"Type":"SERVICE_CONTROL_POLICY","Status":"ENABLED"}]`
		}
		return ok(`{"Roots":[{"Id":"r-test","PolicyTypes":` + types + `}]}`)
	case "organizations enable-policy-type":
		f.scpOn = true
		f.live["scp-type"] = true
		return ok("{}")
	case "organizations disable-policy-type":
		f.scpOn = false
		return f.remove("scp-type", "PolicyTypeNotEnabledException")
	case "organizations create-policy":
		if !f.scpOn {
			return fail("PolicyTypeNotEnabledException")
		}
		if err := json.Unmarshal([]byte(arg(args, "--content")), &f.rule); err != nil {
			f.t.Fatal(err)
		}
		f.live["policy"] = true
		return ok(`{"Policy":{"PolicySummary":{"Id":"p-test"}}}`)
	case "organizations delete-policy":
		if f.attached {
			return fail("PolicyInUseException")
		}
		return f.remove("policy", "PolicyNotFoundException")
	case "organizations attach-policy":
		if arg(args, "--target-id") != memberAcct {
			f.t.Errorf("rule attached to %s, not the member account", arg(args, "--target-id"))
		}
		f.attached = true
		return ok("{}")
	case "organizations detach-policy":
		f.attached = false
		return ok("{}")
	}
	f.t.Errorf("fake: unexpected operator call %q", cmd)
	return fail("Unexpected")
}

func orgConfig(f *orgFake) OrgConfig {
	return OrgConfig{AWS: f, ManagementAccountID: headAcct, MemberAccountID: memberAcct, Region: "us-east-1",
		Now: func() time.Time { return time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC) }, Sleep: func(time.Duration) {}}
}

func TestOrgRuleHoldsAsDesigned(t *testing.T) {
	f := newOrgFake(t)
	rs, err := RunOrgRule(context.Background(), orgConfig(f))
	if err != nil {
		t.Fatal(err)
	}
	pass, failed, skip, _ := Summary(rs)
	if failed != 0 || skip != 0 {
		t.Errorf("failed %d, skipped %d:\n%s", failed, skip, strings.Join(append(byStatus(rs, Fail), byStatus(rs, Skip)...), "\n"))
	}
	// 1 takes effect + 6 admin + 6 decoy + 1 other actions + 6 gate.
	if pass != 20 {
		t.Errorf("pass %d, want 20", pass)
	}
	if len(f.live) != 0 || f.attached || f.scpOn {
		t.Errorf("left behind: %v attached=%v rules-on=%v", f.live, f.attached, f.scpOn)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "kms create") || strings.HasPrefix(c, "iam create-user") || strings.HasPrefix(c, "iam create-access-key") {
			t.Errorf("forbidden call: %s", c)
		}
	}
}

func TestOrgRuleLeavesRulesOnIfTheyWereOn(t *testing.T) {
	f := newOrgFake(t)
	f.scpOn = true
	if _, err := RunOrgRule(context.Background(), orgConfig(f)); err != nil {
		t.Fatal(err)
	}
	if !f.scpOn {
		t.Error("switched off organisation-wide rules it did not switch on")
	}
}

func TestOrgRuleReportsARuleThatDoesNothing(t *testing.T) {
	f := newOrgFake(t)
	f.ignoreRule = true
	rs, err := RunOrgRule(context.Background(), orgConfig(f))
	if err != nil {
		t.Fatal(err)
	}
	if got := byStatus(rs, Fail); len(got) == 0 || !strings.Contains(got[0], "takes effect") {
		t.Errorf("want the rule reported as not taking effect, got %v", got)
	}
	if len(f.live) != 0 {
		t.Errorf("left behind: %v", f.live)
	}
}

func TestOrgRuleRefusesTheHeadAccountAsMember(t *testing.T) {
	f := newOrgFake(t)
	c := orgConfig(f)
	c.MemberAccountID = headAcct
	if _, err := RunOrgRule(context.Background(), c); err == nil {
		t.Fatal("accepted the head account as the member")
	}
	if len(f.calls) != 0 {
		t.Errorf("made calls: %v", f.calls)
	}
}

func TestGatedActionsAreTheSix(t *testing.T) {
	want := []string{"backup:DeleteBackupPlan", "backup:DeleteBackupSelection", "backup:DeleteBackupVault", "backup:DeleteRecoveryPoint", "kms:DisableKey", "kms:ScheduleKeyDeletion"}
	if got := rolepin.GatedActions(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v", got)
	}
	if _, err := rolepin.OrgRule("gate-*"); err == nil {
		t.Error("accepted a wildcard in the role name")
	}
}

func TestOrgRuleSkipsWhatAMissingKeyCannotShow(t *testing.T) {
	f := newOrgFake(t)
	f.keyExistenceFirst = true
	rs, err := RunOrgRule(context.Background(), orgConfig(f))
	if err != nil {
		t.Fatal(err)
	}
	pass, failed, skip, _ := Summary(rs)
	// Two key actions, each for the administrator, the decoy and the gate.
	if failed != 0 || skip != 6 || pass != 14 {
		t.Errorf("pass %d, failed %d, skip %d:\n%s", pass, failed, skip, strings.Join(append(byStatus(rs, Fail), byStatus(rs, Skip)...), "\n"))
	}
	for _, s := range byStatus(rs, Skip) {
		if !strings.Contains(s, "kms:") {
			t.Errorf("unexpected skip: %s", s)
		}
	}
}

func TestOrgRuleWithPaidKeyChecksTheKeyActions(t *testing.T) {
	f := newOrgFake(t)
	f.keyExistenceFirst = true
	c := orgConfig(f)
	c.WithPaidKey = true
	rs, err := RunOrgRule(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	pass, failed, skip, _ := Summary(rs)
	if failed != 0 || skip != 0 || pass != 20 {
		t.Errorf("pass %d, failed %d, skip %d:\n%s", pass, failed, skip, strings.Join(append(byStatus(rs, Fail), byStatus(rs, Skip)...), "\n"))
	}
	if f.live["key"] || !f.live["key-pending"] {
		t.Error("the key's deletion was not scheduled")
	}
	creates := 0
	for _, call := range f.calls {
		if call == "kms create-key" {
			creates++
		}
	}
	if creates != 1 {
		t.Errorf("%d keys made, want 1", creates)
	}
}

func TestOrgRuleSchedulesTheKeyEvenIfTheRuleNeverApplies(t *testing.T) {
	f := newOrgFake(t)
	f.ignoreRule = true
	c := orgConfig(f)
	c.WithPaidKey = true
	if _, err := RunOrgRule(context.Background(), c); err != nil {
		t.Fatal(err)
	}
	if f.live["key"] || !f.live["key-pending"] {
		t.Error("the key was left billing")
	}
}
