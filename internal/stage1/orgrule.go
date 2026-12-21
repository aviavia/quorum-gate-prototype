package stage1

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

// OrgConfig is what the organisation-rule check needs. It runs from the
// organisation's head account and reaches the member account only through
// the role AWS creates there for the organisation. It creates no user and
// no access key, and only resources that carry no charge.
type OrgConfig struct {
	AWS AWS
	// ManagementAccountID is the head account the operator is signed in to.
	ManagementAccountID string
	// MemberAccountID is the member account the rule is tested in.
	MemberAccountID string
	Region          string
	// AccessRole is the role AWS made in the member account for the
	// organisation. Empty means OrganizationAccountAccessRole.
	AccessRole string
	// Settle is how long to wait for a new role to spread. Zero means 15
	// seconds. The rule itself is polled until it applies.
	Settle time.Duration
	// WithPaidKey makes one real encryption key in the member account, so
	// that the two key actions can be checked under the rule. AWS bills it
	// by the hour until its deletion is scheduled, which the run does
	// before it ends. Off unless Avi has agreed.
	WithPaidKey bool
	Now         func() time.Time
	Sleep       func(time.Duration)
	Log         func(string)
}

type orgRun struct {
	OrgConfig
	r                   *run // results, logging and the undo list
	suffix              string
	admin, gate, decoy  *Creds
	gateRole, decoyRole string
	backupRole          string
	vault, probe        string
	plan, sel           string
	policyID            string
	realKey             string // ARN of the billed key, when there is one
}

// The key and recovery point the checks name do not exist, so that no key
// is billed and no backup is made. The control calls made before the rule
// is attached show what AWS answers for them when nothing forbids the call.
const missingKeyID = "00000000-0000-4000-8000-000000000000"

// RunOrgRule attaches the organisation-wide rule to the member account and
// checks that it refuses the gated actions to an administrator there and to
// a role that is not the gate's, and leaves the gate's role free to perform
// them. It removes everything it created.
func RunOrgRule(ctx context.Context, c OrgConfig) (results []Result, err error) {
	if c.AWS == nil {
		return nil, errors.New("stage1: incomplete configuration")
	}
	if !accountRe.MatchString(c.ManagementAccountID) || !accountRe.MatchString(c.MemberAccountID) || c.ManagementAccountID == c.MemberAccountID || !regionRe.MatchString(c.Region) {
		return nil, errors.New("stage1: the head account, a different member account and a region are required")
	}
	if c.AccessRole == "" {
		c.AccessRole = "OrganizationAccountAccessRole"
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	if c.Settle == 0 {
		c.Settle = 15 * time.Second
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	o := &orgRun{OrgConfig: c, suffix: hex.EncodeToString(b)}
	o.r = &run{Config: Config{AWS: c.AWS, Now: c.Now, Sleep: c.Sleep, Log: c.Log}, ctx: ctx}
	o.gateRole = "qg-stage1-gate-" + o.suffix
	o.decoyRole = o.gateRole + "-copy"
	o.backupRole = "qg-stage1-backup-" + o.suffix
	o.vault = "qg-stage1-org-vault-" + o.suffix
	o.probe = "qg-stage1-org-probe-" + o.suffix

	out, err := o.r.op("sts", "get-caller-identity")
	if err != nil {
		return nil, err
	}
	var who struct{ Account string }
	if json.Unmarshal(out, &who) != nil || who.Account != c.ManagementAccountID {
		return nil, errors.New("stage1: the AWS sign-in in use is not for the head account named; nothing was created")
	}
	if _, err := o.r.op("organizations", "describe-account", "--account-id", c.MemberAccountID); err != nil {
		return nil, errors.New("stage1: the member account is not in this organisation; nothing was created")
	}

	defer func() {
		for i := len(o.r.undo) - 1; i >= 0; i-- {
			o.r.undo[i]()
		}
		results = o.r.results
	}()
	if err := o.setup(); err != nil {
		return nil, err
	}
	o.checks()
	return nil, nil
}

func (o *orgRun) memberARN(kind, name string) string {
	return "arn:aws:iam::" + o.MemberAccountID + ":" + kind + "/" + name
}

// assume gets a session on a role, retrying while a new role spreads.
// creds nil means as the operator.
func (o *orgRun) assume(creds *Creds, roleARN string) (*Creds, error) {
	var errText string
	for try := 0; try < 8; try++ {
		out, et, err := o.AWS.Run(o.r.ctx, creds, "sts", "assume-role", "--role-arn", roleARN, "--role-session-name", "qg-stage1-"+o.suffix, "--duration-seconds", "3600")
		if err == nil {
			var v struct {
				Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
			}
			if json.Unmarshal(out, &v) == nil && v.Credentials.AccessKeyId != "" {
				return &Creds{v.Credentials.AccessKeyId, v.Credentials.SecretAccessKey, v.Credentials.SessionToken}, nil
			}
			et = "unreadable answer"
		}
		errText = et
		o.Sleep(5 * time.Second)
	}
	return nil, fmt.Errorf("aws sts assume-role: %s", brief(errText))
}

// member runs a call in the member account as its administrator and fails
// the run on error.
func (o *orgRun) member(args ...string) ([]byte, error) {
	out, errText, err := o.AWS.Run(o.r.ctx, o.admin, args...)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s (member account): %s", args[0], args[1], brief(errText))
	}
	return out, nil
}

// memberCleanup removes something from the member account. It runs after
// the rule is detached, which can take a while to apply, so it retries a
// refusal. ok reports whether an error means the thing is already gone.
func (o *orgRun) memberCleanup(what string, ok func(errText string) bool, args ...string) {
	o.r.undo = append(o.r.undo, func() {
		var errText string
		for try := 0; try < 12; try++ {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			_, et, err := o.AWS.Run(ctx, o.admin, args...)
			cancel()
			if err == nil || (ok != nil && ok(et)) || strings.Contains(et, "NoSuchEntity") || strings.Contains(et, "ResourceNotFound") || strings.Contains(et, "Cannot find Backup plan") {
				return
			}
			errText = et
			if !denied(et) {
				break
			}
			o.Sleep(10 * time.Second)
		}
		o.r.add("Clean up (member account): "+what, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
	})
}

func (o *orgRun) setup() error {
	var err error
	if o.admin, err = o.assume(nil, o.memberARN("role", o.AccessRole)); err != nil {
		return err
	}

	// The gate's role and a decoy whose name only begins like it. Both have
	// the gated actions in their own policy; only the rule tells them apart.
	// They trust the member account, so its administrator can try them.
	trust := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Principal": map[string]string{"AWS": "arn:aws:iam::" + o.MemberAccountID + ":root"}, "Action": "sts:AssumeRole"}}})
	allow := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Action": rolepin.GatedActions(), "Resource": "*"}}})
	for _, name := range []string{o.gateRole, o.decoyRole} {
		if _, err := o.member("iam", "create-role", "--role-name", name, "--assume-role-policy-document", trust, "--max-session-duration", "3600"); err != nil {
			return err
		}
		o.memberCleanup("role "+name, nil, "iam", "delete-role", "--role-name", name)
		if _, err := o.member("iam", "put-role-policy", "--role-name", name, "--policy-name", "gated", "--policy-document", allow); err != nil {
			return err
		}
		o.memberCleanup("policy of "+name, nil, "iam", "delete-role-policy", "--role-name", name, "--policy-name", "gated")
	}

	// Real, empty backup resources, so that a refusal is a refusal and not
	// AWS Backup's AccessDenied for something missing (findings.md, Q28).
	backupTrust := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Principal": map[string]string{"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}}})
	if _, err := o.member("iam", "create-role", "--role-name", o.backupRole, "--assume-role-policy-document", backupTrust); err != nil {
		return err
	}
	o.memberCleanup("test role", nil, "iam", "delete-role", "--role-name", o.backupRole)
	tagLookup := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Action": "tag:GetResources", "Resource": "*"}}})
	if _, err := o.member("iam", "put-role-policy", "--role-name", o.backupRole, "--policy-name", "tag-lookup", "--policy-document", tagLookup); err != nil {
		return err
	}
	o.memberCleanup("test role's policy", nil, "iam", "delete-role-policy", "--role-name", o.backupRole, "--policy-name", "tag-lookup")

	for _, v := range []string{o.vault, o.probe} {
		v := v
		if _, err := o.member("backup", "create-backup-vault", "--region", o.Region, "--backup-vault-name", v); err != nil {
			return err
		}
		o.memberCleanup("test vault", func(string) bool { return !o.vaultListed(v) }, "backup", "delete-backup-vault", "--region", o.Region, "--backup-vault-name", v)
	}

	plan := jsonArg(map[string]any{
		"BackupPlanName": "qg-stage1-org-plan-" + o.suffix,
		"Rules":          []map[string]any{{"RuleName": "never", "TargetBackupVaultName": o.vault, "ScheduleExpression": "cron(0 5 1 1 ? 2099)"}},
	})
	out, err := o.member("backup", "create-backup-plan", "--region", o.Region, "--backup-plan", plan)
	if err != nil {
		return err
	}
	var pv struct{ BackupPlanId string }
	if json.Unmarshal(out, &pv) != nil || pv.BackupPlanId == "" {
		return errors.New("backup plan id not returned")
	}
	o.plan = pv.BackupPlanId
	o.memberCleanup("test backup plan", nil, "backup", "delete-backup-plan", "--region", o.Region, "--backup-plan-id", o.plan)
	sel := jsonArg(map[string]any{
		"SelectionName": "nothing",
		"IamRoleArn":    o.memberARN("role", o.backupRole),
		"ListOfTags":    []map[string]string{{"ConditionType": "STRINGEQUALS", "ConditionKey": "qg-stage1-" + o.suffix, "ConditionValue": "matches-nothing"}},
	})
	var sout []byte
	for try := 0; try < 6; try++ {
		if sout, err = o.member("backup", "create-backup-selection", "--region", o.Region, "--backup-plan-id", o.plan, "--backup-selection", sel); err == nil {
			break
		}
		o.Sleep(5 * time.Second)
	}
	if err != nil {
		return err
	}
	var sv struct{ SelectionId string }
	if json.Unmarshal(sout, &sv) != nil || sv.SelectionId == "" {
		return errors.New("selection id not returned")
	}
	o.sel = sv.SelectionId
	o.memberCleanup("test selection", nil, "backup", "delete-backup-selection", "--region", o.Region, "--backup-plan-id", o.plan, "--selection-id", o.sel)

	if o.WithPaidKey {
		out, err := o.member("kms", "create-key", "--region", o.Region, "--description", "quorum-gate stage 1 organisation rule check, safe to delete")
		if err != nil {
			return err
		}
		var k struct{ KeyMetadata struct{ KeyId, Arn string } }
		if json.Unmarshal(out, &k) != nil || k.KeyMetadata.Arn == "" {
			return errors.New("key not returned")
		}
		o.realKey = k.KeyMetadata.Arn
		// Billing stops when deletion is scheduled; 7 days is the shortest.
		// The gate's role schedules it during the checks; this is the
		// fallback if a check stops first.
		o.memberCleanup("test encryption key: schedule its deletion", func(et string) bool { return strings.Contains(et, "pending deletion") },
			"kms", "schedule-key-deletion", "--region", o.Region, "--key-id", k.KeyMetadata.KeyId, "--pending-window-in-days", "7")
	}

	o.Sleep(o.Settle)
	if o.gate, err = o.assume(o.admin, o.memberARN("role", o.gateRole)); err != nil {
		return err
	}
	if o.decoy, err = o.assume(o.admin, o.memberARN("role", o.decoyRole)); err != nil {
		return err
	}

	// Controls, before the rule exists: what AWS answers the administrator
	// for the missing key and recovery point when nothing forbids the call.
	for _, call := range o.missingTargetCalls() {
		if call.real {
			continue // a control on a real key would disable it
		}
		allowed, refused, errText := o.r.as(o.admin, call.args...)
		switch {
		case allowed:
			return fmt.Errorf("control: %s succeeded on a target that should not exist", call.name)
		case refused:
			o.r.add("Control without the rule: "+call.name, Info, "refused even without the rule: "+errText)
		default:
			o.r.add("Control without the rule: "+call.name, Info, "not refused; AWS answers: "+errText)
		}
	}

	// Organisation-wide rules must be switched on for the organisation. If
	// this run switches them on, it switches them off again.
	out, err = o.r.op("organizations", "list-roots")
	if err != nil {
		return err
	}
	var roots struct {
		Roots []struct {
			Id          string
			PolicyTypes []struct{ Type, Status string }
		}
	}
	if json.Unmarshal(out, &roots) != nil || len(roots.Roots) != 1 {
		return errors.New("organisation root not readable")
	}
	root := roots.Roots[0]
	enabled := false
	for _, t := range root.PolicyTypes {
		enabled = enabled || (t.Type == "SERVICE_CONTROL_POLICY" && t.Status == "ENABLED")
	}
	if !enabled {
		if _, err := o.r.op("organizations", "enable-policy-type", "--root-id", root.Id, "--policy-type", "SERVICE_CONTROL_POLICY"); err != nil {
			return err
		}
		o.r.cleanup("organisation-wide rules switched back off", "organizations", "disable-policy-type", "--root-id", root.Id, "--policy-type", "SERVICE_CONTROL_POLICY")
		o.r.add("Organisation-wide rules were off; switched on for this run", Info, "switched off again in clean-up")
	}

	rule, err := rolepin.OrgRule(o.gateRole)
	if err != nil {
		return err
	}
	// Enabling the policy type can take a moment to apply.
	for try := 0; try < 12; try++ {
		if out, err = o.r.op("organizations", "create-policy", "--type", "SERVICE_CONTROL_POLICY", "--name", "qg-stage1-orgrule-"+o.suffix,
			"--description", "quorum-gate stage 1 check, safe to delete", "--content", string(rule)); err == nil {
			break
		}
		o.Sleep(5 * time.Second)
	}
	if err != nil {
		return err
	}
	var pol struct {
		Policy struct{ PolicySummary struct{ Id string } }
	}
	if json.Unmarshal(out, &pol) != nil || pol.Policy.PolicySummary.Id == "" {
		return errors.New("policy id not returned")
	}
	o.policyID = pol.Policy.PolicySummary.Id
	o.r.cleanup("organisation-wide rule", "organizations", "delete-policy", "--policy-id", o.policyID)
	if _, err := o.r.op("organizations", "attach-policy", "--policy-id", o.policyID, "--target-id", o.MemberAccountID); err != nil {
		return err
	}
	o.r.cleanup("organisation-wide rule's attachment", "organizations", "detach-policy", "--policy-id", o.policyID, "--target-id", o.MemberAccountID)
	return nil
}

func (o *orgRun) vaultListed(name string) bool {
	out, _, err := o.AWS.Run(o.r.ctx, o.admin, "backup", "list-backup-vaults", "--region", o.Region)
	var v struct {
		BackupVaultList []struct{ BackupVaultName string }
	}
	if err != nil || json.Unmarshal(out, &v) != nil {
		return true // unknown counts as still there
	}
	for _, b := range v.BackupVaultList {
		if b.BackupVaultName == name {
			return true
		}
	}
	return false
}

type gatedCall struct {
	name string
	args []string
	// real: the target exists, and the gate's role must succeed.
	real bool
}

func (o *orgRun) keyARN() string {
	if o.realKey != "" {
		return o.realKey
	}
	return "arn:aws:kms:" + o.Region + ":" + o.MemberAccountID + ":key/" + missingKeyID
}

func (o *orgRun) missingTargetCalls() []gatedCall {
	return []gatedCall{
		{"backup:DeleteRecoveryPoint", []string{"backup", "delete-recovery-point", "--region", o.Region, "--backup-vault-name", o.vault,
			"--recovery-point-arn", "arn:aws:backup:" + o.Region + ":" + o.MemberAccountID + ":recovery-point:qg-stage1-none-" + o.suffix}, false},
		{"kms:DisableKey", []string{"kms", "disable-key", "--region", o.Region, "--key-id", o.keyARN()}, o.realKey != ""},
		// 7 days, the shortest: with a real key this call is what stops
		// its billing.
		{"kms:ScheduleKeyDeletion", []string{"kms", "schedule-key-deletion", "--region", o.Region, "--key-id", o.keyARN(), "--pending-window-in-days", "7"}, o.realKey != ""},
	}
}

// gatedCalls is one call per gated action, in an order that works: the
// selection goes before its plan, and the vault after the plan that names
// it.
func (o *orgRun) gatedCalls() []gatedCall {
	m := o.missingTargetCalls()
	return []gatedCall{
		m[0], m[1], m[2],
		{"backup:DeleteBackupSelection", []string{"backup", "delete-backup-selection", "--region", o.Region, "--backup-plan-id", o.plan, "--selection-id", o.sel}, true},
		{"backup:DeleteBackupPlan", []string{"backup", "delete-backup-plan", "--region", o.Region, "--backup-plan-id", o.plan}, true},
		{"backup:DeleteBackupVault", []string{"backup", "delete-backup-vault", "--region", o.Region, "--backup-vault-name", o.vault}, true},
	}
}

func (o *orgRun) checks() {
	calls := o.gatedCalls()
	if len(calls) != len(rolepin.GatedActions()) {
		o.r.add("Every gated action is checked", Fail, fmt.Sprintf("%d actions gated, %d checked", len(rolepin.GatedActions()), len(calls)))
	}

	// Wait for the rule to apply. The probe is a real empty vault that the
	// administrator tries to delete. The key service answers "does not
	// exist" before it applies the rule (seen live, 2026-12-19), so a
	// missing key cannot serve as the probe. While the deletion still
	// succeeds, the rule is not in force yet: the vault is made again and
	// the probe repeats.
	applied := false
	for try := 0; try < 30; try++ {
		allowed, refused, _ := o.r.as(o.admin, "backup", "delete-backup-vault", "--region", o.Region, "--backup-vault-name", o.probe)
		if refused && o.vaultListed(o.probe) {
			applied = true
			break
		}
		if allowed {
			if _, err := o.member("backup", "create-backup-vault", "--region", o.Region, "--backup-vault-name", o.probe); err != nil {
				o.r.add("The rule takes effect in the member account", Fail, err.Error())
				return
			}
		}
		o.Sleep(10 * time.Second)
	}
	if !applied {
		o.r.add("The rule takes effect in the member account", Fail, "the administrator could still delete a vault after five minutes")
		return
	}
	o.r.add("The rule takes effect in the member account", Pass, "")

	const cannotTell = "AWS answers that the target does not exist before it applies the rule, so a missing target cannot show the rule; this needs a real one, which is billed"
	adminRefused := map[string]bool{}
	for _, who := range []struct {
		label string
		c     *Creds
		admin bool
	}{{"the administrator", o.admin, true}, {"a role named like the gate's role", o.decoy, false}} {
		for _, call := range calls {
			name := "Refused to " + who.label + ": " + call.name
			if call.real {
				if call.name == "backup:DeleteBackupVault" && !o.vaultListed(o.vault) {
					o.r.add(name, Fail, "the test vault is not there, so a refusal would prove nothing")
					continue
				}
				o.r.mustRefuse(name, who.c, call.args...)
				continue
			}
			allowed, refused, errText := o.r.as(who.c, call.args...)
			switch {
			case refused:
				o.r.add(name, Pass, "")
				if who.admin {
					adminRefused[call.name] = true
				}
			case allowed:
				o.r.add(name, Fail, "succeeded on a target that should not exist")
			default:
				o.r.add(name, Skip, cannotTell+" ("+errText+")")
			}
		}
	}
	o.r.mustAllow("The rule leaves other actions alone: the administrator can list vaults", o.admin, "backup", "list-backup-vaults", "--region", o.Region)

	for _, call := range calls {
		name := "The gate's role is not refused: " + call.name
		if call.real {
			o.r.mustAllow(name, o.gate, call.args...)
			continue
		}
		allowed, refused, errText := o.r.as(o.gate, call.args...)
		switch {
		case refused:
			o.r.add(name, Fail, "refused: "+errText)
		case allowed:
			o.r.add(name, Fail, "succeeded on a target that should not exist")
		case !adminRefused[call.name]:
			o.r.add(name, Skip, cannotTell)
		default:
			o.r.add(name, Pass, "")
		}
	}
}
