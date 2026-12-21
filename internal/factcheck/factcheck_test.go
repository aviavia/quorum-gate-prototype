package factcheck

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

const (
	head   = "111100001111"
	member = "222200002222"
)

type fake struct {
	calls []string
	live  map[string]bool // what exists
	// behaviours
	rulesAttached    bool
	onDemandHasPlan  bool
	conditionIgnored bool
	openRefusedToo   bool
	account          string
}

func arg(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (f *fake) Run(_ context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	who := "head"
	if creds != nil {
		who = creds.Token
	}
	call := args[0] + " " + args[1]
	f.calls = append(f.calls, who+": "+call)
	ok := func(v any) ([]byte, string, error) { b, _ := json.Marshal(v); return b, "", nil }
	fail := func(code string) ([]byte, string, error) {
		return nil, "An error occurred (" + code + ") when calling the operation", errors.New("exit 254")
	}
	switch call {
	case "sts get-caller-identity":
		return ok(map[string]string{"Account": f.account})
	case "organizations list-policies":
		if f.rulesAttached {
			return ok(map[string]any{"Policies": []map[string]string{{"Name": "qg-gated-operations"}}})
		}
		return ok(map[string]any{"Policies": []map[string]string{{"Name": "FullAWSAccess"}}})
	case "sts assume-role":
		role := arg(args, "--role-arn")
		name := "member"
		if strings.Contains(role, "-strict-") {
			name = "strict"
		} else if strings.Contains(role, "-open-") {
			name = "open"
		}
		return ok(map[string]any{"Credentials": map[string]string{"AccessKeyId": "k", "SecretAccessKey": "s", "SessionToken": name}})
	case "iam create-role":
		f.live["role "+arg(args, "--role-name")] = true
	case "iam delete-role":
		delete(f.live, "role "+arg(args, "--role-name"))
	case "efs create-file-system":
		f.live["fs"] = true
		return ok(map[string]string{"FileSystemId": "fs-1"})
	case "efs describe-file-systems":
		return ok(map[string]any{"FileSystems": []map[string]string{{"LifeCycleState": "available", "FileSystemArn": "arn:aws:elasticfilesystem:us-east-1:" + member + ":file-system/fs-1"}}})
	case "efs delete-file-system":
		delete(f.live, "fs")
	case "backup create-backup-vault":
		f.live["vault "+arg(args, "--backup-vault-name")] = true
	case "backup delete-backup-vault":
		v := arg(args, "--backup-vault-name")
		if f.live["point "+v] {
			return fail("InvalidRequestException")
		}
		delete(f.live, "vault "+v)
	case "backup start-backup-job":
		f.live["point "+arg(args, "--backup-vault-name")] = true
		return ok(map[string]string{"BackupJobId": arg(args, "--backup-vault-name")})
	case "backup describe-backup-job":
		return ok(map[string]string{"State": "COMPLETED", "RecoveryPointArn": "arn:aws:backup:us-east-1:" + member + ":recovery-point:" + arg(args, "--backup-job-id")})
	case "backup delete-recovery-point":
		delete(f.live, "point "+arg(args, "--backup-vault-name"))
	case "backup describe-recovery-point":
		if f.onDemandHasPlan {
			return ok(map[string]any{"CreatedBy": map[string]string{"BackupPlanId": "p-1"}})
		}
		return ok(map[string]any{})
	case "backup list-recovery-points-by-backup-vault":
		v := arg(args, "--backup-vault-name")
		if !f.live["vault "+v] {
			return fail("ResourceNotFoundException")
		}
		return ok(map[string]any{"RecoveryPoints": []map[string]any{{"RecoveryPointArn": "arn:aws:backup:us-east-1:" + member + ":recovery-point:" + v}}})
	case "backup list-recovery-points-by-resource":
		var ps []map[string]string
		for k := range f.live {
			if strings.HasPrefix(k, "point ") {
				ps = append(ps, map[string]string{"RecoveryPointArn": "arn:aws:backup:us-east-1:" + member + ":recovery-point:" + strings.TrimPrefix(k, "point ")})
			}
		}
		return ok(map[string]any{"RecoveryPoints": ps})
	case "backup describe-backup-vault":
		if !f.live["vault "+arg(args, "--backup-vault-name")] {
			return fail("AccessDeniedException")
		}
		return ok(map[string]int{"NumberOfRecoveryPoints": 1})
	case "backup get-backup-plan":
		return fail("ResourceNotFoundException")
	case "kms create-key":
		f.live["key"] = true
		return ok(map[string]any{"KeyMetadata": map[string]string{"KeyId": "key-1", "Arn": "arn:aws:kms:us-east-1:" + member + ":key/key-1"}})
	case "kms schedule-key-deletion":
		delete(f.live, "key")
	case "kms describe-key":
		return fail("NotFoundException")
	case "kms get-key-last-usage":
		if arg(args, "--key-id") != "key-1" {
			return fail("NotFoundException")
		}
		return ok(map[string]any{"TrackingStartDate": "2026-12-19T12:00:00Z"})
	case "kms disable-key":
		if (who == "strict" && !f.conditionIgnored) || (who == "open" && f.openRefusedToo) {
			return fail("AccessDeniedException")
		}
	}
	return ok(nil)
}

func cfg(f *fake, paid bool) Config {
	f.live, f.account = map[string]bool{}, head
	return Config{AWS: f, HeadAccountID: head, MemberAccountID: member, Region: "us-east-1", AccessRole: "OrganizationAccountAccessRole",
		WithPaidKey: paid, Sleep: func(time.Duration) {}}
}

func line(rs []Result, sub string) Result {
	for _, r := range rs {
		if strings.Contains(r.Name, sub) {
			return r
		}
	}
	return Result{}
}

func TestAllFivePointsAndNothingLeft(t *testing.T) {
	f := &fake{}
	rs, err := Run(context.Background(), cfg(f, true))
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		if r.Status == Fail {
			t.Errorf("%s: %s", r.Name, r.Detail)
		}
	}
	for sub, want := range map[string]string{"names no backup plan": Pass, "covers every vault": Pass, "own count": Pass, "honours the key-usage condition": Pass,
		"last used can be read": Pass, "Reading a backup plan that does not exist": Pass, "Reading a vault that does not exist": Info} {
		if got := line(rs, sub); got.Status != want {
			t.Errorf("%q: %s %s, want %s", sub, got.Status, got.Detail, want)
		}
	}
	if len(f.live) != 0 {
		t.Fatalf("left behind: %v", f.live)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "head: ") && !strings.Contains(c, " sts ") && !strings.Contains(c, "organizations list-policies") {
			t.Errorf("%q ran in the management account", c)
		}
	}
}

func TestWithoutTheKeyOptionNoKeyIsMade(t *testing.T) {
	f := &fake{}
	rs, _ := Run(context.Background(), cfg(f, false))
	if line(rs, "key-usage condition").Status != Skip {
		t.Error("the key check was not skipped")
	}
	for _, c := range f.calls {
		if strings.Contains(c, "kms create-key") {
			t.Fatal("a billed key was made without the option")
		}
	}
}

func TestBrokenAssumptionsShowAsFailures(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*fake)
		want string
	}{
		"an on-demand backup names a plan":        {func(f *fake) { f.onDemandHasPlan = true }, "names no backup plan"},
		"the condition is ignored":                {func(f *fake) { f.conditionIgnored = true }, "honours the key-usage condition"},
		"both roles are refused, proving nothing": {func(f *fake) { f.openRefusedToo = true }, "honours the key-usage condition"},
	} {
		f := &fake{}
		conf := cfg(f, true)
		c.set(f)
		rs, _ := Run(context.Background(), conf)
		if got := line(rs, c.want); got.Status != Fail {
			t.Errorf("%s: %s %s", name, got.Status, got.Detail)
		}
		if len(f.live) != 0 {
			t.Errorf("%s: left behind %v", name, f.live)
		}
	}
}

func TestItWillNotStartWhereItCouldNotCleanUp(t *testing.T) {
	f := &fake{}
	conf := cfg(f, true)
	f.rulesAttached = true
	if _, err := Run(context.Background(), conf); err == nil || len(f.live) != 0 {
		t.Fatalf("it ran with the gate's rules in place: %v", err)
	}
	f = &fake{}
	conf = cfg(f, true)
	f.account = member
	if _, err := Run(context.Background(), conf); err == nil || len(f.calls) != 1 {
		t.Fatalf("wrong sign-in: %v, calls %v", err, f.calls)
	}
}
