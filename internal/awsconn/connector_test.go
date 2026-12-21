package awsconn

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

const account = "111122223333"

type fakeSigner struct {
	calls  int
	refuse bool
	fail   bool
}

var errRefused = errors.New("refused")

func (f *fakeSigner) Token(_ context.Context, a action.RawAction, _ []verdict.Verdict) (string, error) {
	f.calls++
	switch {
	case f.refuse:
		return "", errRefused
	case f.fail:
		return "", errors.New("enclave down")
	}
	return "token-for-" + a.ID, nil
}

type fakeAWS struct {
	exists      bool
	existsErr   error
	selections  []string
	selErr      error
	exchangeErr error
	denyOp      string
	failOp      string
	log         []string
}

func (f *fakeAWS) Exists(_ context.Context, c Call) (bool, error) {
	f.log = append(f.log, "read "+c.Op)
	return f.exists, f.existsErr
}

func (f *fakeAWS) PlanSelections(_ context.Context, _, plan string) ([]string, error) {
	f.log = append(f.log, "list "+plan)
	return f.selections, f.selErr
}

func (f *fakeAWS) Exchange(_ context.Context, region, role, session, token string) (Session, error) {
	f.log = append(f.log, "exchange "+role+" "+session+" "+token)
	if f.exchangeErr != nil {
		return Session{}, f.exchangeErr
	}
	return Session{KeyID: "k", Secret: "s", Token: "session-" + session}, nil
}

func (f *fakeAWS) Do(_ context.Context, s Session, c Call) (bool, error) {
	line := "do " + c.Op + " " + c.Target
	for _, k := range []string{"BackupVaultName", "BackupPlanId", "SelectionId", "PendingWindowInDays"} {
		if v := c.Params[k]; v != "" {
			line += " " + k + "=" + v
		}
	}
	f.log = append(f.log, line+" as "+s.Token)
	if c.Op == f.denyOp {
		return true, errors.New("AccessDeniedException")
	}
	if c.Op == f.failOp {
		return false, errors.New("ThrottlingException")
	}
	return false, nil
}

func act(op, arn string, params map[string]string) action.RawAction {
	cat := action.BackupDeletion
	if strings.HasPrefix(op, "kms:") {
		cat = action.KeyDestruction
	}
	if params == nil {
		params = map[string]string{}
	}
	return action.RawAction{ID: "req-1", RequesterID: "aws-sso:u-1", RequesterType: action.Human, Category: cat, Operation: op,
		AccountID: account, Region: "us-east-1", ResourceARN: arn, Parameters: params, TicketRef: "OPS-1",
		RequestedAt: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}
}

func arn(service, rest string) string {
	return "arn:aws:" + service + ":us-east-1:" + account + ":" + rest
}

func conn(t *testing.T, s *fakeSigner, a *fakeAWS) *Connector {
	t.Helper()
	c, err := New(Config{Signer: s, AWS: a, RoleName: "qg-gate", Accounts: []string{account},
		CheckerRefused: func(err error) bool { return errors.Is(err, errRefused) }})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEachOperationMakesItsOneCallOnItsTarget(t *testing.T) {
	key := arn("kms", "key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18")
	rp := arn("backup", "recovery-point:abc-123")
	cases := []struct {
		a    action.RawAction
		want string
	}{
		{act("backup:DeleteBackupVault", arn("backup", "backup-vault:dev-scratch"), nil), "do backup:DeleteBackupVault " + arn("backup", "backup-vault:dev-scratch") + " BackupVaultName=dev-scratch"},
		{act("backup:DeleteRecoveryPoint", rp, map[string]string{"BackupVaultName": "dev-scratch"}), "do backup:DeleteRecoveryPoint " + rp + " BackupVaultName=dev-scratch"},
		{act("kms:DisableKey", key, nil), "do kms:DisableKey " + key},
		{act("kms:ScheduleKeyDeletion", key, map[string]string{"PendingWindowInDays": "30"}), "do kms:ScheduleKeyDeletion " + key + " PendingWindowInDays=30"},
	}
	for _, c := range cases {
		s, a := &fakeSigner{}, &fakeAWS{exists: true}
		if err := conn(t, s, a).Execute(context.Background(), c.a, "", nil); err != nil {
			t.Fatalf("%s: %v", c.a.Operation, err)
		}
		want := []string{"read " + c.a.Operation, "exchange arn:aws:iam::" + account + ":role/qg-gate req-1 token-for-req-1", c.want + " as session-req-1"}
		if strings.Join(a.log, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s:\n got %v\nwant %v", c.a.Operation, a.log, want)
		}
	}
}

func TestAPlanIsDeletedAfterItsSelections(t *testing.T) {
	plan := arn("backup", "backup-plan:0c3b8f1e")
	s, a := &fakeSigner{}, &fakeAWS{exists: true, selections: []string{"sel-1", "sel-2"}}
	if err := conn(t, s, a).Execute(context.Background(), act("backup:DeleteBackupPlan", plan, nil), "", nil); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(a.log, "\n")
	for _, want := range []string{"list 0c3b8f1e", "SelectionId=sel-1", "SelectionId=sel-2"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
	if !strings.HasPrefix(a.log[len(a.log)-1], "do backup:DeleteBackupPlan") || strings.Index(got, "list ") > strings.Index(got, "exchange ") {
		t.Errorf("order:\n%s", got)
	}
	// A refused selection stops before the plan.
	a = &fakeAWS{exists: true, selections: []string{"sel-1"}, denyOp: "backup:DeleteBackupSelection"}
	err := conn(t, &fakeSigner{}, a).Execute(context.Background(), act("backup:DeleteBackupPlan", plan, nil), "", nil)
	if !errors.Is(err, ErrRefusedByAWS) || strings.Contains(strings.Join(a.log, "\n"), "do backup:DeleteBackupPlan") {
		t.Errorf("err %v, log %v", err, a.log)
	}
}

func TestNoTokenIsAskedForUnlessTheTargetIsSeenToExist(t *testing.T) {
	vault := act("backup:DeleteBackupVault", arn("backup", "backup-vault:gone"), nil)
	for name, c := range map[string]struct {
		aws  *fakeAWS
		want error
	}{
		"the target does not exist": {&fakeAWS{exists: false}, ErrTargetNotFound},
		"the read is refused":       {&fakeAWS{existsErr: errors.New("AccessDeniedException")}, ErrCannotConfirm},
		"the read fails":            {&fakeAWS{existsErr: errors.New("timeout")}, ErrCannotConfirm},
	} {
		s := &fakeSigner{}
		err := conn(t, s, c.aws).Execute(context.Background(), vault, "", nil)
		if !errors.Is(err, c.want) || s.calls != 0 || len(c.aws.log) != 1 {
			t.Errorf("%s: err %v, checker asked %d times, AWS calls %v", name, err, s.calls, c.aws.log)
		}
	}
	s, a := &fakeSigner{}, &fakeAWS{exists: true, selErr: errors.New("AccessDenied")}
	err := conn(t, s, a).Execute(context.Background(), act("backup:DeleteBackupPlan", arn("backup", "backup-plan:p1"), nil), "", nil)
	if !errors.Is(err, ErrCannotConfirm) || s.calls != 0 {
		t.Errorf("plan whose selections cannot be read: %v, checker asked %d times", err, s.calls)
	}
}

func TestRefusalsAndFaultsAreToldApart(t *testing.T) {
	vault := act("backup:DeleteBackupVault", arn("backup", "backup-vault:dev-scratch"), nil)
	run := func(s *fakeSigner, a *fakeAWS) (error, []string) {
		a.exists = true
		return conn(t, s, a).Execute(context.Background(), vault, "", nil), a.log
	}
	if err, log := run(&fakeSigner{refuse: true}, &fakeAWS{}); !errors.Is(err, ErrCheckerRefused) || len(log) != 1 {
		t.Errorf("checker refuses: %v %v", err, log)
	}
	if err, log := run(&fakeSigner{fail: true}, &fakeAWS{}); err == nil || errors.Is(err, ErrCheckerRefused) || len(log) != 1 {
		t.Errorf("checker down: %v %v", err, log)
	}
	if err, log := run(&fakeSigner{}, &fakeAWS{exchangeErr: errors.New("InvalidIdentityToken")}); err == nil || len(log) != 2 {
		t.Errorf("token not accepted: %v %v", err, log)
	}
	if err, _ := run(&fakeSigner{}, &fakeAWS{denyOp: "backup:DeleteBackupVault"}); !errors.Is(err, ErrRefusedByAWS) {
		t.Errorf("AWS refuses: %v", err)
	}
	if err, _ := run(&fakeSigner{}, &fakeAWS{failOp: "backup:DeleteBackupVault"}); err == nil || errors.Is(err, ErrRefusedByAWS) {
		t.Errorf("AWS fails: %v", err)
	}
}

func TestWhatTheConnectorWillNotAttempt(t *testing.T) {
	for name, a := range map[string]action.RawAction{
		"an operation that is not gated": func() action.RawAction {
			a := act("iam:AttachUserPolicy", "arn:aws:iam::"+account+":user/x", nil)
			a.Category = action.AdminRightsChange
			return a
		}(),
		"another account": func() action.RawAction {
			a := act("backup:DeleteBackupVault", "arn:aws:backup:us-east-1:999900001111:backup-vault:x", nil)
			a.AccountID = "999900001111"
			return a
		}(),
		"a recovery point with no vault named": act("backup:DeleteRecoveryPoint", arn("backup", "recovery-point:abc"), nil),
		"a vault given as a wildcard":          act("backup:DeleteBackupVault", arn("backup", "backup-vault:*"), nil),
	} {
		s, f := &fakeSigner{}, &fakeAWS{exists: true}
		if err := conn(t, s, f).Execute(context.Background(), a, "", nil); err == nil || s.calls != 0 || len(f.log) != 0 {
			t.Errorf("%s: err %v, checker %d, AWS %v", name, err, s.calls, f.log)
		}
	}
	for name, c := range map[string]Config{
		"no checker":      {AWS: &fakeAWS{}, RoleName: "qg-gate", Accounts: []string{account}},
		"no account":      {Signer: &fakeSigner{}, AWS: &fakeAWS{}, RoleName: "qg-gate"},
		"a wildcard role": {Signer: &fakeSigner{}, AWS: &fakeAWS{}, RoleName: "qg-*", Accounts: []string{account}},
		"a bad account":   {Signer: &fakeSigner{}, AWS: &fakeAWS{}, RoleName: "qg-gate", Accounts: []string{"*"}},
	} {
		if _, err := New(c); err == nil {
			t.Errorf("%s: started", name)
		}
	}
}
