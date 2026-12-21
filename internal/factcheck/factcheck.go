// Package factcheck is a live kit for the five points about AWS that the
// documentation does not settle and that the fact readers rest on
// (the points marked "to confirm live"). Prepared, never
// run. It needs the laptop and Avi.
//
// COST: nearly nothing, but not nothing. It makes an empty file system and
// two tiny backups of it for a few minutes, and, only when asked, one
// encryption key for a few minutes. Together well under one US cent. The
// key part needs Avi's yes like any billed key.
package factcheck

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/setup"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

type Result = stage1.Result

const (
	Pass = stage1.Pass
	Fail = stage1.Fail
	Info = stage1.Info
	Skip = stage1.Skip
)

const backupPolicy = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"

// Config is what a run needs. AWS is the command line tool signed in to
// the management account; the checks run in the member account.
type Config struct {
	AWS             stage1.AWS
	HeadAccountID   string
	MemberAccountID string
	Region          string
	AccessRole      string
	// WithPaidKey switches on point 4, which makes one billed key.
	WithPaidKey bool
	Sleep       func(time.Duration)
	Log         func(string)
}

type run struct {
	Config
	ctx     context.Context
	member  *stage1.Creds
	sfx     string
	results []Result
	undo    []func()
}

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
)

func brief(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (r *run) add(name, status, detail string) {
	r.results = append(r.results, Result{Name: name, Status: status, Detail: detail})
	if r.Log != nil {
		r.Log(fmt.Sprintf("%-4s %s %s", status, name, detail))
	}
}

func (r *run) m(args ...string) ([]byte, string, error) { return r.AWS.Run(r.ctx, r.member, args...) }

func (r *run) must(args ...string) ([]byte, error) {
	out, errText, err := r.m(args...)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s: %s", args[0], args[1], brief(errText))
	}
	return out, nil
}

// cleanup registers the removal of something this run made. Retried, since
// a vault cannot go until its recovery points have.
func (r *run) cleanup(what string, missing string, args ...string) {
	r.undo = append(r.undo, func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
		defer cancel()
		var errText string
		var err error
		for try := 0; try < 30; try++ {
			if _, errText, err = r.AWS.Run(ctx, r.member, args...); err == nil || strings.Contains(errText, missing) {
				return
			}
			r.Sleep(10 * time.Second)
		}
		r.add("Clean up: "+what, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
	})
}

func (r *run) role(name string) string {
	return "arn:aws:iam::" + r.MemberAccountID + ":role/" + name
}

// errorCode picks AWS's error name out of the command line tool's message.
var codeRe = regexp.MustCompile(`\(([A-Za-z]+)\)`)

func errorCode(errText string) string {
	if m := codeRe.FindStringSubmatch(errText); m != nil {
		return m[1]
	}
	return "an unnamed error"
}

// Run performs the checks and returns one result per check. Whatever
// happens, it removes what it made; anything it could not remove is a
// failed "Clean up" result.
func Run(ctx context.Context, c Config) (results []Result, err error) {
	if c.AWS == nil || !accountRe.MatchString(c.HeadAccountID) || !accountRe.MatchString(c.MemberAccountID) || c.HeadAccountID == c.MemberAccountID ||
		!regionRe.MatchString(c.Region) || c.AccessRole == "" {
		return nil, errors.New("factcheck: both accounts, the region and the access role are required")
	}
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	b := make([]byte, 5)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	r := &run{Config: c, ctx: ctx, sfx: hex.EncodeToString(b)}

	out, errText, err := c.AWS.Run(ctx, nil, "sts", "get-caller-identity")
	var who struct{ Account string }
	if err != nil || json.Unmarshal(out, &who) != nil || who.Account != c.HeadAccountID {
		return nil, errors.New("factcheck: the AWS sign-in in use is not for the management account named; nothing was created. " + brief(errText))
	}
	// With the gate's rules attached, nothing here could be cleaned up.
	out, errText, err = c.AWS.Run(ctx, nil, "organizations", "list-policies", "--filter", "SERVICE_CONTROL_POLICY")
	if err != nil {
		return nil, errors.New("factcheck: cannot list organisation-wide rules: " + brief(errText))
	}
	for _, name := range []string{setup.RuleGated, setup.RuleOwnSetup, setup.RuleNeighbours} {
		if strings.Contains(string(out), `"`+name+`"`) {
			return nil, errors.New("factcheck: the gate's organisation-wide rules exist; run qgsetup destroy first, or this run could not clean up after itself")
		}
	}
	out, errText, err = c.AWS.Run(ctx, nil, "sts", "assume-role", "--role-arn", "arn:aws:iam::"+c.MemberAccountID+":role/"+c.AccessRole,
		"--role-session-name", "qg-factcheck", "--duration-seconds", "3600")
	var res struct {
		Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	}
	if err != nil || json.Unmarshal(out, &res) != nil || res.Credentials.SessionToken == "" {
		return nil, errors.New("factcheck: cannot reach the member account: " + brief(errText))
	}
	r.member = &stage1.Creds{KeyID: res.Credentials.AccessKeyId, Secret: res.Credentials.SecretAccessKey, Token: res.Credentials.SessionToken}

	defer func() {
		for i := len(r.undo) - 1; i >= 0; i-- {
			r.undo[i]()
		}
		results = r.results
	}()
	r.missingTargets()
	if err := r.backups(); err != nil {
		r.add("Points 1 to 3: the test backups", Fail, err.Error())
	}
	if c.WithPaidKey {
		r.key()
	} else {
		r.add("4. The key-usage condition, and reading when a key was last used", Skip, "makes one billed key; needs Avi's yes and -with-paid-key")
	}
	return nil, nil
}

// missingTargets is point 5: what the read calls answer for a target that
// does not exist. The connector and the readers treat only a clear "not
// found" as "not there"; anything else means "could not tell".
func (r *run) missingTargets() {
	none := "qg-factcheck-none-" + r.sfx
	uuid := "00000000-0000-4000-8000-" + r.sfx + "00"
	calls := []struct {
		what string
		args []string
	}{
		{"a vault", []string{"backup", "describe-backup-vault", "--region", r.Region, "--backup-vault-name", none}},
		{"a vault, listing its recovery points", []string{"backup", "list-recovery-points-by-backup-vault", "--region", r.Region, "--backup-vault-name", none}},
		{"a backup plan", []string{"backup", "get-backup-plan", "--region", r.Region, "--backup-plan-id", uuid}},
		{"an encryption key", []string{"kms", "describe-key", "--region", r.Region, "--key-id", uuid}},
		{"an encryption key, its last use", []string{"kms", "get-key-last-usage", "--region", r.Region, "--key-id", uuid}},
	}
	for _, c := range calls {
		name := "5. Reading " + c.what + " that does not exist"
		_, errText, err := r.m(c.args...)
		switch code := errorCode(errText); {
		case err == nil:
			r.add(name, Fail, "AWS answered as if it exists")
		case strings.Contains(code, "NotFound"):
			r.add(name, Pass, "AWS answers "+code)
		default:
			r.add(name, Info, "AWS answers "+code+", not \"not found\": the product will report \"could not confirm\"")
		}
	}
}

func (r *run) backupOnce(vault, resource, role string) (string, error) {
	var out []byte
	var errText string
	var err error
	for try := 0; try < 12; try++ { // a new role takes a while before AWS Backup may use it
		if out, errText, err = r.m("backup", "start-backup-job", "--region", r.Region, "--backup-vault-name", vault,
			"--resource-arn", resource, "--iam-role-arn", role, "--start-window-minutes", "60", "--complete-window-minutes", "120"); err == nil {
			break
		}
		r.Sleep(10 * time.Second)
	}
	if err != nil {
		return "", errors.New("the backup could not be started: " + brief(errText))
	}
	var job struct{ BackupJobId string }
	if json.Unmarshal(out, &job) != nil || job.BackupJobId == "" {
		return "", errors.New("no backup job id")
	}
	for try := 0; try < 180; try++ {
		out, _, err := r.m("backup", "describe-backup-job", "--region", r.Region, "--backup-job-id", job.BackupJobId)
		var d struct{ State, RecoveryPointArn string }
		if err == nil && json.Unmarshal(out, &d) == nil {
			switch d.State {
			case "COMPLETED":
				return d.RecoveryPointArn, nil
			case "ABORTED", "FAILED", "EXPIRED":
				return "", errors.New("the backup job ended as " + d.State)
			}
		}
		r.Sleep(10 * time.Second)
	}
	return "", errors.New("the backup job did not finish within half an hour")
}

// backups is points 1 to 3, on two on-demand backups of one empty file
// system, one in each of two vaults.
func (r *run) backups() error {
	roleName, vaults := "qg-factcheck-backup-"+r.sfx, []string{"qg-factcheck-a-" + r.sfx, "qg-factcheck-b-" + r.sfx}
	trust, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow",
		"Principal": map[string]string{"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}}})
	if _, err := r.must("iam", "create-role", "--role-name", roleName, "--assume-role-policy-document", string(trust)); err != nil {
		return err
	}
	r.cleanup("backup role", "NoSuchEntity", "iam", "delete-role", "--role-name", roleName)
	if _, err := r.must("iam", "attach-role-policy", "--role-name", roleName, "--policy-arn", backupPolicy); err != nil {
		return err
	}
	r.cleanup("backup role's policy", "NoSuchEntity", "iam", "detach-role-policy", "--role-name", roleName, "--policy-arn", backupPolicy)

	out, err := r.must("efs", "create-file-system", "--region", r.Region, "--creation-token", "qg-factcheck-"+r.sfx, "--no-backup")
	if err != nil {
		return err
	}
	var fs struct{ FileSystemId string }
	if json.Unmarshal(out, &fs) != nil || fs.FileSystemId == "" {
		return errors.New("A FILE SYSTEM MAY HAVE BEEN MADE but its id could not be read; look for qg-factcheck-" + r.sfx)
	}
	r.cleanup("file system", "FileSystemNotFound", "efs", "delete-file-system", "--region", r.Region, "--file-system-id", fs.FileSystemId)
	var fsARN string
	for try := 0; fsARN == ""; try++ {
		out, _, err := r.m("efs", "describe-file-systems", "--region", r.Region, "--file-system-id", fs.FileSystemId)
		var d struct {
			FileSystems []struct{ LifeCycleState, FileSystemArn string }
		}
		if err == nil && json.Unmarshal(out, &d) == nil && len(d.FileSystems) == 1 && d.FileSystems[0].LifeCycleState == "available" {
			fsARN = d.FileSystems[0].FileSystemArn
		} else if try == 30 {
			return errors.New("the file system did not become available")
		} else {
			r.Sleep(5 * time.Second)
		}
	}

	var points []string
	for _, v := range vaults {
		if _, err := r.must("backup", "create-backup-vault", "--region", r.Region, "--backup-vault-name", v); err != nil {
			return err
		}
		r.cleanup("vault "+v, "ResourceNotFound", "backup", "delete-backup-vault", "--region", r.Region, "--backup-vault-name", v)
		arn, err := r.backupOnce(v, fsARN, r.role(roleName))
		if err != nil {
			return err
		}
		r.cleanup("recovery point in "+v, "ResourceNotFound", "backup", "delete-recovery-point", "--region", r.Region, "--backup-vault-name", v, "--recovery-point-arn", arn)
		points = append(points, arn)
	}

	// 1. Does a backup started on demand name a backup plan?
	const p1 = "1. A backup started on demand names no backup plan"
	out, errText, err := r.m("backup", "describe-recovery-point", "--region", r.Region, "--backup-vault-name", vaults[0], "--recovery-point-arn", points[0])
	var d struct {
		CreatedBy *struct{ BackupPlanId string }
	}
	switch {
	case err != nil || json.Unmarshal(out, &d) != nil:
		r.add(p1, Fail, "could not read the recovery point: "+brief(errText))
	case d.CreatedBy == nil || d.CreatedBy.BackupPlanId == "":
		r.add(p1, Pass, "so plan-made copies can be told apart, as the readers assume")
	default:
		r.add(p1, Fail, "it names plan "+d.CreatedBy.BackupPlanId+": the readers cannot tell on-demand copies from plan-made ones this way")
	}
	// The same field in the listing the readers actually use.
	out, _, err = r.m("backup", "list-recovery-points-by-backup-vault", "--region", r.Region, "--backup-vault-name", vaults[0], "--by-resource-arn", fsARN)
	var l struct {
		RecoveryPoints []struct {
			RecoveryPointArn string
			CreatedBy        *struct{ BackupPlanId string }
		}
	}
	if err != nil || json.Unmarshal(out, &l) != nil || len(l.RecoveryPoints) != 1 || l.RecoveryPoints[0].RecoveryPointArn != points[0] {
		r.add("1. The vault listing, filtered by resource, returns the one copy", Fail, fmt.Sprintf("%d items", len(l.RecoveryPoints)))
	} else {
		cb := l.RecoveryPoints[0].CreatedBy
		r.add("1. The vault listing, filtered by resource, returns the one copy", Pass, fmt.Sprintf("names a plan there: %v", cb != nil && cb.BackupPlanId != ""))
	}

	// 2. Does the per-resource listing cover every vault?
	out, errText, err = r.m("backup", "list-recovery-points-by-resource", "--region", r.Region, "--resource-arn", fsARN)
	var byRes struct {
		RecoveryPoints []struct{ RecoveryPointArn, BackupVaultName string }
	}
	if err != nil || json.Unmarshal(out, &byRes) != nil {
		r.add("2. The per-resource listing covers every vault in the account and region", Fail, brief(errText))
	} else {
		found := 0
		for _, p := range byRes.RecoveryPoints {
			if p.RecoveryPointArn == points[0] || p.RecoveryPointArn == points[1] {
				found++
			}
		}
		if found == 2 {
			r.add("2. The per-resource listing covers every vault in the account and region", Pass, "both copies, in two vaults, are listed")
		} else {
			r.add("2. The per-resource listing covers every vault in the account and region", Info, fmt.Sprintf("it lists %d of the 2 copies", found))
		}
	}

	// 3. Is AWS's own count of a vault's recovery points exact, and at once?
	out, errText, err = r.m("backup", "describe-backup-vault", "--region", r.Region, "--backup-vault-name", vaults[0])
	var v struct{ NumberOfRecoveryPoints int }
	if err != nil || json.Unmarshal(out, &v) != nil {
		r.add("3. A vault's own count of its recovery points is exact", Fail, brief(errText))
	} else if v.NumberOfRecoveryPoints == 1 {
		r.add("3. A vault's own count of its recovery points is exact", Pass, "1, right after the backup completed")
	} else {
		r.add("3. A vault's own count of its recovery points is exact", Info, fmt.Sprintf("it says %d while the listing shows 1: the readers are right to list as well", v.NumberOfRecoveryPoints))
	}
	return nil
}

// key is point 4. BILLED: one key for a few minutes.
func (r *run) key() {
	const (
		pCond = "4. AWS honours the key-usage condition in a role's policy"
		pRead = "4. When a key was last used can be read"
	)
	out, errText, err := r.m("kms", "create-key", "--region", r.Region, "--description", "quorum-gate fact check; to be deleted")
	var k struct{ KeyMetadata struct{ KeyId, Arn string } }
	if err != nil || json.Unmarshal(out, &k) != nil || k.KeyMetadata.KeyId == "" {
		r.add(pCond, Fail, "no key: "+brief(errText))
		return
	}
	r.cleanup("the key (scheduled for deletion; billed until then)", "pending deletion", "kms", "schedule-key-deletion", "--region", r.Region, "--key-id", k.KeyMetadata.KeyId, "--pending-window-in-days", "7")

	// Two roles that may disable this key: one only if it has gone unused
	// for at least a day, one with the bar at zero days. The key is minutes
	// old, so AWS must refuse the first and allow the second.
	trust, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow",
		"Principal": map[string]string{"AWS": r.role(r.AccessRole)}, "Action": "sts:AssumeRole"}}})
	session := map[string]*stage1.Creds{}
	for name, days := range map[string]string{"strict": "1", "open": "0"} {
		role := "qg-factcheck-" + name + "-" + r.sfx
		policy, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Action": "kms:DisableKey",
			"Resource": k.KeyMetadata.Arn, "Condition": map[string]any{"NumericGreaterThanEquals": map[string]string{"kms:TrailingDaysWithoutKeyUsage": days}}}}})
		if _, err := r.must("iam", "create-role", "--role-name", role, "--assume-role-policy-document", string(trust)); err != nil {
			r.add(pCond, Fail, err.Error())
			return
		}
		r.cleanup("role "+role, "NoSuchEntity", "iam", "delete-role", "--role-name", role)
		if _, err := r.must("iam", "put-role-policy", "--role-name", role, "--policy-name", "disable", "--policy-document", string(policy)); err != nil {
			r.add(pCond, Fail, "AWS did not accept the condition in a policy: "+err.Error())
			return
		}
		r.cleanup("role "+role+"'s policy", "NoSuchEntity", "iam", "delete-role-policy", "--role-name", role, "--policy-name", "disable")
		for try := 0; try < 8 && session[name] == nil; try++ {
			r.Sleep(8 * time.Second)
			out, _, err := r.m("sts", "assume-role", "--role-arn", r.role(role), "--role-session-name", "qg-factcheck", "--duration-seconds", "900")
			var res struct {
				Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
			}
			if err == nil && json.Unmarshal(out, &res) == nil && res.Credentials.SessionToken != "" {
				session[name] = &stage1.Creds{KeyID: res.Credentials.AccessKeyId, Secret: res.Credentials.SecretAccessKey, Token: res.Credentials.SessionToken}
			}
		}
		if session[name] == nil {
			r.add(pCond, Fail, "could not take role "+role)
			return
		}
	}
	disable := []string{"kms", "disable-key", "--region", r.Region, "--key-id", k.KeyMetadata.KeyId}
	_, strictText, strictErr := r.AWS.Run(r.ctx, session["strict"], disable...)
	_, openText, openErr := r.AWS.Run(r.ctx, session["open"], disable...)
	switch {
	case strictErr == nil:
		r.add(pCond, Fail, "a key minutes old was disabled by a role that needs a day without use")
	case !strings.Contains(strictText, "AccessDenied"):
		r.add(pCond, Fail, "refused, but not as a permission refusal: "+brief(strictText))
	case openErr != nil:
		// A refusal counts only where the same call is seen to succeed.
		r.add(pCond, Fail, "proves nothing: the role with the bar at zero days was refused too: "+brief(openText))
	default:
		r.add(pCond, Pass, "refused with the bar at one day, allowed with it at zero, on the same key")
	}

	out, errText, err = r.m("kms", "get-key-last-usage", "--region", r.Region, "--key-id", k.KeyMetadata.KeyId)
	var u struct {
		TrackingStartDate json.RawMessage
		KeyLastUsage      *struct{ Timestamp json.RawMessage }
	}
	switch {
	case err != nil || json.Unmarshal(out, &u) != nil:
		r.add(pRead, Fail, "the call failed (an old command line tool may not have it): "+brief(errText))
	case len(u.TrackingStartDate) == 0:
		r.add(pRead, Info, "the call works but gave no tracking start date")
	default:
		r.add(pRead, Pass, "a key never used reports when tracking began, and no last use")
	}
}
