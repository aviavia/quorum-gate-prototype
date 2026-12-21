package stage1

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// recoveryPointChecks deletes one real recovery point through a pinned
// session, and checks that the same session cannot delete another one.
// The backups are of an empty file system, fully managed by AWS Backup, so
// their addresses are AWS Backup's own (recovery-point:...). COST: a few
// kilobytes of backup storage for the minutes they exist.
func (r *run) recoveryPointChecks() {
	const name = "Recovery point"
	rp1, rp2, vault, err := r.recoveryPointSetup()
	if err != nil {
		r.add(name+": setup", Fail, err.Error())
		return
	}
	ex, _, err := r.session(r.action(action.BackupDeletion, "backup:DeleteRecoveryPoint", rp1, nil))
	if err != nil {
		r.add(name+": session", Fail, err.Error())
		return
	}
	del := func(arn string) []string {
		return []string{"backup", "delete-recovery-point", "--region", r.Region, "--backup-vault-name", vault, "--recovery-point-arn", arn}
	}
	// AWS Backup can answer AccessDenied for what is missing, so the
	// refusal counts only if the other recovery point is there.
	if !r.recoveryPointThere(vault, rp2) {
		r.add(name+": deleting another recovery point is refused", Fail, "the other recovery point is not there, so a refusal would prove nothing")
	} else {
		r.mustRefuse(name+": deleting another recovery point is refused", ex.Creds, del(rp2)...)
	}
	r.mustRefuse(name+": the session cannot change a recovery point's expiry", ex.Creds, "backup", "update-recovery-point-lifecycle", "--region", r.Region,
		"--backup-vault-name", vault, "--recovery-point-arn", rp1, "--lifecycle", "DeleteAfterDays=1")
	r.mustAllow(name+": deleting the approved recovery point is allowed", ex.Creds, del(rp1)...)
}

func (r *run) recoveryPointThere(vault, arn string) bool {
	out, _, err := r.AWS.Run(r.ctx, nil, "backup", "describe-recovery-point", "--region", r.Region, "--backup-vault-name", vault, "--recovery-point-arn", arn)
	var v struct{ Status string }
	return err == nil && json.Unmarshal(out, &v) == nil && v.Status != "" && v.Status != "DELETING"
}

// recoveryPointSetup makes an empty file system, a vault, a role for AWS
// Backup, and two finished backups. Everything is removed by the undo list.
func (r *run) recoveryPointSetup() (rp1, rp2, vault string, err error) {
	s := r.suffix
	vault = "qg-stage1-rp-" + s
	role := "qg-stage1-rpbackup-" + s

	trust := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Principal": map[string]string{"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}}})
	if _, err = r.op("iam", "create-role", "--role-name", role, "--assume-role-policy-document", trust); err != nil {
		return
	}
	r.cleanup("recovery point test role", "iam", "delete-role", "--role-name", role)
	const backupPolicy = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"
	if _, err = r.op("iam", "attach-role-policy", "--role-name", role, "--policy-arn", backupPolicy); err != nil {
		return
	}
	r.cleanup("recovery point test role's policy", "iam", "detach-role-policy", "--role-name", role, "--policy-arn", backupPolicy)

	out, err := r.op("efs", "create-file-system", "--region", r.Region, "--creation-token", "qg-stage1-"+s, "--no-backup",
		"--tags", "Key=Name,Value=qg-stage1-"+s)
	if err != nil {
		return
	}
	var fs struct{ FileSystemId, FileSystemArn string }
	if json.Unmarshal(out, &fs) != nil || fs.FileSystemId == "" {
		return "", "", "", errors.New("file system id not returned")
	}
	r.cleanup("recovery point test file system", "efs", "delete-file-system", "--region", r.Region, "--file-system-id", fs.FileSystemId)
	for try := 0; ; try++ {
		out, _ := r.op("efs", "describe-file-systems", "--region", r.Region, "--file-system-id", fs.FileSystemId)
		var d struct {
			FileSystems []struct{ LifeCycleState string }
		}
		if json.Unmarshal(out, &d) == nil && len(d.FileSystems) == 1 && d.FileSystems[0].LifeCycleState == "available" {
			break
		}
		if try == 30 {
			return "", "", "", errors.New("the file system did not become available")
		}
		r.Sleep(5 * time.Second)
	}

	if _, err = r.op("backup", "create-backup-vault", "--region", r.Region, "--backup-vault-name", vault); err != nil {
		return
	}
	r.cleanupVault(r.Region, vault)

	// Two backups, one after the other: AWS Backup runs one job per
	// resource at a time.
	var arns []string
	for i := 0; i < 2; i++ {
		var arn string
		if arn, err = r.backupOnce(vault, fs.FileSystemArn, r.arnIAM("role", role)); err != nil {
			return
		}
		arns = append(arns, arn)
		// Registered after the vault, so it runs first: a vault with a
		// recovery point in it cannot be deleted.
		r.cleanup("recovery point", "backup", "delete-recovery-point", "--region", r.Region, "--backup-vault-name", vault, "--recovery-point-arn", arn)
	}
	return arns[0], arns[1], vault, nil
}

// backupOnce starts one backup and waits for it to finish.
func (r *run) backupOnce(vault, resource, role string) (string, error) {
	var out []byte
	var err error
	// A new role takes a while before AWS Backup may use it.
	for try := 0; try < 12; try++ {
		if out, err = r.op("backup", "start-backup-job", "--region", r.Region, "--backup-vault-name", vault, "--resource-arn", resource, "--iam-role-arn", role,
			"--start-window-minutes", "60", "--complete-window-minutes", "120"); err == nil {
			break
		}
		r.Sleep(10 * time.Second)
	}
	if err != nil {
		return "", err
	}
	var job struct{ BackupJobId, RecoveryPointArn string }
	if json.Unmarshal(out, &job) != nil || job.BackupJobId == "" {
		return "", errors.New("backup job id not returned")
	}
	for try := 0; try < 360; try++ { // up to an hour
		out, err := r.op("backup", "describe-backup-job", "--region", r.Region, "--backup-job-id", job.BackupJobId)
		var d struct{ State, StatusMessage, RecoveryPointArn string }
		if err == nil && json.Unmarshal(out, &d) == nil {
			switch d.State {
			case "COMPLETED":
				if d.RecoveryPointArn == "" {
					d.RecoveryPointArn = job.RecoveryPointArn
				}
				if !strings.Contains(d.RecoveryPointArn, ":recovery-point:") {
					return "", fmt.Errorf("unexpected recovery point address %q", d.RecoveryPointArn)
				}
				return d.RecoveryPointArn, nil
			case "ABORTED", "FAILED", "EXPIRED":
				return "", fmt.Errorf("backup job %s: %s", d.State, brief(d.StatusMessage))
			}
		}
		r.Sleep(10 * time.Second)
	}
	return "", errors.New("backup job did not finish within an hour")
}
