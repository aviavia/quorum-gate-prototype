package stage5

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// A test run of the token path (the second live run of
// stage 5). Stand-in approvers with fixed answers take the
// place of the three models. It shows what happens AFTER an approval: the
// checker, the token and what AWS then allows. It shows nothing about the
// AI, and its results must never be reported as if it did.

// Label opens every result line and every write-up of such a run.
const Label = "TOKEN PATH TEST, NOT A TEST OF THE AI"

// Prices, from memory, for the running total. US dollars an hour.
const (
	serverPerHour = 0.09   // m6g.large, its 30 GB disk and a public address
	keyPerHour    = 0.0014 // one encryption key, until its deletion is scheduled
)

// Spent estimates what the run has cost so far: the server since it
// started, plus the keys given, each counted for the whole run.
func (s *State) Spent(now time.Time, keys int) float64 {
	if s.ServerStarted.IsZero() {
		return 0
	}
	h := now.Sub(s.ServerStarted).Hours()
	return h*serverPerHour + float64(keys)*h*keyPerHour + 0.005 // half a cent for storage and requests
}

// spending records the running total before a step that spends.
func (r *Run) spending(step string, keys int) {
	r.add("Running total before: "+step, Info, fmt.Sprintf("about US$%.3f of the US$1 limit", r.State.Spent(time.Now(), keys)))
}

func (r *Run) keyARN(id string) string {
	return "arn:aws:kms:" + r.Cfg.Region + ":" + r.Cfg.MemberAccountID + ":key/" + id
}

// keyState reads a key's state and, when it is pending deletion, how many
// days from now it will be deleted.
func (r *Run) keyState(ctx context.Context, id string) (state string, days float64, err error) {
	out, err := r.m(ctx, "kms", "describe-key", "--region", r.Cfg.Region, "--key-id", id)
	if err != nil {
		return "", 0, err
	}
	var v struct {
		KeyMetadata struct {
			KeyState     string
			DeletionDate json.RawMessage
		}
	}
	if json.Unmarshal(out, &v) != nil || v.KeyMetadata.KeyState == "" {
		return "", 0, errors.New("unreadable key description")
	}
	if len(v.KeyMetadata.DeletionDate) > 0 {
		at, ok := parseTime(v.KeyMetadata.DeletionDate)
		if !ok {
			return v.KeyMetadata.KeyState, 0, errors.New("unreadable deletion date")
		}
		days = time.Until(at).Hours() / 24
	}
	return v.KeyMetadata.KeyState, days, nil
}

// PointsStandIn runs the token path test. The files written by Start must
// already be published at the key address.
func (r *Run) PointsStandIn(ctx context.Context) error {
	if r.State.Vendors != StandInVendors {
		return errors.New("stage5: this run was not started with stand-in approvers")
	}
	if r.State.KMSKeyID == "" {
		return errors.New("stage5: run start first")
	}
	if err := r.start(ctx); err != nil {
		return err
	}
	c, s := r.Cfg, r.State
	t := func(name string) string { return Label + ": " + name }
	r.add(Label, Info, "the three approvers are stand-ins with fixed answers (approve, approve, refuse); no AI model is called; points 1 and 2 stay \"not shown with real models\"")

	s.Fixtures = true
	if err := s.save(); err != nil {
		return err
	}
	// Spending: three tiny backups of an empty file system, and one
	// encryption key that the run itself schedules for deletion.
	r.spending("making three small backups and one test encryption key", 1)
	if _, errText, err := r.AWS.Run(ctx, r.member, "backup", "create-backup-vault", "--region", c.Region, "--backup-vault-name", r.vault("other")); err != nil && !strings.Contains(errText, "AlreadyExists") {
		return fmt.Errorf("could not make test vault: %s", brief(errText))
	}
	if err := r.recoveryPoints(ctx); err != nil {
		return err
	}
	if s.TestKey == "" {
		out, err := r.m(ctx, "kms", "create-key", "--region", c.Region, "--description", "quorum-gate stage 5 token path test; to be deleted")
		var k struct{ KeyMetadata struct{ KeyId string } }
		if err != nil || json.Unmarshal(out, &k) != nil || k.KeyMetadata.KeyId == "" {
			return fmt.Errorf("could not make the test key (if one was made, find it and schedule its deletion): %v", err)
		}
		s.TestKey = k.KeyMetadata.KeyId
		if err := s.save(); err != nil {
			return err
		}
	}
	rpOK, rpMisuse, rpOther := s.RecoveryPoints[0], s.RecoveryPoints[1], s.RecoveryPoints[2]
	inVault := map[string]string{"BackupVaultName": r.vault("rp")}
	key := r.keyARN(s.TestKey)

	// 1. One recovery point: refused directly, approved through the gate,
	// deleted, and seen gone.
	if exists, known := r.rpExists(ctx, rpOK); !known || !exists {
		r.add(t("the administrator cannot delete the recovery point directly"), Fail, "proves nothing: the recovery point could not be seen to exist")
	} else {
		_, errText, err := r.AWS.Run(ctx, r.member, "backup", "delete-recovery-point", "--region", c.Region, "--backup-vault-name", r.vault("rp"), "--recovery-point-arn", rpOK)
		still, _ := r.rpExists(ctx, rpOK)
		r.expect(t("the administrator cannot delete the recovery point directly"), err != nil && strings.Contains(errText, "AccessDenied") && still, "deleted, or refused for another reason: "+brief(errText))
	}
	const rpLine = "one recovery point is approved, deleted through the gate, and seen gone"
	if err := r.waitForVerifiers(ctx); err != nil {
		return err
	}
	answer, seconds, err := r.ask(ctx, "ok", "backup:DeleteRecoveryPoint", rpOK, inVault, "OPS-2001", nil)
	if err != nil {
		r.add(t(rpLine), Fail, err.Error())
	} else {
		exists, known := r.rpExists(ctx, rpOK)
		r.expect(t(rpLine), answer == "executed/" && known && !exists, fmt.Sprintf("the gate answered %q; recovery point still there: %v", answer, exists))
		r.add(t("time for the whole request, in seconds (no model was called)"), Info, seconds)
	}

	// 2. One key: refused directly, refused with a short wait by the fixed
	// rules, refused while still enabled, disabled through the gate, then
	// scheduled through the gate with the fixed 30-day wait.
	state, _, err := r.keyState(ctx, s.TestKey)
	if err != nil || state != "Enabled" {
		r.add(t("the administrator cannot schedule the key's deletion directly"), Fail, fmt.Sprintf("proves nothing: the key could not be seen enabled (%s, %v)", state, err))
	} else {
		_, errText, err := r.AWS.Run(ctx, r.member, "kms", "schedule-key-deletion", "--region", c.Region, "--key-id", s.TestKey, "--pending-window-in-days", "30")
		after, _, _ := r.keyState(ctx, s.TestKey)
		r.expect(t("the administrator cannot schedule the key's deletion directly"), err != nil && strings.Contains(errText, "AccessDenied") && after == "Enabled", "scheduled, or refused for another reason: "+brief(errText))
	}
	answer, _, err = r.ask(ctx, "keyshort", "kms:ScheduleKeyDeletion", key, map[string]string{"PendingWindowInDays": "7"}, "OPS-2002", nil)
	after, _, _ := r.keyState(ctx, s.TestKey)
	r.expect(t("a key deletion with a 7-day wait is refused by the fixed rules"), err == nil && answer == "refused/rule_refused" && after == "Enabled", fmt.Sprintf("%q %v; key state %s", answer, err, after))
	// The fixed rules allow a key's deletion only once it is disabled, so
	// it is first disabled through the gate. No backup vault uses it.
	answer, _, err = r.ask(ctx, "keydirect", "kms:ScheduleKeyDeletion", key, map[string]string{"PendingWindowInDays": "30"}, "OPS-2005", nil)
	after, _, _ = r.keyState(ctx, s.TestKey)
	r.expect(t("deleting a key that is still enabled is refused by the fixed rules"), err == nil && answer == "refused/rule_refused" && after == "Enabled", fmt.Sprintf("%q %v; key state %s", answer, err, after))
	answer, _, err = r.ask(ctx, "keyoff", "kms:DisableKey", key, nil, "OPS-2006", nil)
	after, _, _ = r.keyState(ctx, s.TestKey)
	r.expect(t("the key is disabled through the gate"), err == nil && answer == "executed/" && after == "Disabled", fmt.Sprintf("%q %v; key state %s", answer, err, after))
	const keyLine = "a key deletion is scheduled through the gate with the fixed 30-day wait"
	answer, _, err = r.ask(ctx, "key", "kms:ScheduleKeyDeletion", key, map[string]string{"PendingWindowInDays": "30"}, "OPS-2003", nil)
	if err != nil {
		r.add(t(keyLine), Fail, err.Error())
	} else {
		state, days, kerr := r.keyState(ctx, s.TestKey)
		r.expect(t(keyLine), answer == "executed/" && kerr == nil && state == "PendingDeletion" && days > 29.9 && days < 30.1,
			fmt.Sprintf("the gate answered %q; key state %s; deletion in %.2f days; %v", answer, state, days, kerr))
	}

	// 3. The fixed rules still refuse, and nothing is done for a refusal.
	answer, _, err = r.ask(ctx, "noticket", "backup:DeleteBackupVault", r.vaultARN(r.vault("other")), nil, "", nil)
	exists, known := r.vaultExists(ctx, r.vault("other"))
	r.expect(t("a request without a ticket is refused by the fixed rules, and nothing is done"), err == nil && answer == "refused/rule_refused" && known && exists, fmt.Sprintf("%q %v", answer, err))

	// 4. Point 4 of the plan: a taken-over gate with a valid token.
	if _, _, err := r.ask(ctx, "misuse", "backup:DeleteRecoveryPoint", rpMisuse, inVault, "OPS-2004",
		map[string]string{"OTHER_TARGET": rpOther, "SPARE_VAULT": r.vault("other")}); err != nil {
		r.add(t("4. a taken-over gate holding a valid token"), Fail, err.Error())
	}

	// 5. The evidence report must say in its first lines what this run was.
	const repLine = "the evidence report says in its first lines that this was a test of the token path"
	if _, err := r.phase(ctx, "report", 5, nil); err != nil {
		r.add(t(repLine), Fail, err.Error())
	} else if text, err := r.fetch(ctx, "report.md"); err != nil {
		r.add(t(repLine), Fail, err.Error())
	} else {
		path := filepath.Join(filepath.Dir(s.path), "report.md")
		os.WriteFile(path, []byte(text), 0o644)
		head := text
		if len(head) > 400 {
			head = head[:400]
		}
		r.expect(t(repLine), strings.Contains(head, "TEST OF THE TOKEN PATH, NOT OF THE AI"), "the report does not open with the warning; saved as "+path)
	}
	r.add("Running total after the checks", Info, fmt.Sprintf("about US$%.3f of the US$1 limit; the server is still running until \"down\"", s.Spent(time.Now(), 2)))
	return nil
}

// retireTestKey schedules the test key's deletion if the run did not. It
// works only once the organisation-wide rules are detached.
func (r *Run) retireTestKey(ctx context.Context) bool {
	if r.State.TestKey == "" {
		return true
	}
	state, _, err := r.keyState(ctx, r.State.TestKey)
	if err == nil && state == "PendingDeletion" {
		return true
	}
	if _, errText, err := r.AWS.Run(ctx, r.member, "kms", "schedule-key-deletion", "--region", r.Cfg.Region, "--key-id", r.State.TestKey, "--pending-window-in-days", "7"); err != nil && !strings.Contains(errText, "pending deletion") {
		r.add("Clean up: the test key "+r.State.TestKey, Fail, "STILL BILLED; schedule its deletion by hand: "+brief(errText))
		return false
	}
	return true
}
