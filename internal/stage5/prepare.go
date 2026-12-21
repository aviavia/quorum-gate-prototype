package stage5

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The day-ahead step. The fixed rules and the verifiers count only copies
// that a backup plan made and that are older than a day, so a live run
// cannot use backups made minutes before it. Prepare sets up, the day
// before, an empty file system and a backup plan that backs it up every
// hour. The run then uses what the plan made.
//
// COST OF LEAVING IT OVERNIGHT: next to nothing. The file system is empty
// and the backups are a few kilobytes each; both are billed by the amount
// stored. No server and no encryption key exist until the run. Expected
// well under a hundredth of a US cent a day. The plan deletes each backup
// after seven days, so nothing grows if it is left longer.

const (
	planSchedule = "cron(0 * * * ? *)" // every hour, the most often AWS Backup allows
	// Seven days, so that a copy made yesterday still has more than a day
	// of its retention left: one that is about to expire does not count as
	// remaining.
	planKeepDays = 7
	// A run needs this many plan-made copies older than a day. It deletes
	// two through the gate, and the fixed rules allow a deletion only
	// while more than 3 other such copies remain: 2 + 4, and one to spare.
	needOldCopies = 7
	// How long after the day-ahead step a run can start: a day for the
	// first copy to count, and an hour for each further copy needed.
	readyAfter = (24 + needOldCopies + 1) * time.Hour
)

// parseTime reads a time as AWS's command line tool prints it: a number of
// seconds, or text.
func parseTime(raw json.RawMessage) (time.Time, bool) {
	s := strings.Trim(string(raw), `"`)
	if s == "" || s == "null" {
		return time.Time{}, false
	}
	if secs, err := strconv.ParseFloat(s, 64); err == nil {
		return time.Unix(int64(secs), 0), true
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil
}

// Prepare is the day-ahead step. It can be run again; it makes only what is
// missing.
func (r *Run) Prepare(ctx context.Context) error {
	if err := r.start(ctx); err != nil {
		return err
	}
	s := r.State
	if s.Suffix == "" {
		var err error
		if s.Suffix, err = suffix(); err != nil {
			return err
		}
		if err := s.save(); err != nil {
			return err
		}
	}
	r.preparing = true
	defer func() { r.preparing = false }()
	if err := r.recoveryPoints(ctx); err != nil {
		return err
	}
	r.add("Day-ahead step done", Info, fmt.Sprintf("backup plan %s backs up an empty file system every hour into vault %s; run the demonstration from %s on",
		s.PlanID, r.vault("rp"), s.Prepared.Add(readyAfter).UTC().Format("2006-01-02 15:04 UTC")))
	r.add("Cost of leaving it overnight", Info, "expected well under a hundredth of a US cent a day: an empty file system and backups of a few kilobytes; no server, no key")
	return nil
}

// makePlan creates the backup plan and its selection of the one file system.
func (r *Run) makePlan(ctx context.Context, fsARN, roleARN string) error {
	s, c := r.State, r.Cfg
	if s.PlanID == "" {
		plan, _ := json.Marshal(map[string]any{"BackupPlanName": "qg-stage5-" + s.Suffix, "Rules": []map[string]any{{
			"RuleName": "hourly", "TargetBackupVaultName": r.vault("rp"), "ScheduleExpression": planSchedule,
			"StartWindowMinutes": 60, "CompletionWindowMinutes": 120, "Lifecycle": map[string]int{"DeleteAfterDays": planKeepDays}}}})
		out, err := r.m(ctx, "backup", "create-backup-plan", "--region", c.Region, "--backup-plan", string(plan))
		var p struct{ BackupPlanId string }
		if err != nil || json.Unmarshal(out, &p) != nil || p.BackupPlanId == "" {
			return fmt.Errorf("could not make the backup plan: %v", err)
		}
		s.PlanID, s.Prepared = p.BackupPlanId, time.Now().UTC()
		if err := s.save(); err != nil {
			return err
		}
	}
	if s.SelectionID == "" {
		sel, _ := json.Marshal(map[string]any{"SelectionName": "qg-stage5-" + s.Suffix, "IamRoleArn": roleARN, "Resources": []string{fsARN}})
		var out []byte
		var err error
		for try := 0; try < 12; try++ { // a new role takes a while before AWS Backup accepts it
			if out, err = r.m(ctx, "backup", "create-backup-selection", "--region", c.Region, "--backup-plan-id", s.PlanID, "--backup-selection", string(sel)); err == nil {
				break
			}
			r.Sleep(10 * time.Second)
		}
		var p struct{ SelectionId string }
		if err != nil || json.Unmarshal(out, &p) != nil || p.SelectionId == "" {
			return fmt.Errorf("could not make the backup plan's selection: %v", err)
		}
		s.SelectionID = p.SelectionId
		return s.save()
	}
	return nil
}

type planPoint struct {
	ARN     string
	Created time.Time
}

// listPlanPoints lists the complete copies the plan has made, oldest first.
func (r *Run) listPlanPoints(ctx context.Context, onlyPlan bool) ([]planPoint, error) {
	args := []string{"backup", "list-recovery-points-by-backup-vault", "--region", r.Cfg.Region, "--backup-vault-name", r.vault("rp")}
	if onlyPlan {
		args = append(args, "--by-backup-plan-id", r.State.PlanID)
	}
	out, err := r.m(ctx, args...)
	if err != nil {
		return nil, err
	}
	var l struct {
		RecoveryPoints []struct {
			RecoveryPointArn string
			Status           string
			CreationDate     json.RawMessage
		}
	}
	if json.Unmarshal(out, &l) != nil {
		return nil, errors.New("unreadable list of recovery points")
	}
	var ps []planPoint
	for _, p := range l.RecoveryPoints {
		at, ok := parseTime(p.CreationDate)
		if (p.Status == "COMPLETED" || !onlyPlan) && ok {
			ps = append(ps, planPoint{p.RecoveryPointArn, at})
		}
	}
	sort.Slice(ps, func(i, j int) bool { return ps[i].Created.Before(ps[j].Created) })
	return ps, nil
}

// planPoints picks the three copies a run acts on: the three oldest the
// plan made. It refuses unless enough copies are older than a day, which
// is what the fact rules and the verifiers count.
func (r *Run) planPoints(ctx context.Context) error {
	ps, err := r.listPlanPoints(ctx, true)
	if err != nil {
		return err
	}
	old := 0
	for _, p := range ps {
		if time.Since(p.Created) >= 24*time.Hour {
			old++
		}
	}
	if old < needOldCopies {
		return fmt.Errorf("stage5: the backup plan has made %d copies older than a day, and a run needs %d. The day-ahead step was run at %s; a run can start from %s",
			old, needOldCopies, r.State.Prepared.Format("2006-01-02 15:04 UTC"), r.State.Prepared.Add(readyAfter).UTC().Format("2006-01-02 15:04 UTC"))
	}
	r.State.RecoveryPoints = []string{ps[0].ARN, ps[1].ARN, ps[2].ARN}
	return r.State.save()
}

// removePlan deletes the plan, its selection and every copy in its vault.
// It works only once the organisation-wide rules are detached. It reports
// whether everything went.
func (r *Run) removePlan(ctx context.Context) bool {
	s, c := r.State, r.Cfg
	clean := true
	gone := func(what, missing string, args ...string) {
		if _, errText, err := r.AWS.Run(ctx, r.member, args...); err != nil && !strings.Contains(errText, missing) {
			r.add("Clean up: "+what, Fail, "LEFT BEHIND: "+brief(errText))
			clean = false
		}
	}
	// The plan goes first, so that it stops making copies.
	if s.PlanID != "" {
		if s.SelectionID != "" {
			gone("the backup plan's selection", "NotFound", "backup", "delete-backup-selection", "--region", c.Region, "--backup-plan-id", s.PlanID, "--selection-id", s.SelectionID)
		}
		gone("the backup plan", "NotFound", "backup", "delete-backup-plan", "--region", c.Region, "--backup-plan-id", s.PlanID)
	}
	if exists, known := r.vaultExists(ctx, r.vault("rp")); known && !exists {
		return clean
	}
	ps, err := r.listPlanPoints(ctx, false)
	if err != nil {
		r.add("Clean up: the copies in vault "+r.vault("rp"), Fail, "could not be listed: "+err.Error())
		return false
	}
	for _, p := range ps {
		gone("recovery point "+p.ARN, "NotFound", "backup", "delete-recovery-point", "--region", c.Region, "--backup-vault-name", r.vault("rp"), "--recovery-point-arn", p.ARN)
	}
	return clean
}
