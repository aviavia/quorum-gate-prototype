package factread

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/record"
)

const acct = "111122223333"

var now = time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)

func ago(d int) time.Time { return now.Add(-time.Duration(d) * 24 * time.Hour) }

type fakeAPI struct {
	point         Point
	points        []Point
	vault         VaultInfo
	listed        int64
	plans         []PlanInfo
	plan          PlanInfo
	jobs          []Job
	key           KeyInfo
	vaultKeys     []string
	pointsWithKey int64
	lastUsed      time.Time
	fail          map[string]bool
}

var errDown = errors.New("AccessDeniedException")

func (f *fakeAPI) Point(context.Context, string, string, string) (Point, error) {
	return f.point, f.err("Point")
}
func (f *fakeAPI) PointsOfResource(context.Context, string, string, string) ([]Point, error) {
	return f.points, f.err("PointsOfResource")
}
func (f *fakeAPI) Vault(context.Context, string, string) (VaultInfo, error) {
	return f.vault, f.err("Vault")
}
func (f *fakeAPI) VaultPointCount(context.Context, string, string) (int64, error) {
	return f.listed, f.err("VaultPointCount")
}
func (f *fakeAPI) Plans(context.Context, string) ([]PlanInfo, error) { return f.plans, f.err("Plans") }
func (f *fakeAPI) Plan(context.Context, string, string) (PlanInfo, error) {
	return f.plan, f.err("Plan")
}
func (f *fakeAPI) Jobs(context.Context, string, time.Time) ([]Job, error) {
	return f.jobs, f.err("Jobs")
}
func (f *fakeAPI) Key(context.Context, string, string) (KeyInfo, error) { return f.key, f.err("Key") }
func (f *fakeAPI) VaultKeys(context.Context, string) ([]string, error) {
	return f.vaultKeys, f.err("VaultKeys")
}
func (f *fakeAPI) PointsEncryptedWith(context.Context, string, string) (int64, error) {
	return f.pointsWithKey, f.err("PointsEncryptedWith")
}
func (f *fakeAPI) KeyLastUsed(context.Context, string, string) (time.Time, error) {
	return f.lastUsed, f.err("KeyLastUsed")
}
func (f *fakeAPI) err(name string) error {
	if f.fail[name] {
		return errDown
	}
	return nil
}

func act(op, arn string, params map[string]string) action.RawAction {
	cat := action.BackupDeletion
	if op[:4] == "kms:" {
		cat = action.KeyDestruction
	}
	if params == nil {
		params = map[string]string{}
	}
	return action.RawAction{ID: "req-1", RequesterID: "aws-role:ci", RequesterType: action.Pipeline, Category: cat, Operation: op,
		AccountID: acct, Region: "us-east-1", ResourceARN: arn, Parameters: params, TicketRef: "OPS-1", RequestedAt: now}
}

func read(t *testing.T, api *fakeAPI, a action.RawAction) facts.Facts {
	t.Helper()
	r := &Reader{API: api, Environments: map[string]string{acct: "prod"}, Now: func() time.Time { return now }}
	f, err := r.Read(context.Background(), a)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

const (
	rpARN  = "arn:aws:backup:us-east-1:" + acct + ":recovery-point:target"
	resARN = "arn:aws:elasticfilesystem:us-east-1:" + acct + ":file-system/fs-1"
)

func rpAction() action.RawAction {
	return act("backup:DeleteRecoveryPoint", rpARN, map[string]string{"BackupVaultName": "v"})
}

func other(name string, age int, complete, byPlan bool) Point {
	return Point{ARN: "arn:aws:backup:us-east-1:" + acct + ":recovery-point:" + name, ResourceARN: resARN, Created: ago(age), Complete: complete, ByPlan: byPlan}
}

func TestRecoveryPointCountsOnlyCopiesAnAttackerCannotArrangeToday(t *testing.T) {
	target := Point{ARN: rpARN, ResourceARN: resARN, ResourceType: "EFS", Created: ago(10), Complete: true, ByPlan: true, DeleteAt: ago(-20)}
	api := &fakeAPI{point: target, points: []Point{target,
		other("old-1", 30, true, true), other("old-2", 20, true, true),
		other("on-demand-today", 0, true, false),      // made by hand: does not count
		other("on-demand-old", 15, true, false),       // made by hand: does not count
		other("failed", 12, false, true),              // not complete: does not count
		other("plan-made-an-hour-ago", 0, true, true), // too new to count as remaining
	}}
	f := read(t, api, rpAction())
	if f["others_remaining"] != "2" {
		t.Errorf("others_remaining = %s", f["others_remaining"])
	}
	// A plan-made copy from today is newer, so the target is not the newest.
	if f["is_newest_for_resource"] != "no" {
		t.Errorf("is_newest_for_resource = %s", f["is_newest_for_resource"])
	}
	if f["resource_type"] != "EFS" || f["age_days"] != "10" || f["past_retention"] != "no" || f["environment_tag"] != "prod" {
		t.Errorf("%v", f)
	}

	// The attack: every older copy gone, and a fresh on-demand backup made
	// to look like a spare. The target is still the newest, and nothing
	// remains.
	api.points = []Point{target, other("on-demand-now", 0, true, false)}
	f = read(t, api, rpAction())
	if f["is_newest_for_resource"] != "yes" || f["others_remaining"] != "0" {
		t.Errorf("an on-demand backup hid the only copy: %v", f)
	}
	rules, _ := policy.New([]byte(`permit (principal, action, resource) when { context.facts has is_newest_for_resource && context.facts has others_remaining && !(context.facts.is_newest_for_resource == "yes" && context.facts.others_remaining == 0) };`))
	if rules.EvaluateWithFacts(rpAction(), f).Allowed {
		t.Error("the only-copy rule allowed it")
	}

	// Retention is believed only for a plan-made copy.
	api.point.DeleteAt, api.point.ByPlan = ago(1), false
	if f = read(t, api, rpAction()); f["past_retention"] != "no" {
		t.Error("an on-demand copy's own retention was believed")
	}
	// An on-demand copy that is the only one is still the only one.
	if f["is_newest_for_resource"] != "yes" || f["others_remaining"] != "0" {
		t.Errorf("an on-demand only copy was not seen as the only copy: %v", f)
	}
	api.point.ByPlan = true
	if f = read(t, api, rpAction()); f["past_retention"] != "yes" {
		t.Error("a plan-made copy past its retention was not seen as such")
	}
}

func TestWhatCannotBeReadStaysAbsent(t *testing.T) {
	target := Point{ARN: rpARN, ResourceARN: resARN, ResourceType: "Aurora", Created: ago(10), Complete: true, ByPlan: true}
	api := &fakeAPI{point: target, fail: map[string]bool{"PointsOfResource": true}}
	f := read(t, api, rpAction())
	for _, name := range []string{"is_newest_for_resource", "others_remaining", "resource_type"} {
		if _, there := f[name]; there {
			t.Errorf("%s was given although it could not be read", name)
		}
	}
	// The target itself unreadable: no facts at all.
	r := &Reader{API: &fakeAPI{fail: map[string]bool{"Point": true}}, Now: func() time.Time { return now }}
	if f, err := r.Read(context.Background(), rpAction()); err == nil || f != nil {
		t.Errorf("facts for an unreadable target: %v", f)
	}
	if _, err := r.Read(context.Background(), act("backup:DeleteRecoveryPoint", rpARN, nil)); err == nil {
		t.Error("a recovery point with no vault named was read")
	}
	var none *Reader
	if _, err := none.Read(context.Background(), rpAction()); err == nil {
		t.Error("no reader gave facts")
	}

	vault := act("backup:DeleteBackupVault", "arn:aws:backup:us-east-1:"+acct+":backup-vault:v", nil)
	f = read(t, &fakeAPI{vault: VaultInfo{Created: ago(5)}, fail: map[string]bool{"VaultPointCount": true, "Plans": true}}, vault)
	if _, there := f["recovery_points_held"]; there {
		t.Error("a count was given for a vault that could not be listed")
	}
	if _, there := f["plans_writing_to_it"]; there {
		t.Error("a plan count was given although plans could not be listed")
	}
	key := act("kms:DisableKey", "arn:aws:kms:us-east-1:"+acct+":key/k1", nil)
	f = read(t, &fakeAPI{key: KeyInfo{State: "PendingImport", Created: ago(5)}, fail: map[string]bool{"VaultKeys": true, "KeyLastUsed": true, "PointsEncryptedWith": true}}, key)
	if len(f) != 2 || f["age_days"] != "5" {
		t.Errorf("%v", f)
	}
}

func TestVaultNeverErrsTowardsEmpty(t *testing.T) {
	arn := "arn:aws:backup:us-east-1:" + acct + ":backup-vault:orders"
	a := act("backup:DeleteBackupVault", arn, nil)
	plans := []PlanInfo{{ID: "p1", VaultNames: []string{"orders"}}, {ID: "p2", VaultNames: []string{"other"}}, {ID: "p3", CopyToVault: []string{arn}}}
	f := read(t, &fakeAPI{vault: VaultInfo{Points: 0, Locked: true, Created: ago(400)}, listed: 3, plans: plans}, a)
	if f["recovery_points_held"] != "3" {
		t.Errorf("AWS's count said 0 and the listing 3; the reader says %s", f["recovery_points_held"])
	}
	f = read(t, &fakeAPI{vault: VaultInfo{Points: 7}, listed: 0, plans: plans}, a)
	if f["recovery_points_held"] != "7" || f["plans_writing_to_it"] != "2" {
		t.Errorf("%v", f)
	}
	if err := facts.CheckComplete(arn, f); err == nil {
		// Requester history is absent just after a start, so the set is
		// not complete, and that is right.
		t.Error("a reader that has just started claims to know the requester's history")
	}
}

// kept is a plan made long ago with one rule, "r", keeping copies the given
// number of days; 0 is never deleted.
func kept(id string, keepDays int64) PlanInfo {
	return PlanInfo{ID: id, Created: ago(300), LastRun: ago(2), Keep: map[string]int64{"r": keepDays}}
}

// ran is n completed backups of a resource by a plan's rule "r", one a
// day, the newest the given number of days ago.
func ran(plan, resource string, n, newestDaysAgo int) []Job {
	var out []Job
	for i := 0; i < n; i++ {
		out = append(out, Job{ResourceARN: resource, PlanID: plan, RuleID: "r", Created: ago(newestDaysAgo + i)})
	}
	return out
}

func TestPlanCoverageComesFromWhatRanNotFromWhatItSelects(t *testing.T) {
	arn := "arn:aws:backup:us-east-1:" + acct + ":backup-plan:mine"
	a := act("backup:DeleteBackupPlan", arn, nil)
	var jobs []Job
	for _, r := range []string{"r1", "r2", "r3"} {
		jobs = append(jobs, ran("mine", r, 2, 2)...)
	}
	jobs = append(jobs, ran("steady", "r1", 3, 1)...)             // a real second plan
	jobs = append(jobs, ran("new", "r2", 3, 1)...)                // a plan made this week
	jobs = append(jobs, Job{ResourceARN: "r3", Created: ago(20)}) // on demand
	jobs = append(jobs, ran("steady", "r9", 3, 1)...)             // not this plan's resource
	young := kept("new", 35)
	young.Created = ago(5)
	listed := []PlanInfo{kept("mine", 35), kept("steady", 35), young}
	f := read(t, &fakeAPI{plan: kept("mine", 35), plans: listed, jobs: jobs}, a)
	if f["resources_backed_up_last_30d"] != "3" || f["resources_also_backed_up_by_another_plan"] != "1" {
		t.Errorf("%v", f)
	}
	if f["last_job_days_ago"] != "2" || f["age_days"] != "300" {
		t.Errorf("%v", f)
	}
}

// Question 42: another plan counts only if it protects the resource at
// least as well as the plan being deleted.
func TestAWeakPlanDoesNotStandInForAGoodOne(t *testing.T) {
	arn := "arn:aws:backup:us-east-1:" + acct + ":backup-plan:mine"
	a := act("backup:DeleteBackupPlan", arn, nil)
	mine := kept("mine", 35)
	good := ran("mine", "r1", 28, 1) // daily for four weeks
	also := func(other PlanInfo, otherJobs []Job) string {
		t.Helper()
		api := &fakeAPI{plan: mine, plans: []PlanInfo{mine, other}, jobs: append(append([]Job{}, good...), otherJobs...)}
		return read(t, api, a)["resources_also_backed_up_by_another_plan"]
	}
	for _, c := range []struct {
		name  string
		other PlanInfo
		jobs  []Job
		want  string
	}{
		{"an equal plan", kept("o", 35), ran("o", "r1", 28, 1), "1"},
		{"a better plan", kept("o", 0), ran("o", "r1", 29, 1), "1"},
		{"once a month", kept("o", 35), ran("o", "r1", 1, 20), "0"},
		{"kept a day", kept("o", 1), ran("o", "r1", 28, 1), "0"},
		{"as many backups, started a week late", kept("o", 35), append(ran("o", "r1", 7, 1), ran("o", "r1", 21, 1)...), "0"},
		{"a plan under 30 days old", func() PlanInfo { p := kept("o", 35); p.Created = ago(29); return p }(), ran("o", "r1", 28, 1), "0"},
		{"a rule whose retention is not in days", PlanInfo{ID: "o", Created: ago(300), Keep: map[string]int64{}}, ran("o", "r1", 28, 1), "0"},
	} {
		if got := also(c.other, c.jobs); got != c.want {
			t.Errorf("%s: resources_also_backed_up_by_another_plan = %s, want %s", c.name, got, c.want)
		}
	}
	// The deleted plan never deletes: only a plan that never deletes equals it.
	mine = kept("mine", 0)
	if got := also(kept("o", 3650), ran("o", "r1", 28, 1)); got != "0" {
		t.Errorf("ten years was counted as long as never: %s", got)
	}
	if got := also(kept("o", 0), ran("o", "r1", 28, 1)); got != "1" {
		t.Errorf("never against never: %s", got)
	}
}

func TestKey(t *testing.T) {
	arn := "arn:aws:kms:us-east-1:" + acct + ":key/k1"
	api := &fakeAPI{key: KeyInfo{State: "Enabled", Created: ago(800)}, vaultKeys: []string{arn, "arn:aws:kms:us-east-1:" + acct + ":key/k2", arn, ""}, pointsWithKey: 7, lastUsed: now.Add(-3 * time.Hour)}
	f := read(t, api, act("kms:ScheduleKeyDeletion", arn, map[string]string{"PendingWindowInDays": "30"}))
	if f["key_state"] != "Enabled" || f["backup_vaults_encrypted_with_it"] != "2" || f["recovery_points_encrypted_with_it"] != "7" || f["last_used_days_ago"] != "0" || f["age_days"] != "800" {
		t.Errorf("%v", f)
	}
}

func TestItsOwnRecordNeverSaysZeroForUnknown(t *testing.T) {
	target := Point{ARN: rpARN, ResourceARN: resARN, ResourceType: "EFS", Created: ago(10), Complete: true, ByPlan: true}
	clock := now
	r := &Reader{API: &fakeAPI{point: target}, Now: func() time.Time { return clock }}
	f, _ := r.Read(context.Background(), rpAction())
	for _, name := range []string{"requests_by_requester_last_hour", "gated_requests_in_account_last_24h", "same_vault_deletions_last_24h", "requester_first_seen_days_ago", "requester_usual_hours"} {
		if _, there := f[name]; there {
			t.Errorf("%s was given by a reader that has just started", name)
		}
	}
	clock = now.Add(90 * time.Minute)
	r.Read(context.Background(), rpAction())
	f, _ = r.Read(context.Background(), rpAction())
	if f["requests_by_requester_last_hour"] != "2" {
		t.Errorf("after ninety minutes: %v", f)
	}
	if _, there := f["gated_requests_in_account_last_24h"]; there {
		t.Error("a 24-hour count after ninety minutes")
	}
	clock = now.Add(25 * time.Hour)
	f, _ = r.Read(context.Background(), rpAction())
	if f["gated_requests_in_account_last_24h"] != "3" || f["same_vault_deletions_last_24h"] != "2" || f["requests_by_requester_last_hour"] != "1" {
		t.Errorf("after a day: %v", f)
	}
}

func TestWithAStoredRecordTheRequesterFactsSurviveARestart(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	target := Point{ARN: rpARN, ResourceARN: resARN, ResourceType: "EFS", Created: ago(10), Complete: true, ByPlan: true}
	start := now.Add(-45 * 24 * time.Hour)
	store, _, err := record.Open(dir, key, start)
	if err != nil {
		t.Fatal(err)
	}
	clock := start
	r := &Reader{API: &fakeAPI{point: target}, Store: store, Now: func() time.Time { return clock }}
	for d := 0; d < 45; d++ {
		clock = start.Add(time.Duration(d) * 24 * time.Hour)
		a := rpAction()
		a.ID = fmt.Sprintf("req-day-%d", d)
		r.Record(context.Background(), a, true)
	}
	// A new process, a new reader, the same directory.
	clock = now
	store2, status, err := record.Open(dir, key, now)
	if err != nil || strings.Contains(status, "DID NOT VERIFY") {
		t.Fatal(status, err)
	}
	r2 := &Reader{API: &fakeAPI{point: target, points: []Point{target, other("old", 30, true, true)}}, Store: store2,
		Environments: map[string]string{acct: "prod"}, Now: func() time.Time { return now }}
	f, err := r2.Read(context.Background(), rpAction())
	if err != nil {
		t.Fatal(err)
	}
	if f["requester_first_seen_days_ago"] != "45" || f["requester_usual_hours"] != "yes" || f["gated_requests_in_account_last_24h"] != "2" {
		t.Errorf("%v", f)
	}
	// With the record, a reader can give every fact in the list.
	if err := facts.CheckComplete(rpARN, f); err != nil {
		t.Errorf("not the whole list: %v", err)
	}
}

// Question 38, for plans: two plans back up the same resource. Once one has
// been deleted, the other is the only plan left for it, and its facts must
// say so. A deleted plan's past jobs must not count as "another plan".
func TestADeletedPlanMustNotCountAsAnotherPlan(t *testing.T) {
	arn := "arn:aws:backup:us-east-1:" + acct + ":backup-plan:mine"
	a := act("backup:DeleteBackupPlan", arn, nil)
	jobs := []Job{
		{ResourceARN: "r1", PlanID: "mine", RuleID: "r", Created: ago(2)},
		{ResourceARN: "r1", PlanID: "already-deleted", RuleID: "r", Created: ago(20)},
	}
	// AWS lists only this plan: the other one is gone.
	api := &fakeAPI{plan: kept("mine", 35), plans: []PlanInfo{kept("mine", 35)}, jobs: jobs}
	f := read(t, api, a)
	if f["resources_also_backed_up_by_another_plan"] != "0" {
		t.Errorf("resources_also_backed_up_by_another_plan = %s: a plan that no longer exists was counted", f["resources_also_backed_up_by_another_plan"])
	}
}
