// Package factread reads the facts about a target from AWS, with read-only
// rights, for the gate and for each verifier (the facts shown
// to the verifiers). Every reader is its own: a verifier never takes facts from
// the gate.
//
// It returns only what it could read. A call that fails leaves the facts
// that depend on it out; nothing is ever filled in with a default. Whoever
// uses the facts refuses when a deciding one is missing.
//
// Only facts an administrator of the account cannot quickly arrange are
// read: copies are counted only if complete, made by a backup plan and, for
// "others remaining", older than a day; a plan's coverage comes from the
// jobs it actually ran, not from what it says it selects; the environment
// comes from configuration, not from a tag.
package factread

import (
	"context"
	"errors"
	"log"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/record"
)

// Point is one recovery point.
type Point struct {
	ARN          string
	ResourceARN  string
	ResourceType string
	Created      time.Time
	Complete     bool
	// ByPlan is true when a backup plan made it, as opposed to a backup
	// started on demand or a copy.
	ByPlan bool
	// DeleteAt is when its retention ends; zero when it never does.
	DeleteAt time.Time
}

// VaultInfo describes a backup vault.
type VaultInfo struct {
	ARN     string
	Points  int64
	Locked  bool
	Created time.Time
}

// PlanInfo describes a backup plan and where it writes.
type PlanInfo struct {
	ID          string
	Created     time.Time
	LastRun     time.Time // zero when it never ran
	VaultNames  []string  // the vaults its rules write to
	CopyToVault []string  // the addresses of vaults its rules copy to
	// Keep is, for each of its rules by id, how many days the rule keeps
	// a copy; 0 when it never deletes. A rule whose retention cannot be
	// stated in days is left out.
	Keep map[string]int64
}

// Job is one completed backup job.
type Job struct {
	ResourceARN string
	PlanID      string // empty for a backup started on demand
	RuleID      string // the rule of the plan that made it
	Created     time.Time
}

// KeyInfo describes an encryption key.
type KeyInfo struct {
	State   string
	Created time.Time
}

// API is the read-only part of AWS the reader uses. The real one is in
// sdk.go. Every method is one or a few read or list calls.
type API interface {
	Point(ctx context.Context, region, vault, arn string) (Point, error)
	// PointsOfResource lists the recovery points of one resource in one
	// vault.
	PointsOfResource(ctx context.Context, region, vault, resourceARN string) ([]Point, error)
	Vault(ctx context.Context, region, name string) (VaultInfo, error)
	// VaultPointCount counts the recovery points in a vault by listing
	// them, up to a limit.
	VaultPointCount(ctx context.Context, region, name string) (int64, error)
	Plans(ctx context.Context, region string) ([]PlanInfo, error)
	Plan(ctx context.Context, region, id string) (PlanInfo, error)
	// Jobs lists completed backup jobs created since the given time.
	Jobs(ctx context.Context, region string, since time.Time) ([]Job, error)
	Key(ctx context.Context, region, arn string) (KeyInfo, error)
	// PointsEncryptedWith counts the recovery points, in every vault of
	// the region, that are encrypted with the key. It fails when there are
	// too many recovery points to look through.
	PointsEncryptedWith(ctx context.Context, region, keyARN string) (int64, error)
	// VaultKeys lists the encryption key address of every vault.
	VaultKeys(ctx context.Context, region string) ([]string, error)
	// KeyLastUsed is when the key was last used; when never, the start of
	// AWS's tracking for it.
	KeyLastUsed(ctx context.Context, region, arn string) (time.Time, error)
}

// Reader is a facts.Source backed by AWS and by its own record of the
// requests it has been asked about.
type Reader struct {
	API API
	// Environments maps an account to its environment: prod, staging, dev
	// or test. It is configuration, fixed at setup. An account not listed
	// has no environment fact.
	Environments map[string]string
	Now          func() time.Time

	// Store, when set, is this reader's stored record of the requests it
	// has judged. It survives a restart, and from it come the facts about
	// the requester and about recent requests. Without it those come from
	// memory, which starts empty at every start and never gives the
	// requester's history.
	Store *record.Store

	// Started is when the program started. For HoldFor after it, no
	// recovery point or plan deletion is given a hold (hold.go). When it is
	// not set, the reader counts from the first hold it is asked for.
	Started time.Time

	memory memory
	holdMu sync.Mutex
	holds  []*held
}

// Record implements facts.Recorder: it adds one judged request to the
// stored record, if there is one. A failure to write does not affect the
// request in hand; it is logged, and the record simply knows less.
func (r *Reader) Record(_ context.Context, a action.RawAction, approved bool) {
	if r == nil || r.Store == nil {
		return
	}
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	if err := r.Store.Record(a, approved, now); err != nil {
		log.Printf("factread: the request could not be added to the stored record: %v", err)
	}
}

// The ages that keep a freshly arranged copy or plan from counting.
const (
	copyMinAge = 24 * time.Hour
	jobWindow  = 30 * 24 * time.Hour
	// Another plan stands in for the one being deleted only if it has
	// existed for the whole period AWS lists jobs for (question 42).
	planMinAge = jobWindow
	// How much later than the deleted plan's first listed backup of a
	// resource the other plan's first may be.
	paceSlack = 24 * time.Hour
	// A copy counts as remaining only if its retention ends more than
	// this far ahead, or never ends. AWS deletes a copy at the end of its
	// retention with no request through the gate, within hours of that
	// time, and an approval can be used for some twenty minutes: a copy
	// that will be gone by then is not one that remains (question 40).
	remainMin = 24 * time.Hour
)

func days(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	return strconv.FormatInt(int64(d.Hours()/24), 10)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

var resourceTypes = map[string]string{"RDS": "RDS", "EBS": "EBS", "EFS": "EFS", "DynamoDB": "DynamoDB", "S3": "S3", "EC2": "EC2"}

// Read implements facts.Source.
func (r *Reader) Read(ctx context.Context, a action.RawAction) (facts.Facts, error) {
	if r == nil || r.API == nil {
		return nil, errors.New("factread: no reader")
	}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	kind, ok := facts.KindOf(a.ResourceARN)
	if !ok {
		return nil, errors.New("factread: the target has no fact list")
	}
	now := time.Now()
	if r.Now != nil {
		now = r.Now()
	}
	f := facts.Facts{}
	if env := r.Environments[a.AccountID]; env != "" {
		f["environment_tag"] = env
	}
	if r.Store != nil {
		r.Store.AddFacts(f, a, now)
	} else {
		r.memory.add(f, a, now)
	}

	var err error
	switch kind {
	case facts.RecoveryPoint:
		err = r.recoveryPoint(ctx, a, now, f)
	case facts.Vault:
		err = r.vault(ctx, a, now, f)
	case facts.Plan:
		err = r.plan(ctx, a, now, f)
	case facts.Key:
		err = r.key(ctx, a, now, f)
	}
	if err != nil {
		return nil, err
	}
	if err := f.Validate(); err != nil {
		return nil, err
	}
	return f, nil
}

func (r *Reader) recoveryPoint(ctx context.Context, a action.RawAction, now time.Time, f facts.Facts) error {
	vault := a.Parameters["BackupVaultName"]
	if vault == "" {
		return errors.New("factread: the request does not name the recovery point's vault")
	}
	p, err := r.API.Point(ctx, a.Region, vault, a.ResourceARN)
	if err != nil {
		return err
	}
	if t, known := resourceTypes[p.ResourceType]; known {
		f["resource_type"] = t
	}
	f["age_days"] = days(now.Sub(p.Created))
	// "Past its retention" can be trusted only for a copy a plan made: a
	// copy made on demand carries whatever life its maker chose.
	f["past_retention"] = yesNo(p.ByPlan && !p.DeleteAt.IsZero() && p.DeleteAt.Before(now))

	// The deciding facts. If the list cannot be read they stay absent.
	if p.ResourceARN == "" {
		return nil
	}
	all, err := r.API.PointsOfResource(ctx, a.Region, vault, p.ResourceARN)
	if err != nil {
		return nil
	}
	// The target counts as the newest unless a complete, plan-made copy is
	// newer. This holds whoever made the target: the only copy of a resource
	// is the only copy even if it was made on demand.
	newest, others := true, int64(0)
	for _, o := range all {
		if o.ARN == p.ARN || !o.Complete || !o.ByPlan {
			continue
		}
		// A copy this reader has approved for deletion counts as gone,
		// whether or not AWS still lists it.
		if r.countedGone(o.ARN, p.ARN) {
			continue
		}
		// So does one that AWS is about to delete by its own retention,
		// or should already have deleted. It is not a remaining copy,
		// and being newer than the target it does not make the target
		// any less the newest that will last.
		if !o.DeleteAt.IsZero() && o.DeleteAt.Sub(now) <= remainMin {
			continue
		}
		if o.Created.After(p.Created) {
			newest = false
		}
		if now.Sub(o.Created) >= copyMinAge {
			others++
		}
	}
	f["is_newest_for_resource"] = yesNo(newest)
	f["others_remaining"] = strconv.FormatInt(others, 10)
	return nil
}

func (r *Reader) vault(ctx context.Context, a action.RawAction, now time.Time, f facts.Facts) error {
	name := a.ResourceARN[strings.LastIndex(a.ResourceARN, ":")+1:]
	v, err := r.API.Vault(ctx, a.Region, name)
	if err != nil {
		return err
	}
	f["locked"] = yesNo(v.Locked)
	f["age_days"] = days(now.Sub(v.Created))
	// AWS calls its own count approximate, so the vault is also listed. The
	// larger of the two is used: the error must never be towards "empty".
	if listed, err := r.API.VaultPointCount(ctx, a.Region, name); err == nil {
		if v.Points > listed {
			listed = v.Points
		}
		f["recovery_points_held"] = strconv.FormatInt(listed, 10)
	}
	if plans, err := r.API.Plans(ctx, a.Region); err == nil {
		n := 0
		for _, p := range plans {
			writes := false
			for _, vn := range p.VaultNames {
				writes = writes || vn == name
			}
			for _, arn := range p.CopyToVault {
				writes = writes || arn == a.ResourceARN
			}
			if writes {
				n++
			}
		}
		f["plans_writing_to_it"] = strconv.Itoa(n)
	}
	return nil
}

func (r *Reader) plan(ctx context.Context, a action.RawAction, now time.Time, f facts.Facts) error {
	id := a.ResourceARN[strings.LastIndex(a.ResourceARN, ":")+1:]
	p, err := r.API.Plan(ctx, a.Region, id)
	if err != nil {
		return err
	}
	f["age_days"] = days(now.Sub(p.Created))
	if !p.LastRun.IsZero() {
		f["last_job_days_ago"] = days(now.Sub(p.LastRun))
	}
	jobs, err := r.API.Jobs(ctx, a.Region, now.Add(-jobWindow))
	if err != nil {
		return nil
	}
	// For each plan and resource: how many backups completed, the first
	// and the newest of them, and the rule that made the newest.
	type ran struct {
		n             int
		first, newest time.Time
		rule          string
	}
	by := map[string]map[string]*ran{}
	for _, j := range jobs {
		if j.PlanID == "" {
			continue
		}
		if by[j.PlanID] == nil {
			by[j.PlanID] = map[string]*ran{}
		}
		x := by[j.PlanID][j.ResourceARN]
		if x == nil {
			x = &ran{first: j.Created}
			by[j.PlanID][j.ResourceARN] = x
		}
		x.n++
		if j.Created.Before(x.first) {
			x.first = j.Created
		}
		if !j.Created.Before(x.newest) {
			x.newest, x.rule = j.Created, j.RuleID
		}
	}
	mine := by[id]
	f["resources_backed_up_last_30d"] = strconv.Itoa(len(mine))
	// "Also backed up by another plan" counts only a plan that protects
	// the resource at least as well as this one (question 42): it has
	// existed for the whole 30 days, started no later, completed at least
	// as many backups, and the rule behind its newest copy keeps copies
	// at least as long. Otherwise a plan that backs up once a month and
	// keeps each copy a day would stand in for a good one. The other plan
	// must still exist: its old jobs stay listed for 30 days after it is
	// deleted. And one this reader has approved for deletion counts as
	// gone already.
	plans, err := r.API.Plans(ctx, a.Region)
	if err != nil {
		return nil
	}
	also := 0
	for res, me := range mine {
		myKeep, known := p.Keep[me.rule]
		if !known {
			continue
		}
		for _, o := range plans {
			if o.ID == id || r.countedGone(o.ID, a.ResourceARN) || now.Sub(o.Created) < planMinAge {
				continue
			}
			it := by[o.ID][res]
			if it == nil || it.n < me.n || it.first.After(me.first.Add(paceSlack)) {
				continue
			}
			if keep, ok := o.Keep[it.rule]; ok && keepsAsLong(keep, myKeep) {
				also++
				break
			}
		}
	}
	f["resources_also_backed_up_by_another_plan"] = strconv.Itoa(also)
	return nil
}

// keepsAsLong says whether a rule keeping copies a days keeps them at
// least as long as one keeping them b days; 0 is never deleted.
func keepsAsLong(a, b int64) bool {
	if a == 0 {
		return true
	}
	return b != 0 && a >= b
}

func (r *Reader) key(ctx context.Context, a action.RawAction, now time.Time, f facts.Facts) error {
	k, err := r.API.Key(ctx, a.Region, a.ResourceARN)
	if err != nil {
		return err
	}
	if k.State == "Enabled" || k.State == "Disabled" {
		f["key_state"] = k.State
	}
	f["age_days"] = days(now.Sub(k.Created))
	if keys, err := r.API.VaultKeys(ctx, a.Region); err == nil {
		n := 0
		for _, arn := range keys {
			if arn == a.ResourceARN {
				n++
			}
		}
		f["backup_vaults_encrypted_with_it"] = strconv.Itoa(n)
	}
	// A copy of a disk or a database is encrypted with the key of the
	// resource it came from, so a key can protect copies without being any
	// vault's key. A count that cannot be read is left out, and its
	// absence refuses.
	if n, err := r.API.PointsEncryptedWith(ctx, a.Region, a.ResourceARN); err == nil {
		f["recovery_points_encrypted_with_it"] = strconv.FormatInt(n, 10)
	}
	if used, err := r.API.KeyLastUsed(ctx, a.Region, a.ResourceARN); err == nil && !used.IsZero() {
		f["last_used_days_ago"] = days(now.Sub(used))
	}
	return nil
}
