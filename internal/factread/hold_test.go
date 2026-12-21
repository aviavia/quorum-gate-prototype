package factread

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/record"
)

// world stands in for AWS Backup: the copies of one resource in one vault,
// and the plans of the account. listed is what the list call returns when
// it lags behind; nil means it is up to date.
type world struct {
	API
	mu     sync.Mutex
	points map[string]Point
	listed []Point
	plans  []PlanInfo
	jobs   []Job
}

func copyARN(i int) string {
	return fmt.Sprintf("arn:aws:backup:us-east-1:%s:recovery-point:copy-%d", acct, i)
}

func newWorld(n int) *world {
	w := &world{points: map[string]Point{}}
	for i := 1; i <= n; i++ {
		w.points[copyARN(i)] = Point{ARN: copyARN(i), ResourceARN: resARN, ResourceType: "EFS", Created: ago(10 * i), Complete: true, ByPlan: true}
	}
	return w
}

func (w *world) Point(_ context.Context, _, _, arn string) (Point, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	p, ok := w.points[arn]
	if !ok {
		return Point{}, ErrGone
	}
	return p, nil
}

func (w *world) PointsOfResource(context.Context, string, string, string) ([]Point, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.listed != nil {
		return w.listed, nil
	}
	var out []Point
	for _, p := range w.points {
		out = append(out, p)
	}
	return out, nil
}

func (w *world) Plans(context.Context, string) ([]PlanInfo, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]PlanInfo(nil), w.plans...), nil
}

func (w *world) Plan(_ context.Context, _, id string) (PlanInfo, error) {
	return kept(id, 35), nil
}

func (w *world) Jobs(context.Context, string, time.Time) ([]Job, error) { return w.jobs, nil }

func (w *world) remove(arn string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	delete(w.points, arn)
}

func copyAction(i int) action.RawAction {
	a := act("backup:DeleteRecoveryPoint", copyARN(i), map[string]string{"BackupVaultName": "v"})
	a.ID = fmt.Sprintf("req-copy-%d", i)
	return a
}

func planAction(id string) action.RawAction {
	a := act("backup:DeleteBackupPlan", "arn:aws:backup:us-east-1:"+acct+":backup-plan:"+id, nil)
	a.ID = "req-plan-" + id
	return a
}

// A reader that started an hour ago, with a clock the test moves.
func heldReader(w *world) (*Reader, *time.Time) {
	clock := now
	return &Reader{API: w, Now: func() time.Time { return clock }, Started: now.Add(-time.Hour)}, &clock
}

func mustHold(t *testing.T, r *Reader, a action.RawAction) func(bool) {
	t.Helper()
	release, err := r.Hold(context.Background(), a)
	if err != nil {
		t.Fatalf("no hold: %v", err)
	}
	return release
}

func wantNoHold(t *testing.T, r *Reader, a action.RawAction, want error) {
	t.Helper()
	if _, err := r.Hold(context.Background(), a); !errors.Is(err, want) {
		t.Fatalf("hold: got %v, want %v", err, want)
	}
}

func TestAnApprovedCopyHoldsTheResourceUntilItsApprovalCanNoLongerBeUsed(t *testing.T) {
	r, clock := heldReader(newWorld(5))
	mustHold(t, r, copyAction(1))(true)
	wantNoHold(t, r, copyAction(2), ErrHeld)
	// A few minutes apart, while the first approval is still usable.
	*clock = clock.Add(17 * time.Minute)
	wantNoHold(t, r, copyAction(3), ErrHeld)
	*clock = clock.Add(12 * time.Minute)
	wantNoHold(t, r, copyAction(2), ErrHeld)
	// After HoldFor the first approval can no longer be used.
	*clock = clock.Add(2 * time.Minute)
	mustHold(t, r, copyAction(2))(true)
}

func TestARequestForTheSameCopyIsNotHeld(t *testing.T) {
	r, _ := heldReader(newWorld(5))
	mustHold(t, r, copyAction(1))(true)
	again := copyAction(1)
	again.ID = "req-again"
	mustHold(t, r, again)(true)
}

func TestARefusalDropsTheHoldAndAJudgementInProgressKeepsIt(t *testing.T) {
	r, _ := heldReader(newWorld(5))
	release := mustHold(t, r, copyAction(1))
	wantNoHold(t, r, copyAction(2), ErrBeingJudged)
	release(false)
	mustHold(t, r, copyAction(2))(false)
}

func TestACopySeenGoneEndsTheHoldAndIsCountedGoneEvenWhileStillListed(t *testing.T) {
	w := newWorld(2)
	r, _ := heldReader(w)
	mustHold(t, r, copyAction(1))(true)
	wantNoHold(t, r, copyAction(2), ErrHeld)

	// Copy 1 is deleted, but AWS's list has not caught up and still shows
	// both copies.
	w.listed = []Point{w.points[copyARN(1)], w.points[copyARN(2)]}
	w.remove(copyARN(1))
	release := mustHold(t, r, copyAction(2))
	defer release(false)
	f, err := r.Read(context.Background(), copyAction(2))
	if err != nil {
		t.Fatal(err)
	}
	if f["others_remaining"] != "0" || f["is_newest_for_resource"] != "yes" {
		t.Fatalf("a copy this reader approved for deletion was counted as remaining: %v", f)
	}
}

func TestCopiesOfAnotherResourceAreNotHeld(t *testing.T) {
	w := newWorld(2)
	other := "arn:aws:backup:us-east-1:" + acct + ":recovery-point:elsewhere"
	w.points[other] = Point{ARN: other, ResourceARN: resARN + "-other", Created: ago(5), Complete: true, ByPlan: true}
	r, _ := heldReader(w)
	mustHold(t, r, copyAction(1))(true)
	a := copyAction(9)
	a.ResourceARN = other
	mustHold(t, r, a)(true)
}

func TestForHalfAnHourAfterItStartsAReaderHoldsEverything(t *testing.T) {
	w := newWorld(5)
	clock := now
	r := &Reader{API: w, Now: func() time.Time { return clock }, Started: now}
	wantNoHold(t, r, copyAction(1), ErrJustStarted)
	wantNoHold(t, r, planAction("mine"), ErrJustStarted)
	clock = clock.Add(29 * time.Minute)
	wantNoHold(t, r, copyAction(1), ErrJustStarted)
	clock = clock.Add(2 * time.Minute)
	mustHold(t, r, copyAction(1))(true)

	// A reader nobody gave a start time counts from the first hold asked.
	clock = now
	r = &Reader{API: w, Now: func() time.Time { return clock }}
	wantNoHold(t, r, copyAction(1), ErrJustStarted)
	clock = clock.Add(31 * time.Minute)
	mustHold(t, r, copyAction(1))(true)
}

// A restart loses the holds. Whatever the stored record says, kept, emptied
// or put back to an older copy, the reader that starts afterwards refuses
// until every earlier approval is past use.
func TestARestartDoesNotReopenTheHoleWhateverTheStoredRecordSays(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(nil)
	dir := t.TempDir()
	w := newWorld(5)
	store, _, err := record.Open(dir, key, now.Add(-90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := heldReader(w)
	r.Store = store
	mustHold(t, r, copyAction(1))(true)
	r.Record(context.Background(), copyAction(1), true)

	for name, open := range map[string]func() *record.Store{
		"the record kept": func() *record.Store {
			s, _, err := record.Open(dir, key, now)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"the record emptied": func() *record.Store {
			s, _, err := record.Open(t.TempDir(), key, now)
			if err != nil {
				t.Fatal(err)
			}
			return s
		},
		"no record": func() *record.Store { return nil },
	} {
		clock := now.Add(time.Minute)
		again := &Reader{API: w, Store: open(), Now: func() time.Time { return clock }, Started: clock}
		for i := 2; i <= 5; i++ {
			if _, err := again.Hold(context.Background(), copyAction(i)); !errors.Is(err, ErrJustStarted) {
				t.Errorf("%s: after a restart copy %d got %v", name, i, err)
			}
		}
		clock = clock.Add(HoldFor)
		if _, err := again.Hold(context.Background(), copyAction(2)); err != nil {
			t.Errorf("%s: still refusing after the quiet period: %v", name, err)
		}
	}
}

func TestOnePlanDeletionAtATimeAndAnApprovedPlanCountsAsGone(t *testing.T) {
	w := newWorld(0)
	w.plans = []PlanInfo{kept("p", 35), kept("q", 35), kept("r", 35)}
	w.jobs = []Job{
		{ResourceARN: "r1", PlanID: "p", RuleID: "r", Created: ago(10)},
		{ResourceARN: "r1", PlanID: "q", RuleID: "r", Created: ago(10)},
		{ResourceARN: "r1", PlanID: "r", RuleID: "r", Created: ago(10)},
	}
	r, _ := heldReader(w)
	mustHold(t, r, planAction("p"))(true)
	wantNoHold(t, r, planAction("q"), ErrHeld)

	// Plan p is deleted. q may now be judged, and r still covers r1.
	w.plans = []PlanInfo{kept("q", 35), kept("r", 35)}
	release := mustHold(t, r, planAction("q"))
	f, err := r.Read(context.Background(), planAction("q"))
	if err != nil || f["resources_also_backed_up_by_another_plan"] != "1" {
		t.Fatalf("%v %v", f, err)
	}
	release(true)

	// q is approved and deleted, but AWS still lists it. For r it counts
	// as gone: nothing else backs r1 up.
	w.plans = []PlanInfo{kept("r", 35)}
	release = mustHold(t, r, planAction("r"))
	defer release(false)
	w.plans = []PlanInfo{kept("q", 35), kept("r", 35)}
	f, err = r.Read(context.Background(), planAction("r"))
	if err != nil || f["resources_also_backed_up_by_another_plan"] != "0" {
		t.Fatalf("a plan this reader approved for deletion was counted as another plan: %v %v", f, err)
	}
}

func TestOtherOperationsNeedNoHold(t *testing.T) {
	r := &Reader{API: newWorld(0), Started: now, Now: func() time.Time { return now }}
	a := act("kms:DisableKey", "arn:aws:kms:us-east-1:"+acct+":key/11111111-2222-3333-4444-555555555555", nil)
	if _, err := r.Hold(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}
