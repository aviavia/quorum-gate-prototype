package stage5

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

// copies gives the stand-in the plan's hourly copies, from the oldest age
// in hours down to one hour ago.
func copies(f *fake, vault string, oldestHours int) {
	f.planCopies = nil
	for h := oldestHours; h >= 1; h-- {
		arn := fmt.Sprintf("arn:aws:backup:us-east-1:%s:recovery-point:plan-copy-%d", member, len(f.planCopies))
		f.planCopies = append(f.planCopies, time.Now().Add(-time.Duration(h)*time.Hour))
		f.rps[vault+"/"+arn] = true
	}
}

func prepared(t *testing.T, f *fake, dir string) *Run {
	t.Helper()
	f.planned = true
	r := newRun(t, f, dir)
	if err := r.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestTheDayAheadStepRentsNothing(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	r := prepared(t, f, dir)
	if r.State.PlanID != "plan-1" || r.State.SelectionID != "sel-1" || r.State.Prepared.IsZero() || r.State.Suffix == "" {
		t.Fatalf("state: %+v", r.State)
	}
	for _, c := range f.calls {
		for _, paid := range []string{"run-instances", "kms create-key", "put-parameter", "start-backup-job"} {
			if strings.Contains(c, paid) {
				t.Fatalf("the day-ahead step ran %q", c)
			}
		}
	}
	text := ""
	for _, res := range r.Results() {
		text += res.Name + " " + res.Detail + "\n"
	}
	if !strings.Contains(text, "Cost of leaving it overnight") {
		t.Error("the overnight cost was not stated")
	}
	// Running it again makes nothing twice.
	before := len(f.calls)
	r2 := newRun(t, f, dir)
	if err := r2.Prepare(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.calls[before:] {
		if strings.Contains(c, "create-backup-plan") || strings.Contains(c, "create-backup-selection") || strings.Contains(c, "create-file-system") {
			t.Fatalf("a second prepare ran %q", c)
		}
	}
}

func TestARunUsesOnlyCopiesThePlanMadeMoreThanADayAgo(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	r := prepared(t, f, dir)
	vault := r.vault("rp")
	suffixBefore := r.State.Suffix

	r = newRun(t, f, dir)
	if _, err := r.Up(context.Background(), kit(t, dir), vendors, modelKeys); err != nil {
		t.Fatal(err)
	}
	if r.State.Suffix != suffixBefore {
		t.Fatal("the run did not keep the name the day-ahead step gave it")
	}
	r = newRun(t, f, dir)
	if err := r.Start(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}

	// Too early: the plan has run for five hours.
	copies(f, vault, 5)
	r = newRun(t, f, dir)
	if err := r.Points(context.Background()); err == nil || !strings.Contains(err.Error(), "older than a day") {
		t.Fatalf("a run started on copies made today: %v", err)
	}

	// A day and some hours later.
	copies(f, vault, 30)
	r = newRun(t, f, dir)
	if err := r.Points(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bad := failures(r.Results()); len(bad) > 0 {
		t.Fatalf("failures:\n%s", strings.Join(bad, "\n"))
	}
	for i, arn := range r.State.RecoveryPoints {
		if !strings.HasSuffix(arn, fmt.Sprintf("plan-copy-%d", i)) {
			t.Errorf("the run did not act on the three oldest copies: %v", r.State.RecoveryPoints)
		}
	}
	for _, c := range f.calls {
		if strings.Contains(c, "start-backup-job") {
			t.Fatal("the run made a copy of its own")
		}
	}

	// Clean-up removes the plan first, then every copy it made.
	r = newRun(t, f, dir)
	r.Down(context.Background())
	f.adminCanDelete = true
	r = newRun(t, f, dir)
	if err := r.Sweep(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !f.planGone || len(f.rps) != 0 {
		t.Fatalf("left: plan gone %v, copies %d", f.planGone, len(f.rps))
	}
}

func TestWithoutTheDayAheadStepARunDoesNotStart(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	f.planned = true // a run whose programs read facts
	r := newRun(t, f, dir)
	if _, err := r.Up(context.Background(), kit(t, dir), vendors, modelKeys); err != nil {
		t.Fatal(err)
	}
	r = newRun(t, f, dir)
	r.Start(context.Background(), "key-1")
	r = newRun(t, f, dir)
	if err := r.Points(context.Background()); err == nil || !strings.Contains(err.Error(), "day-ahead") {
		t.Fatalf("%v", err)
	}
}
