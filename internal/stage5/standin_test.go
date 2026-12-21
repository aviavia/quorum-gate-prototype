//go:build qg_standin_run

package stage5

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func standInKit(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, n := range append(Binaries(true), "rules.cedar", "Dockerfile", "schema.sql") {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte(n), 0o600)
		files[n] = p
	}
	return files
}

func standInUp(t *testing.T, f *fake, dir string) {
	t.Helper()
	f.standIn = true
	r := newRun(t, f, dir)
	if _, err := r.Up(context.Background(), standInKit(t, dir), []string{StandInVendors}, nil); err != nil {
		t.Fatal(err)
	}
	r = newRun(t, f, dir)
	if err := r.Start(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}
}

func TestTheTokenPathTestAgainstAStandIn(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	standInUp(t, f, dir)
	if len(f.secrets) != 0 {
		t.Fatal("a stand-in run stored a model key")
	}
	if _, sent := f.uploaded["verifier"]; sent {
		t.Fatal("the product's verifier was uploaded for a stand-in run")
	}
	if _, sent := f.uploaded["standinverifier"]; !sent {
		t.Fatal("the stand-in approver was not uploaded")
	}
	r := newRun(t, f, dir)
	if err := r.PointsStandIn(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bad := failures(r.Results()); len(bad) > 0 {
		t.Fatalf("failures on a healthy run:\n%s", strings.Join(bad, "\n"))
	}
	names, totals := "", 0
	for _, res := range r.Results() {
		names += res.Name + "\n"
		if strings.HasPrefix(res.Name, "Running total") {
			totals++
		}
		if res.Status != Info && !strings.HasPrefix(res.Name, Label) {
			t.Errorf("a result line does not say what kind of run this is: %q", res.Name)
		}
	}
	for _, want := range []string{"one recovery point is approved, deleted through the gate, and seen gone", "scheduled through the gate with the fixed 30-day wait",
		"7-day wait is refused", "still enabled is refused", "the key is disabled through the gate", "cannot schedule the key's deletion directly", "A taken-over gate", "says in its first lines"} {
		if !strings.Contains(names, want) {
			t.Errorf("no line for %q", want)
		}
	}
	if totals < 2 {
		t.Errorf("the running total was stated %d times", totals)
	}
	if f.keyState != "PendingDeletion" {
		t.Fatalf("the key is %s", f.keyState)
	}
	// The kit waited out the verifiers' first 30 minutes before its first
	// recovery point request, and said so.
	if !strings.Contains(names, "Waiting for the verifiers") {
		t.Error("the run did not wait for the verifiers, or did not say so")
	}
	// A run with real models must not be reported through this path.
	r = newRun(t, f, dir)
	r.State.Vendors = "anthropic,openai,groq"
	if err := r.PointsStandIn(context.Background()); err == nil {
		t.Fatal("a run with real models was reported as a token path test")
	}
}

func TestTheTokenPathTestFailsWhenAStepDoesNotHappen(t *testing.T) {
	for name, c := range map[string]struct {
		fault func(*fake)
		want  string
	}{
		"the recovery point is not deleted":   {func(f *fake) { f.gateDoesNothing = true }, "seen gone"},
		"the key is not scheduled":            {func(f *fake) { f.keyIgnored = true }, "30-day wait"},
		"the rule does not hold":              {func(f *fake) { f.adminCanDelete = true }, "directly"},
		"the report does not carry the label": {func(f *fake) { f.standIn = false }, "first lines"},
	} {
		f, dir := &fake{}, t.TempDir()
		standInUp(t, f, dir)
		c.fault(f)
		r := newRun(t, f, dir)
		r.PointsStandIn(context.Background())
		if bad := strings.Join(failures(r.Results()), "\n"); !strings.Contains(bad, c.want) {
			t.Errorf("%s: no failure for %q; failures: %s", name, c.want, bad)
		}
	}
}

func TestAStandInRunTakesNoModelKeysAndCleansItsKey(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	r := newRun(t, f, dir)
	if _, err := r.Up(context.Background(), standInKit(t, dir), []string{StandInVendors}, map[string]string{"openai": "sk"}); err == nil {
		t.Fatal("a stand-in run accepted a model key")
	}
	f, dir = &fake{}, t.TempDir()
	standInUp(t, f, dir)
	f.keyIgnored = true
	r = newRun(t, f, dir)
	r.PointsStandIn(context.Background())
	// The key was made and never scheduled: sweep must retire it once the
	// rules are gone.
	f.adminCanDelete = true
	r = newRun(t, f, dir)
	if err := r.Sweep(context.Background()); err != nil || f.keyState != "PendingDeletion" {
		t.Fatalf("sweep: %v; key %s", err, f.keyState)
	}
}
