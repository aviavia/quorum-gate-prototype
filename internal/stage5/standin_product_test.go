//go:build !qg_standin_run

package stage5

import (
	"context"
	"strings"
	"testing"
)

// An ordinary build of the kit cannot start a stand-in run at all.
func TestAnOrdinaryBuildCannotStartAStandInRun(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	r := newRun(t, f, dir)
	_, err := r.Up(context.Background(), kit(t, dir), []string{StandInVendors}, nil)
	if err == nil || !strings.Contains(err.Error(), BuildTag) {
		t.Fatalf("an ordinary build started a stand-in run: %v", err)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "run-instances") {
			t.Fatal("a server was rented")
		}
	}
}
