//go:build qg_standin_run

package enforcetest

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/report"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// In a build made for a test run of the token path, two stand-ins that
// approve and one that refuses carry a request through the real gate,
// checker and connector, and the report says in its first lines what the
// run was.
func TestAStandInRunGoesThroughTheRealPathAndIsLabelled(t *testing.T) {
	if !verdict.StandInAllowed {
		t.Fatal("built with the tag but stand-ins are not allowed")
	}
	st := newStackWith(t, []string{"standin-1", "standin-2", "standin-3"}, []bool{true, true, false})
	if res := st.ask("dev-scratch"); res.Outcome != declog.Executed {
		t.Fatalf("%+v", res)
	}
	if len(st.cloud.calls) != 1 || st.keyAsked.Load() != 1 {
		t.Fatalf("AWS calls %v, key asked %d times", st.cloud.calls, st.keyAsked.Load())
	}
	es, _ := st.log.Entries(context.Background())
	rep, err := report.Build(es, report.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	rep.WriteText(&buf)
	lines := strings.SplitN(buf.String(), "\n", 4)
	if rep.StandInVerdicts != 3 || !strings.Contains(lines[2], "THIS IS A TEST OF THE TOKEN PATH, NOT OF THE AI") {
		t.Fatalf("stand-in verdicts %d; the report begins:\n%s", rep.StandInVerdicts, strings.Join(lines[:3], "\n"))
	}
}
