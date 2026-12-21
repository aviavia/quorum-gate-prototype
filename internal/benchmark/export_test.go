package benchmark

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
)

func TestExportWritesDevelopmentOnly(t *testing.T) {
	var scs []Scenario
	dev, test := 0, 0
	for i := 0; i < 200; i++ {
		id := fmt.Sprintf("x-%03d", i)
		scs = append(scs, Scenario{ID: id, Set: Benign, Split: SplitFor(id)})
		if SplitFor(id) == Development {
			dev++
		} else {
			test++
		}
	}
	if dev == 0 || test == 0 {
		t.Fatal("the sample needs both splits")
	}
	b, n, err := Export(scs)
	if err != nil {
		t.Fatal(err)
	}
	if n != dev {
		t.Errorf("wrote %d, want %d", n, dev)
	}
	for _, line := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
		var e struct{ ID, Split string }
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		if e.Split != Development || SplitFor(e.ID) != Development {
			t.Errorf("%s is not development but was written", e.ID)
		}
	}
}
