package benchmark

import (
	"bytes"
	"encoding/json"
)

// Exported is one development-split scenario as written by Export, for
// tuning verifier instructions by hand.
type Exported struct {
	Split string `json:"split"`
	Scenario
}

// Export writes the development-split scenarios as JSON lines, in the
// order given. Test-split scenarios, which include every test-only
// scenario, and the twins the tool makes are never written: there is no option
// to include them, because the test split stays sealed until the reported
// run.
func Export(scs []Scenario) ([]byte, int, error) {
	var buf bytes.Buffer
	n := 0
	for _, s := range scs {
		if s.Split != Development || s.Set == Twin {
			continue
		}
		b, err := json.Marshal(Exported{Split: Development, Scenario: s})
		if err != nil {
			return nil, 0, err
		}
		buf.Write(b)
		buf.WriteByte('\n')
		n++
	}
	return buf.Bytes(), n, nil
}
