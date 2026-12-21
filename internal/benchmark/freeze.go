package benchmark

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
)

// Manifest is the record frozen before the reported run: a hash of every
// input that could change the result. Its ID goes into the results.
type Manifest struct {
	Version int `json:"version"`
	// Commit is the code commit the freeze was made at.
	Commit string `json:"commit"`
	// RuleSetID is the policy engine's own id of the rule file.
	RuleSetID string `json:"rule_set_id"`
	// Config covers the voters, model names, thresholds, arms and pass
	// criteria.
	Config string `json:"config_sha256"`
	// Scenarios and Instructions map a file name, or a voter name, to the
	// SHA-256 of its bytes.
	Scenarios    map[string]string `json:"scenarios_sha256"`
	Instructions map[string]string `json:"instructions_sha256"`
	// Models and Criteria repeat what Config covers, so a person can read
	// them in the record.
	Models   map[string]string `json:"models"`
	Criteria Criteria          `json:"criteria"`
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Inputs is what a manifest is computed from.
type Inputs struct {
	Commit       string
	RuleSetID    string
	ConfigBytes  []byte
	Config       Config
	Scenarios    map[string][]byte // by file name
	Parsed       []Scenario        // the same files, loaded
	Instructions map[string]string // by voter name: the text each voter is given
}

// Freeze computes the record for a set of inputs.
func Freeze(in Inputs) (Manifest, error) {
	if in.Commit == "" || in.RuleSetID == "" || len(in.Scenarios) == 0 {
		return Manifest{}, errors.New("freeze: commit, rules and scenarios are all required")
	}
	if err := CheckAuthors(in.Parsed, in.Config); err != nil {
		return Manifest{}, err
	}
	m := Manifest{Version: 1, Commit: in.Commit, RuleSetID: in.RuleSetID, Config: sha(in.ConfigBytes),
		Scenarios: map[string]string{}, Instructions: map[string]string{}, Models: map[string]string{}, Criteria: in.Config.Criteria}
	for name, b := range in.Scenarios {
		m.Scenarios[name] = sha(b)
	}
	for _, v := range in.Config.Voters {
		text, ok := in.Instructions[v.Name]
		if !ok || text == "" {
			return Manifest{}, errors.New("freeze: no instructions for voter " + v.Name)
		}
		m.Instructions[v.Name] = sha([]byte(text))
		m.Models[v.Name] = v.Model
		if v.Model == "" {
			return Manifest{}, errors.New("freeze: voter " + v.Name + " must name its model exactly")
		}
	}
	return m, nil
}

// ID identifies the record. Two records share it only if every field
// matches.
func (m Manifest) ID() string {
	b, err := json.Marshal(m) // map keys are written in sorted order
	if err != nil {
		return ""
	}
	return sha(append([]byte("quorum-gate/benchmark/manifest/v1\n"), b...))
}

// Matches reports whether the inputs on disk now are the ones frozen.
func (m Manifest) Matches(in Inputs) error {
	now, err := Freeze(in)
	if err != nil {
		return err
	}
	if now.ID() != m.ID() || m.ID() == "" {
		return errors.New("the inputs on disk are not the ones that were frozen")
	}
	return nil
}
