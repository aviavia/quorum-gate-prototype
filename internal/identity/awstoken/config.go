package awstoken

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

// issuerEntry is one line of the issuer list.
type issuerEntry struct {
	Account string `json:"account"`
	Issuer  string `json:"issuer"`
}

// LoadIssuers reads the issuer list: a JSON array of
// {"account": "<12 digits>", "issuer": "https://..."}. A repeated account
// is an error. The values are checked again by New.
func LoadIssuers(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("issuer list: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(io.LimitReader(f, 1<<20))
	dec.DisallowUnknownFields()
	var entries []issuerEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("issuer list: %w", err)
	}
	if dec.More() {
		return nil, errors.New("issuer list: trailing data")
	}
	out := map[string]string{}
	for _, e := range entries {
		if _, dup := out[e.Account]; dup {
			return nil, fmt.Errorf("issuer list: account %q listed twice", e.Account)
		}
		out[e.Account] = e.Issuer
	}
	if len(out) == 0 {
		return nil, errors.New("issuer list: empty")
	}
	return out, nil
}

// FromEnv builds a mechanism from <prefix>_IDENTITY_AUDIENCE and
// <prefix>_IDENTITY_ISSUERS_PATH. The gate uses prefix QG_GATE, a verifier
// QG_VERIFIER.
func FromEnv(prefix string) (*Mechanism, error) {
	aud := os.Getenv(prefix + "_IDENTITY_AUDIENCE")
	path := os.Getenv(prefix + "_IDENTITY_ISSUERS_PATH")
	if aud == "" || path == "" {
		return nil, fmt.Errorf("%s_IDENTITY_AUDIENCE and %s_IDENTITY_ISSUERS_PATH must be set", prefix, prefix)
	}
	issuers, err := LoadIssuers(path)
	if err != nil {
		return nil, err
	}
	return New(Config{Audience: aud, Issuers: issuers})
}
