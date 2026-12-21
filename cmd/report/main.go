// Command report writes the evidence report from the decision log.
//
// It only reads. Give it a database sign-in that can SELECT and nothing
// else.
//
// Exit status: 0 when the report was written and found nothing wrong, 2
// when the log failed its integrity check or an approval lacks valid
// verifier signatures, 1 when the report could not be made.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/report"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

func main() {
	code, err := run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate report %s: %v\n", buildinfo.Version, err)
	}
	os.Exit(code)
}

func parseTime(name, v string) (time.Time, error) {
	if v == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, v); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("-%s must be a date (2026-12-01) or a time (2026-12-01T00:00:00Z)", name)
}

// loadKeys reads the gate's verifier list and returns each verifier's
// public key. The addresses in the list are not used.
func loadKeys(path string) (map[string]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("verifier list: %w", err)
	}
	defer f.Close()
	var entries []struct {
		ID            string `json:"id"`
		URL           string `json:"url"`
		PublicKeyPath string `json:"public_key_path"`
	}
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, fmt.Errorf("verifier list: %w", err)
	}
	keys := map[string]ed25519.PublicKey{}
	for _, e := range entries {
		if _, dup := keys[e.ID]; dup || e.ID == "" {
			return nil, fmt.Errorf("verifier list: bad or repeated id %q", e.ID)
		}
		key, err := verifier.LoadPublicKey(e.PublicKeyPath)
		if err != nil {
			return nil, fmt.Errorf("verifier %q: %w", e.ID, err)
		}
		keys[e.ID] = key
	}
	if len(keys) == 0 {
		return nil, errors.New("verifier list: empty")
	}
	return keys, nil
}

func run() (int, error) {
	from := flag.String("from", "", "start of the period (inclusive); empty means the start of the log")
	to := flag.String("to", "", "end of the period (exclusive); empty means the end of the log")
	rulesPath := flag.String("rules", "", "rule file to compare the log's decisions with")
	verifiersPath := flag.String("verifiers", "", "the gate's verifier list; with it every verifier signature is re-checked")
	outPath := flag.String("out", "", "write the report to this file instead of the screen")
	jsonPath := flag.String("json", "", "also write the report to this file as JSON")
	flag.Parse()

	opts := report.Options{Version: buildinfo.Version}
	var err error
	if opts.From, err = parseTime("from", *from); err != nil {
		return 1, err
	}
	if opts.To, err = parseTime("to", *to); err != nil {
		return 1, err
	}
	if *rulesPath != "" {
		if opts.Rules, err = os.ReadFile(*rulesPath); err != nil {
			return 1, fmt.Errorf("rules: %w", err)
		}
	}
	if *verifiersPath != "" {
		if opts.VerifierKeys, err = loadKeys(*verifiersPath); err != nil {
			return 1, err
		}
	}
	dbURL := os.Getenv("QG_LOG_DATABASE_URL")
	if dbURL == "" {
		return 1, errors.New("QG_LOG_DATABASE_URL must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	store, err := declog.OpenPostgres(ctx, dbURL)
	if err != nil {
		return 1, errors.New("the decision log database could not be reached")
	}
	defer store.Close()
	entries, err := store.Entries(ctx)
	if err != nil {
		return 1, errors.New("the decision log could not be read")
	}

	rep, buildErr := report.Build(entries, opts)
	if rep == nil {
		return 1, buildErr
	}
	out := os.Stdout
	if *outPath != "" {
		f, err := os.OpenFile(*outPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return 1, err
		}
		defer f.Close()
		out = f
	}
	rep.WriteText(out)
	if *jsonPath != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err == nil {
			err = os.WriteFile(*jsonPath, append(b, '\n'), 0o600)
		}
		if err != nil {
			return 1, fmt.Errorf("writing the JSON report: %w", err)
		}
	}
	if buildErr != nil {
		return 2, buildErr
	}
	if len(rep.UnbackedApprovals) > 0 {
		return 2, errors.New("an approval is not backed by valid verifier signatures")
	}
	return 0, nil
}
