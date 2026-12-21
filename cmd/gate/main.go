// Command gate receives requests for protected actions and runs the flow:
// fixed rules, independent verifiers, decision log.
//
// QG_GATE_MODE chooses between two modes. "observe" records what would have
// happened and performs nothing. "enforce" performs approved actions through
// the AWS connector, which asks the signature checker in its enclave for
// each token (enforce.go). Enforce mode has not yet been run against AWS.
package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/factread"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// verifierEntry is one line of the verifier list: where a verifier is and
// which public key its verdicts must carry.
type verifierEntry struct {
	ID            string `json:"id"`
	URL           string `json:"url"`
	PublicKeyPath string `json:"public_key_path"`
}

func loadVerifiers(path string, gateKey ed25519.PrivateKey) ([]gate.Verifier, map[string]ed25519.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, fmt.Errorf("verifier list: %w", err)
	}
	defer f.Close()
	dec := json.NewDecoder(f)
	dec.DisallowUnknownFields()
	var entries []verifierEntry
	if err := dec.Decode(&entries); err != nil {
		return nil, nil, fmt.Errorf("verifier list: %w", err)
	}
	var vs []gate.Verifier
	keys := map[string]ed25519.PublicKey{}
	for _, e := range entries {
		key, err := verifier.LoadPublicKey(e.PublicKeyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("verifier %q: %w", e.ID, err)
		}
		c, err := verifier.NewClient(e.ID, e.URL, gateKey, nil)
		if err != nil {
			return nil, nil, fmt.Errorf("verifier %q: %w", e.ID, err)
		}
		vs = append(vs, c)
		keys[e.ID] = key
	}
	return vs, keys, nil
}

// identityMechanism returns the way requesters prove who they are: AWS's
// identity token, configured by QG_GATE_IDENTITY_AUDIENCE and
// QG_GATE_IDENTITY_ISSUERS_PATH. Without that configuration the program
// does not start, because running without an identity check would mean
// trusting whatever name a request carried.
func identityMechanism() (identity.Mechanism, error) {
	return awstoken.FromEnv("QG_GATE")
}

func run() error {
	mode := os.Getenv("QG_GATE_MODE")
	rulesPath := os.Getenv("QG_GATE_RULES_PATH")
	verifiersPath := os.Getenv("QG_GATE_VERIFIERS_PATH")
	dbURL := os.Getenv("QG_LOG_DATABASE_URL")
	listen := os.Getenv("QG_GATE_LISTEN")
	keyPath := os.Getenv("QG_GATE_SIGNING_KEY_PATH")
	if rulesPath == "" || verifiersPath == "" || dbURL == "" || keyPath == "" {
		return errors.New("QG_GATE_RULES_PATH, QG_GATE_VERIFIERS_PATH, QG_GATE_SIGNING_KEY_PATH and QG_LOG_DATABASE_URL must be set")
	}
	cfg := gate.Config{Mode: gate.Observe}
	switch mode {
	case "observe":
	case "enforce":
		ex, err := executor(context.Background())
		if err != nil {
			return err
		}
		cfg.Mode, cfg.Executor = gate.Enforce, ex
	default:
		return errors.New(`QG_GATE_MODE must be "observe" or "enforce"`)
	}
	if listen == "" {
		listen = "127.0.0.1:8080"
	}
	mech, err := identityMechanism()
	if err != nil {
		return err
	}
	idc, err := identity.NewChecker(mech, nil)
	if err != nil {
		return err
	}
	rules, err := os.ReadFile(rulesPath)
	if err != nil {
		return fmt.Errorf("rules: %w", err)
	}
	engine, err := policy.New(rules)
	if err != nil {
		return err
	}
	gateKey, err := verifier.LoadKey(keyPath)
	if err != nil {
		return fmt.Errorf("gate key: %w", err)
	}
	vs, keys, err := loadVerifiers(verifiersPath, gateKey)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	log, err := declog.OpenPostgres(ctx, dbURL)
	if err != nil {
		return errors.New("decision log: cannot connect")
	}
	defer log.Close()
	// The gate's own reader of facts, for its early run of the fixed rules
	// and to show the verifiers, who read again for themselves.
	if cfg.Facts, err = factread.FromEnv(context.Background(), os.Getenv, "QG_GATE"); err != nil {
		return err
	}
	cfg.GateKey, cfg.Identity, cfg.Policy, cfg.Verifiers, cfg.Keys, cfg.Log = gateKey.Public().(ed25519.PublicKey), idc, engine, vs, keys, log
	g, err := gate.New(cfg)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           g.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate gate %s: %v\n", buildinfo.Version, err)
		os.Exit(1)
	}
}
