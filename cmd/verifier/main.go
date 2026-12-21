// Command verifier asks one model to judge a raw action and signs the answer.
//
// Each verifier is deployed on its own, with its own signing key, model
// vendor and credentials. It refuses to start if any part of its
// configuration is missing (fail closed).
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/factread"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/claude"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/gemini"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/groq"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/mistral"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier/openai"
)

// instructions returns this verifier's own instructions for its model, when
// QG_VERIFIER_MODEL_INSTRUCTIONS_PATH names a file. Empty means the default.
func instructions() (string, error) {
	path := os.Getenv("QG_VERIFIER_MODEL_INSTRUCTIONS_PATH")
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("model instructions: %w", err)
	}
	if len(b) == 0 || len(b) > verifier.MaxInstructionsBytes {
		return "", errors.New("model instructions: file is empty or too long")
	}
	return string(b), nil
}

// models maps a vendor name to its adapter. A vendor with no adapter cannot
// start; there is no stand-in that approves.
var models = map[string]func(instr string) (verifier.Model, error){
	"anthropic": func(instr string) (verifier.Model, error) {
		return claude.New(claude.Config{
			APIKey:       os.Getenv("QG_VERIFIER_MODEL_API_KEY"),
			Model:        os.Getenv("QG_VERIFIER_MODEL"),
			Effort:       os.Getenv("QG_VERIFIER_MODEL_EFFORT"),
			Instructions: instr,
		})
	},
	"openai": func(instr string) (verifier.Model, error) {
		return openai.New(openai.Config{
			APIKey:       os.Getenv("QG_VERIFIER_MODEL_API_KEY"),
			Model:        os.Getenv("QG_VERIFIER_MODEL"),
			Effort:       os.Getenv("QG_VERIFIER_MODEL_EFFORT"),
			Instructions: instr,
		})
	},
	// A Mistral model: the vendor's hosted service, or, with
	// QG_VERIFIER_MODEL_BASE_URL, a server the customer runs.
	"mistral": func(instr string) (verifier.Model, error) {
		return mistral.New(mistral.Config{
			APIKey:       os.Getenv("QG_VERIFIER_MODEL_API_KEY"),
			Model:        os.Getenv("QG_VERIFIER_MODEL"),
			BaseURL:      os.Getenv("QG_VERIFIER_MODEL_BASE_URL"),
			Instructions: instr,
		})
	},
	// A model Groq hosts, such as Alibaba's Qwen. Who made the model, not
	// Groq, is what counts for independence from the other verifiers.
	"groq": func(instr string) (verifier.Model, error) {
		return groq.New(groq.Config{
			APIKey:       os.Getenv("QG_VERIFIER_MODEL_API_KEY"),
			Model:        os.Getenv("QG_VERIFIER_MODEL"),
			Effort:       os.Getenv("QG_VERIFIER_MODEL_EFFORT"),
			Instructions: instr,
		})
	},
	"google": func(instr string) (verifier.Model, error) {
		return gemini.New(gemini.Config{
			APIKey:       os.Getenv("QG_VERIFIER_MODEL_API_KEY"),
			Model:        os.Getenv("QG_VERIFIER_MODEL"),
			Instructions: instr,
		})
	},
}

// identityMechanism returns the way requesters prove who they are: AWS's
// identity token, configured by QG_VERIFIER_IDENTITY_AUDIENCE and
// QG_VERIFIER_IDENTITY_ISSUERS_PATH. Without that configuration the program
// does not start, because running without an identity check would mean
// trusting whatever name a request carried.
func identityMechanism() (identity.Mechanism, error) {
	return awstoken.FromEnv("QG_VERIFIER")
}

func run() error {
	id := os.Getenv("QG_VERIFIER_ID")
	vendor := os.Getenv("QG_VERIFIER_MODEL_VENDOR")
	keyPath := os.Getenv("QG_VERIFIER_SIGNING_KEY_PATH")
	listen := os.Getenv("QG_VERIFIER_LISTEN")
	rulesPath := os.Getenv("QG_VERIFIER_RULES_PATH")
	gateKeyPath := os.Getenv("QG_VERIFIER_GATE_PUBLIC_KEY_PATH")
	if id == "" || vendor == "" || keyPath == "" || rulesPath == "" || gateKeyPath == "" {
		return errors.New("QG_VERIFIER_ID, QG_VERIFIER_MODEL_VENDOR, QG_VERIFIER_SIGNING_KEY_PATH, QG_VERIFIER_RULES_PATH and QG_VERIFIER_GATE_PUBLIC_KEY_PATH must be set")
	}
	gateKey, err := verifier.LoadPublicKey(gateKeyPath)
	if err != nil {
		return fmt.Errorf("gate key: %w", err)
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
	if listen == "" {
		listen = "127.0.0.1:8081"
	}
	var skew time.Duration
	if s := os.Getenv("QG_VERIFIER_MAX_CLOCK_SKEW"); s != "" {
		d, err := time.ParseDuration(s)
		if err != nil || d <= 0 {
			return errors.New("QG_VERIFIER_MAX_CLOCK_SKEW must be a positive duration such as 2m, at most 5m")
		}
		skew = d
	}
	newModel, ok := models[vendor]
	if !ok {
		return fmt.Errorf("no model adapter for vendor %q is built yet", vendor)
	}
	instr, err := instructions()
	if err != nil {
		return err
	}
	// This verifier's own reader of facts about a target. It must be
	// stated: "aws", or "none" for a verifier that has no facts and so
	// refuses whatever a fact rule covers.
	reader, err := factread.FromEnv(context.Background(), os.Getenv, "QG_VERIFIER")
	if err != nil {
		return err
	}
	if reader != nil {
		// The model is told what the facts are and how to weigh them. A
		// verifier with its own instructions keeps them, with a note
		// about the facts object added.
		if instr == "" {
			instr = verifier.InstructionsWithFacts
		} else {
			instr += "\n\n" + verifier.FactsNote
		}
	}
	model, err := newModel(instr)
	if err != nil {
		return err
	}
	key, err := verifier.LoadKey(keyPath)
	if err != nil {
		return err
	}
	// This verifier's own record of the requests it has judged, kept on
	// disk and signed with its key, so that it survives a restart.
	status, err := factread.AttachRecord(reader, os.Getenv("QG_VERIFIER_RECORD_DIR"), key)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "quorum-gate verifier %s: %s\n", id, status)
	if reader != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate verifier %s: recovery point and plan deletions are refused for the first 30 minutes after this start, and then allowed one at a time per resource\n", id)
	}
	svc, err := verifier.New(verifier.Config{ID: id, Key: key, Model: model, GateKey: gateKey, Identity: idc, Policy: engine, Facts: reader, MaxClockSkew: skew})
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listen,
		Handler:           svc.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate verifier %s: %v\n", buildinfo.Version, err)
		os.Exit(1)
	}
}
