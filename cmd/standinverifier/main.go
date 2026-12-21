//go:build qg_standin_run

// Command standinverifier is a STAND-IN APPROVER for one kind of test: a
// run that checks the path from an approval to AWS (the checker, the
// token, what AWS then allows) without calling any AI model.
//
// IT IS NOT A VERIFIER AND MUST NEVER BE PART OF THE PRODUCT. It gives a
// fixed answer, set when it starts, to every request that passes the same
// checks a real verifier makes before asking its model: the gate's
// signature, the requester's identity and the fixed rules. It signs that
// answer as a real verifier would.
//
// How it is kept out of the product:
//
//   - This file is built only with the build tag qg_standin_run. An
//     ordinary build of the repository does not contain this program.
//   - It will only run under a verifier id that starts with "standin-".
//   - A product build of the gate, the checker and the verifier service
//     refuses any id that starts with "standin-" (package verdict). So a
//     stand-in's signature is accepted only by a gate and a checker that
//     were themselves built with the tag, and such a checker has a
//     different measurement from the product's.
//   - Every verdict carries the id, so the log and the evidence report
//     show a stand-in for what it is. The report says so in its first
//     lines.
package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/factread"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// fixed is the stand-in for a model: one answer, decided at start.
type fixed struct{ approve bool }

func (f fixed) Judge(context.Context, action.RawAction) (bool, error) { return f.approve, nil }

func run() error {
	id := os.Getenv("QG_STANDIN_ID")
	answer := os.Getenv("QG_STANDIN_ANSWER")
	keyPath := os.Getenv("QG_STANDIN_SIGNING_KEY_PATH")
	listen := os.Getenv("QG_STANDIN_LISTEN")
	rulesPath := os.Getenv("QG_STANDIN_RULES_PATH")
	gateKeyPath := os.Getenv("QG_STANDIN_GATE_PUBLIC_KEY_PATH")
	if !verdict.IsStandIn(id) {
		return errors.New(`QG_STANDIN_ID must start with "standin-"`)
	}
	if answer != "approve" && answer != "refuse" {
		return errors.New(`QG_STANDIN_ANSWER must be "approve" or "refuse"`)
	}
	if keyPath == "" || listen == "" || rulesPath == "" || gateKeyPath == "" {
		return errors.New("QG_STANDIN_SIGNING_KEY_PATH, QG_STANDIN_LISTEN, QG_STANDIN_RULES_PATH and QG_STANDIN_GATE_PUBLIC_KEY_PATH must be set")
	}
	gateKey, err := verifier.LoadPublicKey(gateKeyPath)
	if err != nil {
		return err
	}
	mech, err := awstoken.FromEnv("QG_STANDIN")
	if err != nil {
		return err
	}
	idc, err := identity.NewChecker(mech, nil)
	if err != nil {
		return err
	}
	rules, err := os.ReadFile(rulesPath)
	if err != nil {
		return err
	}
	engine, err := policy.New(rules)
	if err != nil {
		return err
	}
	key, err := verifier.LoadKey(keyPath)
	if err != nil {
		return err
	}
	// The stand-in reads facts like a real verifier, so the fact rules and
	// the checks on deciding facts are part of what the run exercises.
	reader, err := factread.FromEnv(context.Background(), os.Getenv, "QG_STANDIN")
	if err != nil {
		return err
	}
	status, err := factread.AttachRecord(reader, os.Getenv("QG_STANDIN_RECORD_DIR"), key)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "stand-in approver %s: %s\n", id, status)
	svc, err := verifier.New(verifier.Config{ID: id, Key: key, Model: fixed{answer == "approve"}, GateKey: gateKey, Identity: idc, Policy: engine, Facts: reader})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "STAND-IN APPROVER %s: answers %q to everything that passes identity and rules. No AI model. Not for the product.\n", id, answer)
	srv := &http.Server{Addr: listen, Handler: svc.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	return srv.ListenAndServe()
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "stand-in approver %s: %v\n", buildinfo.Version, err)
		os.Exit(1)
	}
}
