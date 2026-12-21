//go:build !qg_standin_run

package enforcetest

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/checker"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/policy"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

type named string

func (n named) ID() string { return string(n) }
func (n named) Judge(context.Context, action.RawAction, string) (verdict.Verdict, error) {
	return verdict.Verdict{}, nil
}

// In the product, nothing starts with a stand-in approver in it.
func TestTheProductRefusesStandInApprovers(t *testing.T) {
	if verdict.StandInAllowed {
		t.Fatal("this build accepts stand-in approvers; it is not a product build")
	}
	rules, _ := os.ReadFile("../../deploy/examples/rules.cedar")
	engine, _ := policy.New(rules)
	idc, _ := identity.NewChecker(mech{}, nil)
	gatePub, _, _ := ed25519.GenerateKey(nil)
	keys := map[string]ed25519.PublicKey{}
	trusted := map[string]string{}
	var vs []gate.Verifier
	var lastPriv ed25519.PrivateKey
	for _, id := range []string{"v1", "v2", "standin-3"} {
		pub, priv, _ := ed25519.GenerateKey(nil)
		keys[id], trusted[id], lastPriv = pub, base64.StdEncoding.EncodeToString(pub), priv
		vs = append(vs, named(id))
	}

	if _, err := gate.New(gate.Config{Mode: gate.Observe, GateKey: gatePub, Identity: idc, Policy: engine, Verifiers: vs, Keys: keys, Log: &declog.Memory{}}); err == nil || !strings.Contains(err.Error(), "stand-in") {
		t.Errorf("the gate started with a stand-in approver: %v", err)
	}
	settings, _ := json.Marshal(map[string]any{"verifiers": trusted, "gate": gateauth.KeyID(gatePub), "accounts": []string{account},
		"issuer": "https://keys.example.org/qg", "audience": "quorum-gate", "subject": "quorum-gate-checker", "role_name": "qg-gate",
		"token_key_id": "k1", "pending_window_days": 30})
	if _, err := checker.ParseTrust(settings); err == nil || !strings.Contains(err.Error(), "stand-in") {
		t.Errorf("the checker accepted settings with a stand-in approver: %v", err)
	}
	if _, err := verifier.New(verifier.Config{ID: "standin-3", Key: lastPriv, Model: model{nil}, GateKey: gatePub, Identity: idc, Policy: engine}); err == nil || !strings.Contains(err.Error(), "stand-in") {
		t.Errorf("a verifier service started under a stand-in id: %v", err)
	}
}

// The stand-in program does not exist in an ordinary build.
func TestTheStandInProgramIsNotInAnOrdinaryBuild(t *testing.T) {
	out, err := exec.Command("go", "build", "-o", os.DevNull, "../../cmd/standinverifier").CombinedOutput()
	if err == nil || !strings.Contains(string(out), "build constraints exclude all Go files") {
		t.Fatalf("an ordinary build produced the stand-in approver: %s", out)
	}
	for _, prog := range []string{"gate", "verifier", "checker"} {
		out, err := exec.Command("go", "list", "-deps", "../../cmd/"+prog).CombinedOutput()
		if err != nil || strings.Contains(string(out), "standinverifier") {
			t.Fatalf("%s depends on the stand-in approver, or could not be listed: %v", prog, err)
		}
	}
}
