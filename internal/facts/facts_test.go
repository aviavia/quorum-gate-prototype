package facts_test

import (
	"strings"
	"testing"

	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/facts/factstest"
)

const acct = "111122223333"

var targets = map[facts.Kind]string{
	facts.RecoveryPoint: "arn:aws:backup:us-east-1:" + acct + ":recovery-point:abc-123",
	facts.Vault:         "arn:aws:backup:us-east-1:" + acct + ":backup-vault:v",
	facts.Plan:          "arn:aws:backup:us-east-1:" + acct + ":backup-plan:0c3b8f1e",
	facts.Key:           "arn:aws:kms:us-east-1:" + acct + ":key/1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18",
}

func TestKindIsReadFromTheAddress(t *testing.T) {
	for kind, arn := range targets {
		if got, ok := facts.KindOf(arn); !ok || got != kind {
			t.Errorf("%s read as %q", arn, got)
		}
	}
	for arn, want := range map[string]facts.Kind{
		"arn:aws:ec2:us-east-1::snapshot/snap-0abc":                 facts.RecoveryPoint,
		"arn:aws:rds:us-east-1:" + acct + ":snapshot:awsbackup:job": facts.RecoveryPoint,
	} {
		if got, ok := facts.KindOf(arn); !ok || got != want {
			t.Errorf("%s read as %q", arn, got)
		}
	}
	for _, arn := range []string{"", "not an address", "arn:aws:iam::" + acct + ":user/x", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:",
		"arn:aws:backup:us-east-1:" + acct + ":framework:x", "arn:aws:kms:us-east-1:" + acct + ":alias/prod"} {
		if kind, ok := facts.KindOf(arn); ok {
			t.Errorf("%q has a fact list (%s)", arn, kind)
		}
	}
}

func TestTheListIsExact(t *testing.T) {
	for kind, arn := range targets {
		f := factstest.Harmless(arn)
		if err := facts.CheckComplete(arn, f); err != nil {
			t.Fatalf("%s: the harmless set is refused: %v", kind, err)
		}
		if len(f) != len(facts.Names(kind)) {
			t.Errorf("%s: %d facts for a list of %d", kind, len(f), len(facts.Names(kind)))
		}
		for _, name := range facts.Names(kind) {
			g := factstest.Harmless(arn)
			delete(g, name)
			if err := facts.CheckComplete(arn, g); err == nil || !strings.Contains(err.Error(), "missing: "+name) {
				t.Errorf("%s without %s: %v", kind, name, err)
			}
		}
		for _, name := range facts.Decides(kind) {
			if _, listed := f[name]; !listed {
				t.Errorf("%s: deciding fact %s is not in the list", kind, name)
			}
		}
		g := factstest.Harmless(arn)
		g["other_resources_encrypted_with_it"] = "3"
		if err := facts.CheckComplete(arn, g); err == nil {
			t.Errorf("%s: a dropped fact was accepted", kind)
		}
	}
	for name, bad := range map[string]string{"age_days": "-1", "locked": "maybe", "environment_tag": "none", "recovery_points_held": "007", "plans_writing_to_it": "1.5"} {
		g := factstest.Harmless(targets[facts.Vault])
		g[name] = bad
		if err := facts.CheckComplete(targets[facts.Vault], g); err == nil {
			t.Errorf("%s = %q accepted", name, bad)
		}
	}
}

func TestOnlyListedNumbersAreNumbers(t *testing.T) {
	if n, ok := facts.Number("recovery_points_held", "12"); !ok || n != 12 {
		t.Errorf("%d %v", n, ok)
	}
	for name, v := range map[string]string{"locked": "1", "made_up": "4", "recovery_points_held": "many", "environment_tag": "0"} {
		if _, ok := facts.Number(name, v); ok {
			t.Errorf("%s = %q was read as a number", name, v)
		}
	}
}

func TestWithTheStoredRecordTheProductSuppliesTheWholeList(t *testing.T) {
	all := factstest.Harmless(targets[facts.RecoveryPoint])
	got := facts.SuppliedToday(all)
	if len(got) != len(all) || len(all) != len(facts.Names(facts.RecoveryPoint)) || len(facts.WithheldToday()) != 0 {
		t.Errorf("supplied %d of %d; withheld %v", len(got), len(all), facts.WithheldToday())
	}
	// It is a copy: changing it must not change the facts it came from.
	got["others_remaining"] = "0"
	if all["others_remaining"] == "0" {
		t.Error("SuppliedToday returned the same map")
	}
}
