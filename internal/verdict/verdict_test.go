package verdict

import (
	"crypto/ed25519"
	"strings"
	"testing"
)

var (
	fp      = strings.Repeat("ab", 32)
	otherFP = strings.Repeat("cd", 32)
)

type signer struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newSigners(t *testing.T, ids ...string) ([]signer, map[string]ed25519.PublicKey) {
	t.Helper()
	keys := map[string]ed25519.PublicKey{}
	var out []signer
	for _, id := range ids {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		keys[id] = pub
		out = append(out, signer{id, pub, priv})
	}
	return out, keys
}

// gateID and otherGate stand in for two gates.
var (
	gateID    = strings.Repeat("1", 64)
	otherGate = strings.Repeat("2", 64)
)

// rs and otherRS stand in for two rule set identifiers.
var (
	rs      = strings.Repeat("a", 64)
	otherRS = strings.Repeat("b", 64)
)

func quorum(keys map[string]ed25519.PublicKey, fingerprint string, vs []Verdict) bool {
	_, ok := Quorum(keys, gateID, fingerprint, vs)
	return ok
}

func sign(t *testing.T, s signer, fingerprint string, approve bool) Verdict {
	t.Helper()
	v, err := Sign(s.priv, s.id, gateID, fingerprint, rs, approve)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestTwoOfThreeIsQuorum(t *testing.T) {
	s, keys := newSigners(t, "v1", "v2", "v3")
	vs := []Verdict{sign(t, s[0], fp, true), sign(t, s[1], fp, true), sign(t, s[2], fp, false)}
	if !quorum(keys, fp, vs) {
		t.Fatal("two valid approvals of three should be a quorum")
	}
}

func TestThingsThatMustNotCount(t *testing.T) {
	s, keys := newSigners(t, "v1", "v2", "v3")
	outsider, _ := newSigners(t, "v9")
	good := sign(t, s[0], fp, true)

	flipped := sign(t, s[1], fp, false)
	flipped.Approve = true // refusal edited into an approval

	renamed := sign(t, s[0], fp, true)
	renamed.VerifierID = "v2" // v1's signature presented as v2's

	moved := sign(t, s[1], fp, true)
	moved.RuleSet = otherRS // approval edited to name another rule set

	otherRules, err := Sign(s[1].priv, "v2", gateID, fp, otherRS, true) // honest, but a different rule set
	if err != nil {
		t.Fatal(err)
	}

	impostor, _ := Sign(outsider[0].priv, "v2", gateID, fp, rs, true) // right name, wrong key

	otherAsker, _ := Sign(s[1].priv, "v2", otherGate, fp, rs, true) // honest, but asked by another gate
	regated := sign(t, s[1], fp, true)
	regated.Gate = otherGate // approval edited to name another gate
	if _, ok := Quorum(keys, otherGate, fp, []Verdict{good, sign(t, s[1], fp, true)}); ok {
		t.Error("approvals asked for by one gate counted for another")
	}
	if _, ok := Quorum(keys, "", fp, []Verdict{good, sign(t, s[1], fp, true)}); ok {
		t.Error("a quorum for no gate")
	}

	cases := map[string][]Verdict{
		"asked by another gate":   {good, otherAsker},
		"gate edited":             {good, regated},
		"one approval only":       {good},
		"same verifier twice":     {good, good},
		"flipped refusal":         {good, flipped},
		"renamed signature":       {good, renamed},
		"wrong key":               {good, impostor},
		"unknown verifier":        {good, sign(t, outsider[0], fp, true)},
		"other fingerprint":       {good, sign(t, s[1], otherFP, true)},
		"garbage signature":       {good, {VerifierID: "v2", Gate: gateID, Fingerprint: fp, RuleSet: rs, Approve: true, Signature: "zz"}},
		"rule set edited":         {good, moved},
		"split across rule sets":  {good, otherRules},
		"empty":                   {},
		"refusals":                {sign(t, s[0], fp, false), sign(t, s[1], fp, false)},
		"approval plus a refusal": {good, sign(t, s[1], fp, false)},
	}
	for name, vs := range cases {
		if quorum(keys, fp, vs) {
			t.Errorf("%s: must not be a quorum", name)
		}
	}
}

func TestNoVerifiersMeansNoQuorum(t *testing.T) {
	if quorum(map[string]ed25519.PublicKey{}, fp, nil) {
		t.Fatal("no verifiers configured must never be a quorum")
	}
}

func TestMajority(t *testing.T) {
	for n, want := range map[int]int{1: 1, 2: 2, 3: 2, 4: 3, 5: 3} {
		if got := Majority(n); got != want {
			t.Errorf("Majority(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestQuorumReturnsTheAgreedRuleSet(t *testing.T) {
	s, keys := newSigners(t, "v1", "v2", "v3")
	odd, err := Sign(s[2].priv, "v3", gateID, fp, otherRS, true)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := Quorum(keys, gateID, fp, []Verdict{odd, sign(t, s[0], fp, true), sign(t, s[1], fp, true)})
	if !ok || got != rs {
		t.Fatalf("got %q, %v", got, ok)
	}
}

func TestSignRejectsBadRuleSet(t *testing.T) {
	s, _ := newSigners(t, "v1")
	for _, bad := range []string{"", "rules-v1", strings.Repeat("A", 64)} {
		if _, err := Sign(s[0].priv, "v1", gateID, fp, bad, true); err == nil {
			t.Errorf("rule set %q accepted", bad)
		}
	}
}
