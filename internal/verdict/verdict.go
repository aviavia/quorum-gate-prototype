// Package verdict defines a verifier's signed answer about one raw action and
// the majority count over those answers.
//
// Signatures are Ed25519 from the Go standard library. Nothing here
// implements a signature scheme; it only builds the message that is signed
// and counts valid signatures.
package verdict

import (
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"regexp"
)

// Verdict is one verifier's answer. A refusal is signed too, so the log can
// show who refused. RuleSet names the fixed rules the verifier itself ran
// before asking its model.
type Verdict struct {
	VerifierID string `json:"verifier_id"`
	// Gate names the gate that asked, by the id of the key that signed the
	// request (gateauth.KeyID).
	Gate        string `json:"gate"`
	Fingerprint string `json:"fingerprint"`
	RuleSet     string `json:"rule_set"`
	// Facts is a fingerprint of the facts about the target that this
	// verifier read for itself and decided on (facts.Digest), or NoFacts.
	// Verifiers that saw different facts show different fingerprints.
	Facts     string `json:"facts"`
	Approve   bool   `json:"approve"`
	Signature string `json:"signature"` // hex
}

var (
	verifierIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidVerifierID reports whether id can name a verifier in a verdict.
func ValidVerifierID(id string) bool { return verifierIDRe.MatchString(id) }

const domain = "quorum-gate/verdict/v4\n"

// NoFacts is the facts fingerprint of a verdict made without any.
const NoFacts = "0000000000000000000000000000000000000000000000000000000000000000"

// message is the exact byte string a verifier signs. The verifier id, the
// asking gate, the rule set and the decision are inside it, so a signature cannot be replayed
// as another verifier's, moved to another rule set or flipped from refuse to
// approve.
func message(verifierID, gate, fingerprint, ruleSet, factsDigest string, approve bool) ([]byte, error) {
	if !verifierIDRe.MatchString(verifierID) {
		return nil, errors.New("invalid verifier id")
	}
	if !fingerprintRe.MatchString(gate) {
		return nil, errors.New("invalid gate id")
	}
	if !fingerprintRe.MatchString(fingerprint) {
		return nil, errors.New("invalid fingerprint")
	}
	if !fingerprintRe.MatchString(ruleSet) {
		return nil, errors.New("invalid rule set")
	}
	if !fingerprintRe.MatchString(factsDigest) {
		return nil, errors.New("invalid facts fingerprint")
	}
	decision := "refuse"
	if approve {
		decision = "approve"
	}
	return []byte(domain + verifierID + "\n" + gate + "\n" + fingerprint + "\n" + ruleSet + "\n" + factsDigest + "\n" + decision + "\n"), nil
}

// Sign produces a verdict signed with the verifier's own key.
func Sign(key ed25519.PrivateKey, verifierID, gate, fingerprint, ruleSet string, approve bool) (Verdict, error) {
	return SignWithFacts(key, verifierID, gate, fingerprint, ruleSet, NoFacts, approve)
}

// SignWithFacts is Sign for a verdict decided on facts, named by their
// fingerprint.
func SignWithFacts(key ed25519.PrivateKey, verifierID, gate, fingerprint, ruleSet, factsDigest string, approve bool) (Verdict, error) {
	if len(key) != ed25519.PrivateKeySize {
		return Verdict{}, errors.New("invalid signing key")
	}
	msg, err := message(verifierID, gate, fingerprint, ruleSet, factsDigest, approve)
	if err != nil {
		return Verdict{}, err
	}
	return Verdict{
		VerifierID:  verifierID,
		Gate:        gate,
		Fingerprint: fingerprint,
		RuleSet:     ruleSet,
		Facts:       factsDigest,
		Approve:     approve,
		Signature:   hex.EncodeToString(ed25519.Sign(key, msg)),
	}, nil
}

// Valid reports whether the verdict carries a correct signature by key.
func Valid(key ed25519.PublicKey, v Verdict) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	msg, err := message(v.VerifierID, v.Gate, v.Fingerprint, v.RuleSet, v.Facts, v.Approve)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(v.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(key, msg, sig)
}

// Majority is the number of approvals needed out of n verifiers.
func Majority(n int) int { return n/2 + 1 }

// Approvals counts distinct known verifiers that validly approved exactly
// this fingerprint under exactly this rule set, when asked by exactly this
// gate. Unknown verifiers,
// duplicates, refusals, verdicts for another fingerprint or rule set and bad
// signatures count for nothing.
func Approvals(keys map[string]ed25519.PublicKey, gate, fingerprint, ruleSet string, verdicts []Verdict) int {
	seen := map[string]bool{}
	for _, v := range verdicts {
		key, known := keys[v.VerifierID]
		if !known || seen[v.VerifierID] || !v.Approve || gate == "" || v.Gate != gate || v.Fingerprint != fingerprint || v.RuleSet != ruleSet {
			continue
		}
		if Valid(key, v) {
			seen[v.VerifierID] = true
		}
	}
	return len(seen)
}

// Quorum reports whether a majority of the known verifiers validly approved
// this fingerprint while naming the same rule set, and returns that rule
// set. Approvals split across different rule sets do not add up. A majority
// is more than half, so at most one rule set can reach it. With no verifiers
// configured it is always false.
func Quorum(keys map[string]ed25519.PublicKey, gate, fingerprint string, verdicts []Verdict) (ruleSet string, ok bool) {
	if len(keys) == 0 {
		return "", false
	}
	tried := map[string]bool{}
	for _, v := range verdicts {
		if tried[v.RuleSet] {
			continue
		}
		tried[v.RuleSet] = true
		if Approvals(keys, gate, fingerprint, v.RuleSet, verdicts) >= Majority(len(keys)) {
			return v.RuleSet, true
		}
	}
	return "", false
}
