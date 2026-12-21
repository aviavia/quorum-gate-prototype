// Package gateauth lets a verifier or the checker confirm that a request
// came from the gate. The gate signs the exact bytes of each request with
// its own Ed25519 key; the receiver checks the signature against the gate's
// public key before doing anything else.
//
// A signature travels with the message, so it still holds when the message
// passes through a relay, as it must to reach the checker inside its
// enclave. Signatures are Ed25519 from the Go standard library.
//
// This proves the gate sent the request. It does not prove the gate is
// honest: the fixed rules are enforced by the verifiers themselves.
package gateauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

// Header carries the gate's signature over the request body, in hex.
const Header = "X-Quorum-Gate-Signature"

const domain = "quorum-gate/gate-request/v1\n"

func message(body []byte) []byte {
	return append([]byte(domain), body...)
}

// KeyID names a gate by its public key: a SHA-256 over the key, in hex. A
// verifier writes it into every verdict it signs, so that an approval asked
// for by one gate (a simulation gate, say) cannot be presented as asked for
// by another. An invalid key has no id.
func KeyID(key ed25519.PublicKey) string {
	if len(key) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(append([]byte("quorum-gate/gate-key/v1\n"), key...))
	return hex.EncodeToString(sum[:])
}

// Sign returns the gate's signature over a request body, in hex.
func Sign(key ed25519.PrivateKey, body []byte) (string, error) {
	if len(key) != ed25519.PrivateKeySize {
		return "", errors.New("gateauth: invalid signing key")
	}
	return hex.EncodeToString(ed25519.Sign(key, message(body))), nil
}

// Valid reports whether sig is the gate's signature over exactly this body.
func Valid(key ed25519.PublicKey, body []byte, sig string) bool {
	if len(key) != ed25519.PublicKeySize {
		return false
	}
	raw, err := hex.DecodeString(sig)
	if err != nil || len(raw) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(key, message(body), raw)
}
