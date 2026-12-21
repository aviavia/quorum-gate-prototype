package gateauth

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSignAndVerify(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	body := []byte(`{"id":"req-1"}`)
	sig, err := Sign(priv, body)
	if err != nil || !Valid(pub, body, sig) {
		t.Fatalf("valid signature rejected: %v", err)
	}
	forged, _ := Sign(otherPriv, body)
	cases := map[string]bool{
		"changed body":    Valid(pub, []byte(`{"id":"req-2"}`), sig),
		"other key":       Valid(otherPub, body, sig),
		"forged":          Valid(pub, body, forged),
		"empty signature": Valid(pub, body, ""),
		"not hex":         Valid(pub, body, strings.Repeat("z", 128)),
		"short":           Valid(pub, body, sig[:64]),
		"no key":          Valid(nil, body, sig),
	}
	for name, ok := range cases {
		if ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Sign(nil, body); err == nil {
		t.Error("signing without a key succeeded")
	}
}
