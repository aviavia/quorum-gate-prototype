package main

import (
	"strings"
	"testing"
)

// TestStoredKeyShape also makes the package's start-up code run in the
// tests: a pattern Go cannot compile once stopped the gate from starting.
func TestStoredKeyShape(t *testing.T) {
	ok := strings.Repeat("QUJD", 60) + "=="
	if !base64Re.MatchString(ok) {
		t.Error("a well-formed key blob refused")
	}
	for _, bad := range []string{"not base64!", "abc=def", "QUJD\nQUJD"} {
		if base64Re.MatchString(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
