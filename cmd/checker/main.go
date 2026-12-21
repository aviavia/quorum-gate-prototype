// Command checker is the signature checker. It runs INSIDE an AWS Nitro
// enclave and nowhere else. It waits for the gate, on the server outside,
// to hand it one action and the verifiers' verdicts; it counts the verdicts
// for itself (package checker) and, only on a valid majority, signs the
// token that AWS exchanges for a session held to that one action.
//
// Everything it trusts is read once, at start, from a settings file that is
// part of the enclave image and therefore of the image's measurement:
// /app/trust.json. It takes no arguments and reads no environment, so the
// server outside cannot change what it trusts. With missing or doubtful
// settings it exits, and no token can be signed (fail closed).
//
// The signing key is obtained through AWS's own enclave tool, which
// attaches the enclave's attestation document to a Decrypt call. The key
// service releases the key only to the measured image. The key is held in
// memory and never leaves the enclave.
package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/mdlayher/vsock"

	"github.com/aviavia/quorum-gate-prototype/internal/buildinfo"
	"github.com/aviavia/quorum-gate-prototype/internal/checker"
)

const (
	trustPath = "/app/trust.json"
	toolPath  = "/app/kmstool_enclave_cli"
)

// kmstool runs AWS's kmstool-enclave-cli. These arguments are the ones the
// stage 3 test proved live on 2026-12-19, including the encryption
// algorithm, without which the tool refuses every image.
func kmstool(k checker.KeyRequest) ([]byte, error) {
	out, err := exec.Command(toolPath, "decrypt",
		"--region", k.Region, "--proxy-port", "8000",
		"--aws-access-key-id", k.AccessKeyID, "--aws-secret-access-key", k.SecretAccessKey, "--aws-session-token", k.SessionToken,
		"--key-id", k.KMSKeyID, "--encryption-algorithm", "SYMMETRIC_DEFAULT", "--ciphertext", k.Ciphertext).Output()
	if err != nil {
		return nil, errors.New("the enclave tool failed")
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PLAINTEXT:"); ok {
			return base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		}
	}
	return nil, errors.New("the enclave tool printed no key")
}

func run() error {
	if len(os.Args) > 1 {
		return errors.New("the checker takes no arguments")
	}
	b, err := os.ReadFile(trustPath)
	if err != nil {
		return errors.New("no settings file in the image")
	}
	trust, err := checker.ParseTrust(b)
	if err != nil {
		return err
	}
	l, err := vsock.Listen(checker.Port, nil)
	if err != nil {
		return err
	}
	return (&checker.Server{Trust: trust, Decrypt: kmstool}).Serve(l)
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "quorum-gate checker %s: %v\n", buildinfo.Version, err)
		os.Exit(1)
	}
}
