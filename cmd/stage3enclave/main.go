// Command stage3enclave is the stage 3 test program
// (the demonstration plan, stage 3). One binary, two roles:
//
//	stage3enclave serve
//	    runs INSIDE the enclave. Waits for a request from the server
//	    outside, asks the key service for the key through AWS's own enclave
//	    tool, signs one token and returns it. The key never leaves.
//	stage3enclave ask ...
//	    runs on the server OUTSIDE. Sends the request in and prints the
//	    token. With -public-key it also checks the token's signature.
//
// It is a test program, NOT the checker: it signs whatever claims it is
// handed. Never run it with a key that guards anything.
package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mdlayher/vsock"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/stage3"
)

const port = 5005

// kmstool runs AWS's kmstool-enclave-cli, which attaches the enclave's
// attestation document to a Decrypt call and opens the answer that only
// this enclave can open. With --key-id it also requires
// --encryption-algorithm, or it stops with "Invalid encryption algorithm"
// before asking the key service (found live, 2026-12-19; source of
// aws-nitro-enclaves-sdk-c, source/kms.c).
func kmstool(a stage3.Ask) ([]byte, error) {
	cmd := exec.Command("/app/kmstool_enclave_cli", "decrypt",
		"--region", a.Region, "--proxy-port", "8000",
		"--aws-access-key-id", a.AccessKeyID, "--aws-secret-access-key", a.SecretAccessKey, "--aws-session-token", a.SessionToken,
		"--key-id", a.KeyID, "--encryption-algorithm", "SYMMETRIC_DEFAULT", "--ciphertext", a.Ciphertext)
	out, err := cmd.CombinedOutput()
	if err != nil {
		// The tool's own message says why the key service refused. It
		// holds no secret: the credentials are arguments, not output.
		msg := strings.TrimSpace(string(out))
		if len(msg) > 300 {
			msg = msg[len(msg)-300:]
		}
		return nil, errors.New(msg)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "PLAINTEXT:"); ok {
			return base64.StdEncoding.DecodeString(strings.TrimSpace(v))
		}
	}
	return nil, errors.New("the enclave tool printed no key")
}

func serve() error {
	l, err := vsock.Listen(port, nil)
	if err != nil {
		return err
	}
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		stage3.ServeOne(conn, kmstool)
	}
}

// instanceCredentials reads the server's temporary role credentials from
// the instance metadata service.
func instanceCredentials() (id, secret, token string, err error) {
	c := &http.Client{Timeout: 5 * time.Second}
	get := func(method, path string, h map[string]string) (string, error) {
		req, _ := http.NewRequest(method, "http://169.254.169.254/latest/"+path, nil)
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		if resp.StatusCode != 200 {
			return "", fmt.Errorf("metadata service: %s", resp.Status)
		}
		return strings.TrimSpace(string(b)), nil
	}
	tok, err := get("PUT", "api/token", map[string]string{"X-aws-ec2-metadata-token-ttl-seconds": "60"})
	if err != nil {
		return "", "", "", err
	}
	h := map[string]string{"X-aws-ec2-metadata-token": tok}
	role, err := get("GET", "meta-data/iam/security-credentials/", h)
	if err != nil {
		return "", "", "", err
	}
	body, err := get("GET", "meta-data/iam/security-credentials/"+role, h)
	if err != nil {
		return "", "", "", err
	}
	var cr struct{ AccessKeyId, SecretAccessKey, Token string }
	if json.Unmarshal([]byte(body), &cr) != nil || cr.Token == "" {
		return "", "", "", errors.New("unreadable role credentials")
	}
	return cr.AccessKeyId, cr.SecretAccessKey, cr.Token, nil
}

func ask(args []string) error {
	fs := flag.NewFlagSet("ask", flag.ContinueOnError)
	cid := fs.Uint("cid", 16, "the enclave's address")
	region := fs.String("region", "", "AWS region")
	account := fs.String("account", "", "AWS account of the role the token is for")
	keyID := fs.String("key-id", "", "the locked key")
	blob := fs.String("ciphertext-file", "", "file holding the stored key pair, base64")
	issuer := fs.String("issuer", "", "address where the public key is published")
	audience := fs.String("audience", "", "token audience")
	subject := fs.String("subject", "", "token subject")
	role := fs.String("role", "", "name of the one role the token may be exchanged for")
	kid := fs.String("token-key-id", "", "name of the key in the published file")
	pubFile := fs.String("public-key", "", "file holding the key pair's public key, base64; the token is checked against it")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ct, err := os.ReadFile(*blob)
	if err != nil {
		return err
	}
	now := time.Now()
	// One fixed, harmless action: deleting a backup vault that does not exist.
	act := action.RawAction{ID: fmt.Sprintf("stage3-%d", now.Unix()), RequesterID: "stage3-test", RequesterType: action.Pipeline,
		Category: action.BackupDeletion, Operation: "backup:DeleteBackupVault", AccountID: *account, Region: *region,
		ResourceARN: "arn:aws:backup:" + *region + ":" + *account + ":backup-vault:qg-stage3-does-not-exist",
		Parameters:  map[string]string{}, TicketRef: "STAGE3-1", RequestedAt: now.UTC().Truncate(time.Second)}
	claims, err := rolepin.Claims(rolepin.Config{AccountID: *account, Issuer: *issuer, Audience: *audience, Subject: *subject, RoleName: *role}, act, now)
	if err != nil {
		return err
	}
	id, secret, token, err := instanceCredentials()
	if err != nil {
		return err
	}
	// The enclave takes a few seconds to boot and start listening.
	var conn net.Conn
	for try := 0; ; try++ {
		if conn, err = vsock.Dial(uint32(*cid), port, nil); err == nil {
			break
		}
		if try == 30 {
			return fmt.Errorf("cannot reach the enclave: %w", err)
		}
		time.Sleep(time.Second)
	}
	ans, err := stage3.AskEnclave(conn, stage3.Ask{Region: *region, AccessKeyID: id, SecretAccessKey: secret, SessionToken: token,
		KeyID: *keyID, Ciphertext: strings.TrimSpace(string(ct)), Claims: claims, TokenKeyID: *kid})
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "RANDOMNESS: %s\n", ans.Randomness)
	if ans.Error != "" {
		return errors.New(ans.Error)
	}
	if *pubFile != "" {
		b, err := os.ReadFile(*pubFile)
		if err != nil {
			return err
		}
		pub, err := stage3.ParsePublicKey(string(b))
		if err != nil {
			return err
		}
		if err := stage3.VerifyToken(ans.Token, pub); err != nil {
			return fmt.Errorf("the token is not signed by the key pair the key service made: %w", err)
		}
	}
	fmt.Println(ans.Token)
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "serve":
		err = serve()
	case len(os.Args) > 1 && os.Args[1] == "ask":
		err = ask(os.Args[2:])
	default:
		err = errors.New("say serve (inside the enclave) or ask (outside)")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "stage3enclave:", err)
		os.Exit(1)
	}
}
