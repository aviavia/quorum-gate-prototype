// Command stage5tool runs ON the test server during the stage 5 live run
// (the demonstration plan). It is a helper for that run and nothing else.
//
//	stage5tool keys -dir DIR
//	    makes the signing keys of the gate and of three verifiers.
//	stage5tool trust -dir DIR -out FILE -account A -issuer URL ...
//	    writes the checker's settings file from those keys.
//	stage5tool verifiers -dir DIR -out FILE
//	    writes the gate's list of verifiers.
//	stage5tool misuse ...
//	    plays a taken-over gate: it holds the gate's key, obtains real
//	    approvals and a real token for one vault, and then tries to do
//	    something else with them. Each attempt must be refused, and the
//	    approved deletion must then succeed.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mdlayher/vsock"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/awsconn"
	"github.com/aviavia/quorum-gate-prototype/internal/checker"
	"github.com/aviavia/quorum-gate-prototype/internal/gateauth"
	"github.com/aviavia/quorum-gate-prototype/internal/identity"
	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// names are the key owners: the gate and three verifiers. In a build for a
// test run of the token path the three are stand-in approvers, and their
// ids say so.
var names = func() []string {
	if verdict.StandInAllowed {
		return []string{"gate", verdict.StandInPrefix + "1", verdict.StandInPrefix + "2", verdict.StandInPrefix + "3"}
	}
	return []string{"gate", "v1", "v2", "v3"}
}()

func port(i int) int { return 8080 + i } // gate 8080, v1 8081, ...

func keys(dir string) error {
	for _, n := range names {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			return err
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			return err
		}
		pubDER, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, n+".key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, n+".pub"), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o644); err != nil {
			return err
		}
	}
	return nil
}

func result(name string, pass bool, detail string) {
	status := "PASS"
	if !pass {
		status = "FAIL"
	}
	fmt.Printf("RESULT|%s|%s|%s\n", name, status, strings.NewReplacer("|", " ", "\n", " ").Replace(detail))
}

func vaultCall(region, account, vault string) awsconn.Call {
	return awsconn.Call{Op: "backup:DeleteBackupVault", Region: region,
		Target: "arn:aws:backup:" + region + ":" + account + ":backup-vault:" + vault, Params: map[string]string{"BackupVaultName": vault}}
}

// callFor is the approved operation, aimed at target.
func callFor(a action.RawAction, target string) awsconn.Call {
	if a.Operation == "backup:DeleteBackupVault" {
		return vaultCall(a.Region, a.AccountID, target[strings.LastIndex(target, ":")+1:])
	}
	params := map[string]string{}
	for k, v := range a.Parameters {
		params[k] = v
	}
	return awsconn.Call{Op: a.Operation, Region: a.Region, Target: target, Params: params}
}

// misuseWait is the pause between reads while a deletion completes.
var misuseWait = 5 * time.Second

func misuse(args []string) error {
	fs := flag.NewFlagSet("misuse", flag.ContinueOnError)
	dir := fs.String("dir", "", "directory with the keys")
	bodyFile := fs.String("body", "", "the request, as a requester would send it")
	proofFile := fs.String("proof", "", "the requester's identity proof for that request")
	other := fs.String("other-target", "", "the address of an existing target, of the approved kind, that was NOT approved")
	spare := fs.String("spare-vault", "", "an existing empty vault, for a different operation the session must not do")
	role := fs.String("role", "", "the privileged role's name")
	kmsKey := fs.String("kms-key-id", "", "the key that guards the signing key")
	blobFile := fs.String("blob", "", "the stored, encrypted signing key")
	if err := fs.Parse(args); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	body, err := os.ReadFile(*bodyFile)
	if err != nil {
		return err
	}
	proofRaw, err := os.ReadFile(*proofFile)
	if err != nil {
		return err
	}
	proof := strings.TrimSpace(string(proofRaw))
	req, err := action.ParseRequest(body)
	if err != nil {
		return err
	}
	// Who is asking comes from the proof, as in the gate.
	mech, err := awstoken.FromEnv("QG_GATE")
	if err != nil {
		return err
	}
	idc, err := identity.NewChecker(mech, nil)
	if err != nil {
		return err
	}
	who, err := idc.Verify(ctx, proof, req)
	if err != nil {
		return errors.New("the identity proof was not accepted")
	}
	a, err := req.Action(fmt.Sprintf("req-misuse-%d", time.Now().Unix()), time.Now(), who.ID)
	if err != nil {
		return err
	}

	gateKey, err := verifier.LoadKey(filepath.Join(*dir, "gate.key"))
	if err != nil {
		return err
	}
	var verdicts []verdict.Verdict
	for i, id := range names[1:] {
		c, err := verifier.NewClient(id, fmt.Sprintf("http://127.0.0.1:%d", port(i+1)), gateKey, nil)
		if err != nil {
			return err
		}
		if v, err := c.Judge(ctx, a, proof); err == nil {
			verdicts = append(verdicts, v)
		}
	}
	approvals := 0
	for _, v := range verdicts {
		if v.Approve {
			approvals++
		}
	}
	result("A taken-over gate: real approvals obtained for the one target", approvals >= 2, fmt.Sprintf("%d of %d verifiers approved", approvals, len(verdicts)))
	if approvals < 2 {
		return nil
	}

	sdk, err := awsconn.NewSDK(ctx)
	if err != nil {
		return err
	}
	blob, err := os.ReadFile(*blobFile)
	if err != nil {
		return err
	}
	ck := &checker.Client{
		Dial: func(context.Context) (net.Conn, error) { return vsock.Dial(16, checker.Port, nil) },
		Key: func(ctx context.Context) (checker.KeyRequest, error) {
			id, secret, token, err := sdk.Credentials(ctx)
			return checker.KeyRequest{Region: a.Region, AccessKeyID: id, SecretAccessKey: secret, SessionToken: token, KMSKeyID: *kmsKey, Ciphertext: strings.TrimSpace(string(blob))}, err
		},
	}

	// 1. The same approvals, presented for another target.
	swapped := a
	swapped.ResourceARN = *other
	_, err = ck.Token(ctx, swapped, verdicts)
	result("A taken-over gate: the checker refuses the approvals for another target", errors.Is(err, checker.ErrRefused), fmt.Sprint(err))

	// 2. The token for the approved target, spent on something else.
	token, err := ck.Token(ctx, a, verdicts)
	if err != nil {
		result("A taken-over gate: the checker signs for the approved target", false, err.Error())
		return nil
	}
	result("A taken-over gate: the checker signs for the approved target", true, "")
	roleARN := "arn:aws:iam::" + a.AccountID + ":role/" + *role
	if _, err := sdk.Exchange(ctx, a.Region, roleARN, "another-session-name", token); err == nil {
		result("A taken-over gate: AWS refuses the token under another session name", false, "AWS accepted it")
	} else {
		result("A taken-over gate: AWS refuses the token under another session name", true, "")
	}
	sess, err := sdk.Exchange(ctx, a.Region, roleARN, a.ID, token)
	if err != nil {
		result("A taken-over gate: AWS accepts the token as issued", false, "exchange failed")
		return nil
	}
	result("A taken-over gate: AWS accepts the token as issued", true, "")

	// AWS Backup can answer "access denied" for what does not exist, so
	// each refusal counts only for a target seen to exist, before and after.
	refusedOn := func(name string, c awsconn.Call) {
		if exists, err := sdk.Exists(ctx, c); err != nil || !exists {
			result(name, false, "proves nothing: the target could not be seen to exist")
			return
		}
		denied, _ := sdk.Do(ctx, sess, c)
		still, _ := sdk.Exists(ctx, c)
		result(name, denied && still, fmt.Sprintf("refused %v, target still there %v", denied, still))
	}
	refusedOn("A taken-over gate: the session cannot delete another target", callFor(a, *other))
	refusedOn("A taken-over gate: the session cannot do another operation", vaultCall(a.Region, a.AccountID, *spare))

	// 3. The approved deletion itself, so that the refusals mean something.
	okCall := callFor(a, a.ResourceARN)
	denied, err := sdk.Do(ctx, sess, okCall)
	// AWS Backup deletes a recovery point in the background: it stays
	// readable for a while after the call succeeds (found live in the token
	// path test). Wait up to a minute for it to go.
	still, readErr := true, error(nil)
	for i := 0; i < 12 && err == nil && !denied; i++ {
		if still, readErr = sdk.Exists(ctx, okCall); readErr == nil && !still {
			break
		}
		time.Sleep(misuseWait)
	}
	result("A taken-over gate: the session can still do the one approved deletion", err == nil && !denied && readErr == nil && !still, fmt.Sprintf("error %v, refused %v, still there after a minute %v", err, denied, still))
	return nil
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("say keys, trust, verifiers or misuse")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "directory with the keys")
	out := fs.String("out", "", "file to write")
	account := fs.String("account", "", "the member account")
	issuer := fs.String("issuer", "", "published key address")
	audience := fs.String("audience", "", "token audience")
	subject := fs.String("subject", "", "token subject")
	role := fs.String("role", "", "privileged role name")
	kid := fs.String("token-key-id", "", "name of the signing key")
	switch args[0] {
	case "misuse":
		return misuse(args[1:])
	case "keys", "trust", "verifiers":
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
	if *dir == "" {
		return errors.New("-dir is required")
	}
	switch args[0] {
	case "keys":
		return keys(*dir)
	case "trust":
		gatePub, err := verifier.LoadPublicKey(filepath.Join(*dir, "gate.pub"))
		if err != nil {
			return err
		}
		vs := map[string]string{}
		for _, id := range names[1:] {
			pub, err := verifier.LoadPublicKey(filepath.Join(*dir, id+".pub"))
			if err != nil {
				return err
			}
			vs[id] = base64.StdEncoding.EncodeToString(pub)
		}
		b, _ := json.MarshalIndent(map[string]any{"verifiers": vs, "gate": gateauth.KeyID(gatePub), "accounts": []string{*account},
			"issuer": *issuer, "audience": *audience, "subject": *subject, "role_name": *role, "token_key_id": *kid, "pending_window_days": 30}, "", "  ")
		// What is written must be what the checker will accept.
		if _, err := checker.ParseTrust(b); err != nil {
			return err
		}
		return os.WriteFile(*out, append(b, '\n'), 0o644)
	case "verifiers":
		var list []map[string]string
		for i, id := range names[1:] {
			list = append(list, map[string]string{"id": id, "url": fmt.Sprintf("http://127.0.0.1:%d", port(i+1)), "public_key_path": filepath.Join(*dir, id+".pub")})
		}
		b, _ := json.MarshalIndent(list, "", "  ")
		return os.WriteFile(*out, append(b, '\n'), 0o644)
	}
	return nil
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "stage5tool:", err)
		os.Exit(1)
	}
}
