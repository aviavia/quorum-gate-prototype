// Command stage1check is the kit for stage 1 of the demonstration plan:
// the free live checks of the design in which AWS, not the gate, holds a
// session to the one approved operation on the one approved target (open
// question 28).
//
// COST: nothing, unless -with-paid-key is given. Without it the run creates
// only a token-issuer registration, roles, empty backup vaults and backup
// plans that select nothing, and deletes them all before it ends. With
// -with-paid-key it also creates two encryption keys, which AWS bills at
// about one US dollar a month each, by the hour, until deletion is
// scheduled; the run schedules both for deletion before it ends, so the
// charge is a few cents at most. That option needs Avi's yes first.
//
// Run it only from the laptop, only against the sandbox account, with
// AWS_PROFILE=qg-sandbox. It has never been run against AWS.
//
// Three steps:
//
//	stage1check prepare  -dir DIR -issuer https://HOST/PATH
//	    makes a test key in DIR and the two small files to publish at the
//	    issuer address. Test key only; no account number is in either file.
//	(publish DIR/publish/ at the issuer address, on a free static host)
//	stage1check run      -dir DIR
//	    checks the files are reachable, creates the test resources, runs
//	    every check, prints PASS or FAIL for each, and cleans up.
//	(remove the published files, and delete DIR)
//
// "stage1check policies -dir DIR" prints the generated role policies
// without touching AWS.
//
// "stage1check orgrule" checks the organisation-wide rule (setup step 3)
// in a member account: it attaches the rule to that account only, checks
// that an administrator there and a role named like the gate's are
// refused every gated action while the gate's role is not, and removes
// everything. Free: roles, an empty vault, a plan that selects nothing and
// the rule itself; the key and recovery point it names do not exist. It
// needs no published key. It runs from the organisation's head account and
// reaches the member account only through the role AWS made there for the
// organisation. Environment: QG_STAGE1_ACCOUNT_ID (the head account) and
// QG_STAGE1_MEMBER_ACCOUNT_ID, both read at run time, never written down.
// With -with-paid-key it also makes one encryption key in the member
// account so the two key actions can be checked under the rule; AWS bills
// it by the hour (about US$0.002 for a run) until the run schedules its
// deletion. That option needs Avi's yes.
//
// Environment for run and policies: QG_STAGE1_ACCOUNT_ID (the sandbox
// account; read from the environment so that it is never written down),
// QG_STAGE1_REGION (default us-east-1), QG_STAGE1_OTHER_REGION (default
// us-west-2).
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

const (
	keyID    = "stage1-test-key"
	audience = "quorum-gate-stage1"
	subject  = "quorum-gate-stage1-checker"
)

// awsCLI runs the AWS command line tool. Arguments are passed as a list,
// never through a shell. A session's credentials are given to the one
// child process through its environment and are not stored.
type awsCLI struct{}

func (awsCLI) Run(ctx context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	cmd := exec.CommandContext(ctx, "aws", append(args, "--output", "json", "--no-cli-pager")...)
	if creds != nil {
		var env []string
		for _, e := range os.Environ() {
			// The session must act as itself, not as the operator.
			if strings.HasPrefix(e, "AWS_PROFILE=") || strings.HasPrefix(e, "AWS_DEFAULT_PROFILE=") ||
				strings.HasPrefix(e, "AWS_ACCESS_KEY_ID=") || strings.HasPrefix(e, "AWS_SECRET_ACCESS_KEY=") || strings.HasPrefix(e, "AWS_SESSION_TOKEN=") {
				continue
			}
			env = append(env, e)
		}
		cmd.Env = append(env, "AWS_ACCESS_KEY_ID="+creds.KeyID, "AWS_SECRET_ACCESS_KEY="+creds.Secret, "AWS_SESSION_TOKEN="+creds.Token)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, stderr.String(), err
}

// insideRepository reports whether dir is in a git work tree. The test key
// must never be written where it could be committed.
func insideRepository(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	for d := abs; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return true
		}
		if d == filepath.Dir(d) {
			return false
		}
	}
}

func prepare(dir, issuer string) error {
	if dir == "" || issuer == "" {
		return errors.New("-dir and -issuer are required")
	}
	if insideRepository(dir) {
		return errors.New("-dir must be outside any git repository, so the test key cannot be committed")
	}
	discovery, err := rolepin.Discovery(issuer)
	if err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	set, err := rolepin.PublicKeySet(&key.PublicKey, keyID)
	if err != nil {
		return err
	}
	pub := filepath.Join(dir, "publish")
	if err := os.MkdirAll(filepath.Join(pub, ".well-known"), 0o700); err != nil {
		return err
	}
	files := []struct {
		path string
		data []byte
		mode os.FileMode
	}{
		{filepath.Join(dir, "test-private-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600},
		{filepath.Join(dir, "issuer.txt"), []byte(issuer + "\n"), 0o600},
		{filepath.Join(pub, ".well-known", "openid-configuration"), discovery, 0o644},
		{filepath.Join(pub, "jwks.json"), set, 0o644},
	}
	for _, f := range files {
		// O_EXCL: never overwrite a key from an earlier run.
		fh, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			return err
		}
		if _, err := fh.Write(f.data); err != nil {
			fh.Close()
			return err
		}
		if err := fh.Close(); err != nil {
			return err
		}
	}
	fmt.Printf("Test key made. Publish these two files so that they are served at:\n  %s/.well-known/openid-configuration\n  %s/jwks.json\nThey are in %s\nThey hold a test public key only. Remove them from the host after the run.\n", issuer, issuer, pub)
	return nil
}

func load(dir string) (issuer string, key *ecdsa.PrivateKey, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "issuer.txt"))
	if err != nil {
		return "", nil, err
	}
	issuer = strings.TrimSpace(string(b))
	b, err = os.ReadFile(filepath.Join(dir, "test-private-key.pem"))
	if err != nil {
		return "", nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return "", nil, errors.New("test key unreadable")
	}
	key, err = x509.ParseECPrivateKey(block.Bytes)
	return issuer, key, err
}

func envOr(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}

// published checks that the host serves exactly the files prepare made.
func published(dir, issuer string) error {
	c := &http.Client{Timeout: 20 * time.Second}
	for remote, local := range map[string]string{
		issuer + "/.well-known/openid-configuration": filepath.Join(dir, "publish", ".well-known", "openid-configuration"),
		issuer + "/jwks.json":                        filepath.Join(dir, "publish", "jwks.json"),
	} {
		want, err := os.ReadFile(local)
		if err != nil {
			return err
		}
		resp, err := c.Get(remote)
		if err != nil {
			return fmt.Errorf("%s is not reachable: %w", remote, err)
		}
		got, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			return fmt.Errorf("%s answered with status %d", remote, resp.StatusCode)
		}
		var a, b any
		if json.Unmarshal(want, &a) != nil || json.Unmarshal(got, &b) != nil || !bytes.Equal(mustJSON(a), mustJSON(b)) {
			return fmt.Errorf("%s does not serve the file from this directory", remote)
		}
	}
	return nil
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func run(args []string) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("usage: stage1check prepare|policies|run|orgrule [flags]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "working directory, outside any git repository")
	issuer := fs.String("issuer", "", "https address where the test key will be published (prepare only)")
	rp := fs.Bool("with-recovery-point", false, "also delete a real recovery point through a pinned session; backs up an empty file system twice (a fraction of a cent); needs Avi's yes")
	paid := fs.Bool("with-paid-key", false, "also run the encryption key checks; AWS bills the two keys they create (a few cents); needs Avi's yes")
	asJSON := fs.Bool("json", false, "print results as JSON")
	if err := fs.Parse(args[1:]); err != nil {
		return 1, err
	}
	switch args[0] {
	case "prepare":
		return 0, prepare(*dir, *issuer)
	case "orgrule":
		return orgRule(*asJSON, *paid)
	case "policies", "run":
	default:
		return 1, errors.New("usage: stage1check prepare|policies|run|orgrule [flags]")
	}
	iss, key, err := load(*dir)
	if err != nil {
		return 1, fmt.Errorf("run \"stage1check prepare\" first: %w", err)
	}
	account := os.Getenv("QG_STAGE1_ACCOUNT_ID")
	if account == "" {
		return 1, errors.New("QG_STAGE1_ACCOUNT_ID must be set to the sandbox account")
	}
	if args[0] == "policies" {
		rp := rolepin.Config{AccountID: account, Issuer: iss, Audience: audience, Subject: subject, RoleName: "qg-stage1-role"}
		trust, err := rolepin.TrustPolicy(rp)
		if err != nil {
			return 1, err
		}
		perm, _ := rolepin.PermissionPolicy(rp)
		fmt.Printf("Trust policy:\n%s\n\nPermission policy:\n%s\n", trust, perm)
		return 0, nil
	}
	if err := published(*dir, iss); err != nil {
		return 1, fmt.Errorf("the test key is not published yet; nothing was created in AWS: %w", err)
	}
	wrong, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return 1, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	results, err := stage1.Run(ctx, stage1.Config{
		AWS: awsCLI{}, AccountID: account,
		Region: envOr("QG_STAGE1_REGION", "us-east-1"), OtherRegion: envOr("QG_STAGE1_OTHER_REGION", "us-west-2"),
		Issuer: iss, Audience: audience, Subject: subject,
		Key: key, KeyID: keyID, WrongKey: wrong, WithPaidKey: *paid, WithRecoveryPoint: *rp,
		Log: func(s string) {
			if !*asJSON {
				fmt.Println(s)
			}
		},
	})
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(results)
	} else {
		for _, r := range results {
			if r.Detail != "" {
				fmt.Printf("%-4s %s\n       %s\n", r.Status, r.Name, r.Detail)
			}
		}
	}
	if err != nil {
		return 1, err
	}
	pass, fail, skip, info := stage1.Summary(results)
	fmt.Fprintf(os.Stderr, "\n%d passed, %d failed, %d skipped, %d for information.\nNow remove the two published files from the host and delete %s.\n", pass, fail, skip, info, *dir)
	if fail > 0 {
		return 2, nil
	}
	return 0, nil
}

func printResults(results []stage1.Result, asJSON bool) (fail int) {
	if asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(results)
	} else {
		for _, r := range results {
			if r.Detail != "" {
				fmt.Printf("%-4s %s\n       %s\n", r.Status, r.Name, r.Detail)
			}
		}
	}
	pass, fail, skip, info := stage1.Summary(results)
	fmt.Fprintf(os.Stderr, "\n%d passed, %d failed, %d skipped, %d for information.\n", pass, fail, skip, info)
	return fail
}

func orgRule(asJSON, paid bool) (int, error) {
	head, member := os.Getenv("QG_STAGE1_ACCOUNT_ID"), os.Getenv("QG_STAGE1_MEMBER_ACCOUNT_ID")
	if head == "" || member == "" {
		return 1, errors.New("QG_STAGE1_ACCOUNT_ID and QG_STAGE1_MEMBER_ACCOUNT_ID must be set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	results, err := stage1.RunOrgRule(ctx, stage1.OrgConfig{
		AWS: awsCLI{}, ManagementAccountID: head, MemberAccountID: member,
		Region:      envOr("QG_STAGE1_REGION", "us-east-1"),
		WithPaidKey: paid,
		Log: func(s string) {
			if !asJSON {
				fmt.Println(s)
			}
		},
	})
	fail := printResults(results, asJSON)
	if err != nil {
		return 1, err
	}
	if fail > 0 {
		return 2, nil
	}
	return 0, nil
}

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "stage1check: %v\n", err)
	}
	os.Exit(code)
}
