// Command stage3check is the kit for stage 3 of the demonstration plan:
// the live check of the checker's key policy (open question 18) and the
// live enclave test (open question 14).
//
// IT SPENDS MONEY. Do not run any command here without Avi's yes for that
// run, with the cost below confirmed against AWS's price pages first. The
// prices are from memory, for us-east-1, and are NOT confirmed.
//
//	stage3check key
//	    One encryption key for a few minutes: under one US cent. The key
//	    is billed about one US dollar a month, by the hour, until its
//	    deletion is scheduled, which the command does before it ends.
//
//	stage3check enclave up / token / down
//	    About 9 US cents an hour while it is up: one m6g.large server
//	    (about 7.7 cents), its 30 GB disk, a public address, one encryption
//	    key and a small private bucket. A session of three hours is about
//	    30 cents. The server shuts itself down and is terminated six hours
//	    after it starts even if "down" is never run, which caps the server
//	    at about 55 cents; the key (a dollar a month) and the bucket
//	    (fractions of a cent) are stopped only by "down".
//
// Run it only from the laptop, only against the sandbox account, with
// AWS_PROFILE=qg-sandbox. IT HAS NEVER BEEN RUN AGAINST AWS. The AWS
// commands, the server's package names and the flags of AWS's enclave tool
// are from memory; expect to fix details in the first session.
//
// The enclave test, in order:
//
//	stage3check enclave up -dir DIR -issuer https://HOST/PATH
//	    DIR must be outside any git repository. Builds the test program,
//	    rents the server, builds two enclave images on it (this takes most
//	    of an hour), creates the locked key for the first image's
//	    measurement, and checks: the measured image gets the key, a
//	    different image does not, debug mode does not, and every closed
//	    route of the key policy is refused. Writes DIR/publish/.
//	(publish DIR/publish/ at the issuer address, on a free static host:
//	 a public key and nothing else; no account number is in it)
//	stage3check enclave token -dir DIR
//	    checks that AWS accepts a token signed inside the enclave.
//	stage3check enclave down -dir DIR
//	    terminates the server, schedules the key's deletion and removes
//	    everything else. Run it the same day, always, and again if it
//	    reports anything left behind.
//	(remove the published files)
//
// Environment: QG_STAGE3_ACCOUNT_ID (the sandbox account; read from the
// environment so that it is never written down), QG_STAGE3_REGION (default
// us-east-1).
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
	"github.com/aviavia/quorum-gate-prototype/internal/stage3"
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

func env() (*stage3.Env, error) {
	account := os.Getenv("QG_STAGE3_ACCOUNT_ID")
	if account == "" {
		return nil, errors.New("QG_STAGE3_ACCOUNT_ID must be set to the sandbox account")
	}
	region := os.Getenv("QG_STAGE3_REGION")
	if region == "" {
		region = "us-east-1"
	}
	return &stage3.Env{AWS: awsCLI{}, AccountID: account, Region: region, Log: func(s string) { fmt.Println(s) }}, nil
}

// report prints the tally and returns the exit status: 0 all passed, 2 a
// check failed or something was left behind.
func report(e *stage3.Env) int {
	pass, fail, _, info := stage1.Summary(e.Results())
	fmt.Printf("\n%d passed, %d failed, %d for information\n", pass, fail, info)
	if fail > 0 {
		return 2
	}
	return 0
}

func run(args []string) (int, error) {
	ctx := context.Background()
	if len(args) >= 1 && args[0] == "key" {
		yes := flag.NewFlagSet("key", flag.ContinueOnError)
		ok := yes.Bool("i-have-avis-yes-for-this-cost", false, "required: this creates a billed key")
		if err := yes.Parse(args[1:]); err != nil {
			return 1, err
		}
		if !*ok {
			return 1, errors.New("this creates a billed encryption key; pass -i-have-avis-yes-for-this-cost once Avi has approved it")
		}
		e, err := env()
		if err != nil {
			return 1, err
		}
		_, err = stage3.RunKeyCheck(ctx, e)
		code := report(e)
		if err != nil {
			return 1, err
		}
		return code, nil
	}
	if len(args) >= 2 && args[0] == "enclave" {
		fs := flag.NewFlagSet("enclave", flag.ContinueOnError)
		dir := fs.String("dir", "", "working directory, outside any git repository")
		issuer := fs.String("issuer", "", "public address where the enclave's public key will be published")
		ok := fs.Bool("i-have-avis-yes-for-this-cost", false, "required for up: this rents a server and creates a billed key")
		if err := fs.Parse(args[2:]); err != nil {
			return 1, err
		}
		if *dir == "" || insideRepository(*dir) {
			return 1, errors.New("-dir is required and must be outside any git repository")
		}
		if err := os.MkdirAll(*dir, 0o700); err != nil {
			return 1, err
		}
		st, err := stage3.LoadState(*dir)
		if err != nil {
			return 1, err
		}
		e, err := env()
		if err != nil {
			return 1, err
		}
		switch args[1] {
		case "up":
			if !*ok {
				return 1, errors.New("this rents a server and creates a billed key; pass -i-have-avis-yes-for-this-cost once Avi has approved it")
			}
			if *issuer == "" {
				return 1, errors.New("-issuer is required")
			}
			binary := filepath.Join(*dir, "stage3enclave")
			build := exec.Command("go", "build", "-trimpath", "-o", binary, "./cmd/stage3enclave")
			build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
			if out, err := build.CombinedOutput(); err != nil {
				return 1, fmt.Errorf("building the test program (run this from the repository root): %s", out)
			}
			st.Issuer = *issuer
			err = stage3.Up(ctx, e, st, binary)
			code := report(e)
			if err != nil {
				return 1, fmt.Errorf("%w\nTHE SERVER AND KEY MAY EXIST AND BE BILLED. Run: stage3check enclave down -dir %s", err, *dir)
			}
			fmt.Printf("\nPublish %s at %s, then run: stage3check enclave token -dir %s\nWhen done, always run: stage3check enclave down -dir %s\n",
				filepath.Join(*dir, "publish"), *issuer, *dir, *dir)
			return code, nil
		case "token":
			err = stage3.Token(ctx, e, st)
			code := report(e)
			if err != nil {
				return 1, err
			}
			return code, nil
		case "down":
			err = stage3.Down(ctx, e, st)
			code := report(e)
			if err != nil {
				return 1, err
			}
			if code == 0 {
				fmt.Println("Everything this run created is removed or scheduled for deletion. Remove the published files too.")
			}
			return code, nil
		}
	}
	return 1, errors.New("usage: stage3check key | stage3check enclave up|token|down -dir DIR [-issuer URL]")
}

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "stage3check:", err)
	}
	os.Exit(code)
}
