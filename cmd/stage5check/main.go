// Command stage5check is the kit for the stage 5 live run
// (the demonstration plan): it shows the plan's five points in the
// member account with the real gate, checker, connector and verifiers.
//
// IT SPENDS MONEY AND CALLS REAL AI MODELS. Do not run it without Avi's
// yes for that session, with the cost confirmed first. Prices are from
// memory, for us-east-1:
//
//   - about 9 US cents an hour while the server is up (one m6g.large, its
//     disk, a public address). The server terminates itself six hours
//     after it starts, whatever else happens.
//   - the checker's key ("qgsetup key create"): a dollar a month, by the
//     hour, until "qgsetup key retire". A fraction of a cent for a session.
//   - about a dozen model calls across three vendors: well under a cent
//     each.
//
// Expected under 30 US cents for a session. Limit: US$1 unless Avi says
// otherwise. IT HAS NEVER BEEN RUN; expect to fix details in the first
// session.
//
// The whole session, from the repository root, signed in to the
// management account, with the QG_SETUP_ variables set (see cmd/qgsetup)
// and QG_SETUP_DEMO_SERVER=1:
//
//	(publish the issuer's two files first: AWS reads them when "apply"
//	 registers the issuer; any key list will do until "start")
//	stage5check prepare -dir DIR -i-have-avis-yes-for-this-cost
//	    THE DAY BEFORE. Makes an empty file system and a backup plan that
//	    backs it up every hour. The fixed rules and the verifiers count
//	    only copies a plan made more than a day ago, so a run cannot use
//	    backups made minutes before it. Leaving this overnight costs well
//	    under a hundredth of a US cent: no server and no key exist yet.
//	(32 hours later, or more)
//	qgsetup apply
//	stage5check up -dir DIR -vendors anthropic,openai,groq
//	    prints the checker image's measurement
//	qgsetup key create -image-sha384 MEASUREMENT -i-have-avis-yes-for-this-cost
//	stage5check start -dir DIR -key-id KEY
//	(publish DIR/publish/ at the issuer address, on a free static host)
//	stage5check points -dir DIR
//	    prints PASS or FAIL for each of the five points
//	stage5check down -dir DIR
//	qgsetup destroy -key-id KEY     (retires the key; "key retire" alone is
//	                                 refused while the setup's rules hold)
//	stage5check sweep -dir DIR
//	(remove the published files)
//
// Always run the last three, the same day, even after a failure.
//
// A TEST OF THE TOKEN PATH, WITH STAND-IN APPROVERS ("Stage 5 second live
// run approved"). It calls no AI model and shows nothing about the AI. It
// shows what happens after an approval: the checker, the token, and what
// AWS then allows. Build this command with the tag, and pass -standin:
//
//	go build -tags qg_standin_run -o DIR/stage5check ./cmd/stage5check
//	qgsetup apply
//	DIR/stage5check up -dir DIR -standin -i-have-avis-yes-for-this-cost
//	qgsetup key create ... ; DIR/stage5check start ... ; (publish)
//	DIR/stage5check points -dir DIR
//	    one recovery point approved, deleted and seen gone; a key deletion
//	    scheduled through the gate with the 30-day wait; the taken-over
//	    gate; the report's first lines
//	DIR/stage5check down ... ; qgsetup destroy -key-id KEY ; DIR/stage5check sweep ...
//
// It prints the running total before each step that spends. Expected 5 to
// 10 US cents; limit US$1. The stand-in approver cannot be part of the
// product: it is a separate program that exists only in a build with that
// tag, and the product's gate, checker and verifier refuse its ids
// (package verdict, standin.go).
//
// Model keys are read from the environment, one per vendor named in
// -vendors: QG_STAGE5_KEY_ANTHROPIC, QG_STAGE5_KEY_OPENAI,
// QG_STAGE5_KEY_GROQ (Alibaba's Qwen, served by Groq), QG_STAGE5_KEY_MISTRAL,
// QG_STAGE5_KEY_GOOGLE. They go to AWS's parameter
// store, encrypted, for the server to read, and are deleted by "down".
//
// This layout, with three verifiers on one server, is for the
// demonstration only. In the product each verifier runs apart.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/awscli"
	"github.com/aviavia/quorum-gate-prototype/internal/setup"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
	"github.com/aviavia/quorum-gate-prototype/internal/stage5"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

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

func run(args []string) (int, error) {
	if len(args) == 0 {
		return 1, errors.New("say prepare, up, start, points, down or sweep")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	dir := fs.String("dir", "", "working directory, outside any git repository")
	vendors := fs.String("vendors", "", "three model vendors, comma separated, for up")
	standIn := fs.Bool("standin", false, "for up: a test of the token path with stand-in approvers; no AI model is called")
	keyID := fs.String("key-id", "", "the checker's key, for start")
	yes := fs.Bool("i-have-avis-yes-for-this-cost", false, "required for up")
	if err := fs.Parse(args[1:]); err != nil {
		return 1, err
	}
	if *dir == "" || insideRepository(*dir) {
		return 1, errors.New("-dir is required and must be outside any git repository")
	}
	if err := os.MkdirAll(*dir, 0o700); err != nil {
		return 1, err
	}
	cfg, err := setup.FromEnv(os.Getenv)
	if err != nil {
		return 1, err
	}
	st, err := stage5.LoadState(*dir)
	if err != nil {
		return 1, err
	}
	r := &stage5.Run{AWS: awscli.CLI{}, Cfg: cfg, State: st, Log: func(s string) { fmt.Println(s) }}
	ctx := context.Background()
	report := func() int {
		pass, fail, _, info := stage1.Summary(r.Results())
		fmt.Printf("\n%d passed, %d failed, %d for information\n", pass, fail, info)
		if fail > 0 {
			return 2
		}
		return 0
	}
	switch args[0] {
	case "up":
		if !*yes {
			return 1, errors.New("this rents a server and calls paid models; pass -i-have-avis-yes-for-this-cost once Avi has approved it")
		}
		vs := strings.Split(*vendors, ",")
		keys := map[string]string{}
		if *standIn {
			if *vendors != "" {
				return 1, errors.New("-standin takes no -vendors: no model is called")
			}
			if !verdict.StandInAllowed {
				return 1, errors.New("for a stand-in run, build this command with: go build -tags " + stage5.BuildTag + " ./cmd/stage5check")
			}
			vs = []string{stage5.StandInVendors}
			fmt.Println(stage5.Label + ". Stand-in approvers with fixed answers replace the three models.")
			fmt.Println("Running total before renting the server: US$0.00 of the US$1 limit. The server costs about 9 US cents an hour.")
		} else {
			for _, v := range vs {
				keys[v] = os.Getenv("QG_STAGE5_KEY_" + strings.ToUpper(v))
			}
		}
		files := map[string]string{"rules.cedar": "deploy/examples/rules.cedar", "Dockerfile": "deploy/checker/Dockerfile", "schema.sql": "internal/declog/schema.sql"}
		for _, b := range stage5.Binaries(*standIn) {
			out := filepath.Join(*dir, b)
			build := exec.Command("go", "build", "-trimpath", "-o", out, "./cmd/"+b)
			if *standIn {
				build = exec.Command("go", "build", "-trimpath", "-tags", stage5.BuildTag, "-o", out, "./cmd/"+b)
			}
			build.Env = append(os.Environ(), "GOOS=linux", "GOARCH=arm64", "CGO_ENABLED=0")
			if msg, err := build.CombinedOutput(); err != nil {
				return 1, fmt.Errorf("building %s (run this from the repository root): %s", b, msg)
			}
			files[b] = out
		}
		m, err := r.Up(ctx, files, vs, keys)
		code := report()
		if err != nil {
			return 1, fmt.Errorf("%w\nA SERVER MAY EXIST AND BE BILLED. Run: stage5check down -dir %s", err, *dir)
		}
		if *standIn {
			fmt.Printf("\nRunning total before creating the checker's key: about US$%.3f of the US$1 limit. The key costs a fraction of a cent for the session.\n", st.Spent(time.Now(), 0))
		}
		fmt.Printf("\nChecker image measurement:\n%s\nNext: qgsetup key create -image-sha384 %s -i-have-avis-yes-for-this-cost\n", m, m)
		return code, nil
	case "prepare":
		if !*yes {
			return 1, errors.New("this makes an empty file system and an hourly backup plan in the member account, which cost next to nothing but are not free; pass -i-have-avis-yes-for-this-cost once Avi has approved the session")
		}
		err := r.Prepare(ctx)
		code := report()
		if err != nil {
			return 1, err
		}
		fmt.Printf("\nLeave it for 32 hours: a run needs seven copies older than a day. Then: qgsetup apply, and stage5check up -dir %s ...\n", *dir)
		return code, nil
	case "start":
		if *keyID == "" {
			return 1, errors.New("-key-id is required")
		}
		err := r.Start(ctx, *keyID)
		code := report()
		if err != nil {
			return 1, err
		}
		fmt.Printf("\nPublish %s at %s, then run: stage5check points -dir %s\n", filepath.Join(*dir, "publish"), cfg.Issuer, *dir)
		return code, nil
	case "points":
		var err error
		if st.Vendors == stage5.StandInVendors {
			err = r.PointsStandIn(ctx)
		} else {
			err = r.Points(ctx)
		}
		code := report()
		if err != nil {
			return 1, err
		}
		return code, nil
	case "down":
		err := r.Down(ctx)
		code := report()
		if err != nil {
			return 1, err
		}
		return code, nil
	case "sweep":
		err := r.Sweep(ctx)
		code := report()
		if err != nil {
			return 1, err
		}
		return code, nil
	}
	return 1, fmt.Errorf("unknown command %q", args[0])
}

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "stage5check:", err)
	}
	os.Exit(code)
}
