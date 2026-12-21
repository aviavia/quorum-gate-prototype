// Command factcheck is a live kit for five points about AWS that the
// documentation does not settle and that the fact readers rest on
// (the facts shown to the verifiers). PREPARED, NEVER RUN. Running it
// needs the laptop and Avi.
//
// COST: nearly nothing, but not nothing. Without -with-paid-key it makes an
// empty file system and two tiny backups of it for a few minutes: a small
// fraction of a US cent. With -with-paid-key it also makes one encryption
// key for a few minutes, about a fifth of a cent, and that needs Avi's yes
// like any billed key. It removes everything it makes before it ends.
//
// What it checks:
//
//  1. whether a backup started on demand names a backup plan (the readers
//     count only plan-made copies);
//  2. whether the per-resource listing of recovery points covers every vault;
//  3. whether a vault's own count of its recovery points is exact;
//  4. with -with-paid-key: that AWS honours the key-usage condition in a
//     role's policy, and that a key's last use can be read;
//  5. what AWS's read calls answer for a target that does not exist.
//
// Run it signed in to the management account (AWS_PROFILE=qg-sandbox),
// with the gate's organisation-wide rules NOT attached. Environment, as
// for qgsetup: QG_SETUP_HEAD_ACCOUNT_ID, QG_SETUP_MEMBER_ACCOUNT_ID,
// QG_SETUP_REGION (default us-east-1), QG_SETUP_ACCESS_ROLE.
//
//	factcheck run [-with-paid-key]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/aviavia/quorum-gate-prototype/internal/awscli"
	"github.com/aviavia/quorum-gate-prototype/internal/factcheck"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func run(args []string) (int, error) {
	if len(args) == 0 || args[0] != "run" {
		return 1, errors.New("usage: factcheck run [-with-paid-key]")
	}
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	paid := fs.Bool("with-paid-key", false, "also check the key-usage condition; makes one billed key and needs Avi's yes")
	if err := fs.Parse(args[1:]); err != nil {
		return 1, err
	}
	c := factcheck.Config{AWS: awscli.CLI{}, HeadAccountID: os.Getenv("QG_SETUP_HEAD_ACCOUNT_ID"), MemberAccountID: os.Getenv("QG_SETUP_MEMBER_ACCOUNT_ID"),
		Region: env("QG_SETUP_REGION", "us-east-1"), AccessRole: env("QG_SETUP_ACCESS_ROLE", "OrganizationAccountAccessRole"),
		WithPaidKey: *paid, Log: func(s string) { fmt.Println(s) }}
	results, err := factcheck.Run(context.Background(), c)
	if err != nil {
		return 1, err
	}
	pass, fail, skip, info := stage1.Summary(results)
	fmt.Printf("\n%d passed, %d failed, %d skipped, %d for information\n", pass, fail, skip, info)
	if fail > 0 {
		return 2, nil
	}
	return 0, nil
}

func main() {
	code, err := run(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "factcheck:", err)
	}
	os.Exit(code)
}
