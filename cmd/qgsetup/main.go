// Command qgsetup prepares one member account for the gate, and removes
// that preparation again (the one-time setup at the customer).
//
// COST. "apply" and "destroy" create and remove only things AWS does not
// charge for: roles, policies, a token-issuer registration,
// organisation-wide rules, alarm rules and two alarm topics. "key create"
// is the one billed step: an encryption key at about one US dollar a
// month, by the hour, until "key retire" is run. It refuses to run without
// a flag saying Avi approved the cost.
//
// Run it only from the laptop, signed in to the sandbox organisation's
// management account (AWS_PROFILE=qg-sandbox). IT HAS NOT BEEN RUN AGAINST
// AWS as a whole; its pieces were proven by the stage 1 and stage 3 kits.
//
//	qgsetup plan        what would be created, and the three rules' sizes
//	qgsetup documents   every generated policy, to read before applying
//	qgsetup apply       create everything; the organisation-wide rules last
//	qgsetup destroy -key-id ID | -no-key
//	                    remove everything apply created; safe to repeat.
//	                    It retires the checker's key between detaching the
//	                    rules and deleting the roles, the only window in
//	                    which that is possible
//	qgsetup publish -public-key FILE -dir DIR
//	                    write the two files for the published key address
//	qgsetup key create -image-sha384 HEX -i-have-avis-yes-for-this-cost
//	qgsetup key retire -key-id ID   (only with no setup applied)
//
// After "apply", nobody in the member account can change the gate's roles,
// its token-issuer registration or its alarms, this program included.
// "destroy" works because it detaches the rules first, from the management
// account, which raises an alarm there by design.
//
// Environment (never written to the repository):
//
//	QG_SETUP_HEAD_ACCOUNT_ID, QG_SETUP_MEMBER_ACCOUNT_ID
//	QG_SETUP_ISSUER        https address where the checker's key is published
//	QG_SETUP_REGION        default us-east-1
//	QG_SETUP_ACCESS_ROLE   default OrganizationAccountAccessRole
//	QG_SETUP_GATE_ROLE     default qg-gate; must match the checker's image
//	QG_SETUP_SERVER_ROLE   default qg-server
//	QG_SETUP_DELETION_ROLE default qg-key-retire
//	QG_SETUP_AUDIENCE      default quorum-gate
//	QG_SETUP_SUBJECT       default quorum-gate-checker
//	QG_SETUP_DAILY_DELETIONS default 100: more recovery points than this
//	                       deleted in 24 hours raises an alarm; nothing is
//	                       refused on it
//	QG_SETUP_DEMO_SERVER   1 for the stage 5 live run only: the server's
//	                       role can also be managed through Systems Manager
//	                       and read the run's own bucket and parameters
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/aviavia/quorum-gate-prototype/internal/awscli"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/setup"
	"github.com/aviavia/quorum-gate-prototype/internal/stage3"
)

func config() (setup.Config, error) { return setup.FromEnv(os.Getenv) }

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("say what to do: plan, documents, apply, destroy, publish, key create or key retire")
	}
	ctx := context.Background()
	c, err := config()
	if err != nil {
		return err
	}
	r := &setup.Runner{AWS: awscli.CLI{}, Cfg: c, Log: func(s string) { fmt.Println(s) }}
	switch args[0] {
	case "plan":
		steps, err := setup.Steps(c)
		if err != nil {
			return err
		}
		rules, err := setup.Rules(c)
		if err != nil {
			return err
		}
		fmt.Println("Would create, in this order. None of it is charged for.")
		for i, s := range steps {
			where := "member account"
			if s.Head {
				where = "management account"
			}
			fmt.Printf("%2d. %s (%s, %d calls)\n", i+1, s.Name, where, len(s.Do))
		}
		fmt.Println("Then, last, three organisation-wide rules attached to the member account:")
		for _, name := range []string{setup.RuleNeighbours, setup.RuleGated, setup.RuleOwnSetup} {
			fmt.Printf("    %s (%d of %d bytes)\n", name, len(rules[name]), setup.MaxRuleBytes)
		}
		fmt.Println("Not included: the checker's key (billed; \"key create\") and where the public key is hosted.")
		return nil
	case "documents":
		rules, err := setup.Rules(c)
		if err != nil {
			return err
		}
		pin := rolepin.Config{AccountID: c.MemberAccountID, Issuer: c.Issuer, Audience: c.Audience, Subject: c.Subject, RoleName: c.GateRole}
		trust, _ := rolepin.TrustPolicy(pin)
		perm, _ := rolepin.PermissionPolicy(pin)
		server, _ := setup.ServerPolicy(c)
		docs := map[string][]byte{"privileged role, trust": trust, "privileged role, permissions": perm, "server role, permissions": server, "a verifier's own role, permissions": setup.VerifierPolicy(),
			"server role, trust": setup.ServerTrust(), "deletion role, trust": setup.DeletionTrust(c)}
		for name, b := range rules {
			docs["organisation-wide rule "+name] = b
		}
		alarms, _ := setup.Alarms(c)
		for _, a := range alarms {
			docs["alarm "+a.Name+": "+a.Why] = a.Pattern
		}
		var names []string
		for n := range docs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			fmt.Printf("== %s\n%s\n\n", n, docs[n])
		}
		return nil
	case "apply":
		if err := r.Apply(ctx); err != nil {
			return err
		}
		fmt.Println("Setup complete. The gate's own setup can no longer be changed from inside the member account.")
		return nil
	case "destroy":
		fs := flag.NewFlagSet("destroy", flag.ContinueOnError)
		keyID := fs.String("key-id", "", "the checker's key, retired after the rules are detached and before the roles are deleted")
		noKey := fs.Bool("no-key", false, "say there is no checker's key")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if (*keyID == "") == !*noKey {
			// The key's policy names only the deletion role, which this
			// removes: a key left behind could never be retired.
			return errors.New("say -key-id ID to retire the checker's key on the way, or -no-key if none was created")
		}
		left, err := r.Destroy(ctx, *keyID)
		if err != nil {
			return err
		}
		for _, l := range left {
			fmt.Println("LEFT BEHIND:", l)
		}
		if len(left) > 0 {
			return errors.New("not everything was removed; fix the cause and run destroy again")
		}
		fmt.Println("Everything apply creates is removed, and the checker's key, if named, is scheduled for deletion.")
		return nil
	case "publish":
		fs := flag.NewFlagSet("publish", flag.ContinueOnError)
		pubFile := fs.String("public-key", "", "file holding the signing key's public half, as the key service returned it (base64)")
		dir := fs.String("dir", "", "where to write the two files")
		kid := fs.String("token-key-id", "", "the key's name; must match the checker's image")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *pubFile == "" || *dir == "" || *kid == "" {
			return errors.New("-public-key, -dir and -token-key-id are required")
		}
		b, err := os.ReadFile(*pubFile)
		if err != nil {
			return err
		}
		pub, err := stage3.ParsePublicKey(string(b))
		if err != nil {
			return err
		}
		set, err := rolepin.PublicKeySet(pub, *kid)
		if err != nil {
			return err
		}
		disc, err := rolepin.Discovery(c.Issuer)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Join(*dir, ".well-known"), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, ".well-known", "openid-configuration"), disc, 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*dir, "jwks.json"), set, 0o644); err != nil {
			return err
		}
		fmt.Printf("Wrote two files under %s. Publish them at %s. They hold a public key and no account number.\n", *dir, c.Issuer)
		return nil
	case "key":
		fs := flag.NewFlagSet("key", flag.ContinueOnError)
		image := fs.String("image-sha384", "", "the checker image's measurement (PCR0)")
		keyID := fs.String("key-id", "", "the key to retire")
		yes := fs.Bool("i-have-avis-yes-for-this-cost", false, "required for create")
		if len(args) < 2 {
			return errors.New("say key create or key retire")
		}
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		switch args[1] {
		case "create":
			if !*yes {
				return errors.New("this creates a billed key; pass -i-have-avis-yes-for-this-cost once Avi has approved it")
			}
			id, err := r.CreateKey(ctx, *image)
			if err != nil {
				return err
			}
			fmt.Printf("Key %s created and BILLED until retired. Retire it with the setup: qgsetup destroy -key-id %s\n", id, id)
			return nil
		case "retire":
			if *keyID == "" {
				return errors.New("-key-id is required")
			}
			if err := r.RetireKey(ctx, *keyID); err != nil {
				return err
			}
			fmt.Printf("Key %s is scheduled for deletion in %d days and no longer billed.\n", *keyID, setup.PendingDays)
			return nil
		}
	}
	return fmt.Errorf("unknown command %q", args[0])
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "qgsetup:", err)
		os.Exit(1)
	}
}
