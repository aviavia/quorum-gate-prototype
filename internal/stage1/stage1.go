// Package stage1 runs the free live checks of the question 26 design
// (open question 28) against a sandbox AWS account and reports pass or fail
// for each.
//
// It creates only resources that carry no charge: a token-issuer
// registration, roles, empty backup vaults and backup plans whose
// selections match nothing. It deletes all of them before it returns.
// The checks that need an encryption key are off unless asked for, because
// a key is billed.
//
// It talks to AWS only through the AWS command line tool, with whatever
// sign-in the environment provides. It writes no account number, token or
// credential to disk.
package stage1

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

// Creds is one temporary session. It lives in memory only.
type Creds struct{ KeyID, Secret, Token string }

// AWS runs one AWS command line call. With creds it acts as that session;
// with nil it acts as the operator. errText is AWS's error message when the
// call failed.
type AWS interface {
	Run(ctx context.Context, creds *Creds, args ...string) (out []byte, errText string, err error)
}

// Status of one check.
const (
	Pass = "PASS"
	Fail = "FAIL"
	Skip = "SKIP"
	Info = "INFO"
)

// Result is the outcome of one check.
type Result struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// Config is what a run needs.
type Config struct {
	AWS AWS
	// AccountID is the sandbox account the operator means to test in. The
	// run stops unless the sign-in in use belongs to it.
	AccountID string
	Region    string
	// OtherRegion is any second region, for the check that a session cannot
	// act outside its region.
	OtherRegion string
	// Issuer is the public address where the test key is published.
	Issuer   string
	Audience string
	Subject  string
	// Key is the test signing key; KeyID is its name in the published file.
	Key   *ecdsa.PrivateKey
	KeyID string
	// WrongKey signs the token that must be refused.
	WrongKey *ecdsa.PrivateKey
	// WithPaidKey switches on the encryption key checks, which create one
	// key that is billed until it is scheduled for deletion.
	WithPaidKey bool
	// WithRecoveryPoint switches on the recovery point check, which backs
	// up an empty file system twice. The stored backups are a few
	// kilobytes: a fraction of a cent, deleted before the run ends.
	WithRecoveryPoint bool
	// Settle is how long to wait for AWS to spread a new role or policy.
	// Zero means 15 seconds.
	Settle time.Duration
	Now    func() time.Time
	Sleep  func(time.Duration)
	Log    func(string)
}

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
)

type run struct {
	Config
	ctx     context.Context
	rp      rolepin.Config
	suffix  string
	results []Result
	undo    []func() // run in reverse order
	fx      fixtures
	seq     int
}

func denied(errText string) bool {
	for _, s := range []string{"AccessDenied", "not authorized", "UnauthorizedOperation"} {
		if strings.Contains(errText, s) {
			return true
		}
	}
	return false
}

func brief(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func (r *run) add(name, status, detail string) {
	r.results = append(r.results, Result{name, status, detail})
	if r.Log != nil {
		r.Log(fmt.Sprintf("%-4s %s", status, name))
	}
}

// expect records PASS when ok, FAIL otherwise.
func (r *run) expect(name string, ok bool, detail string) {
	if ok {
		r.add(name, Pass, "")
	} else {
		r.add(name, Fail, detail)
	}
}

// op runs a call as the operator and fails the run on error.
func (r *run) op(args ...string) ([]byte, error) {
	out, errText, err := r.AWS.Run(r.ctx, nil, args...)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s: %s", args[0], args[1], brief(errText))
	}
	return out, nil
}

// cleanup registers a call that removes something this run created.
func (r *run) cleanup(what string, args ...string) {
	r.undo = append(r.undo, func() {
		// A fresh context: cleaning up must still happen after a timeout.
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		if _, errText, err := r.AWS.Run(ctx, nil, args...); err != nil && !strings.Contains(errText, "NoSuchEntity") && !strings.Contains(errText, "ResourceNotFound") && !strings.Contains(errText, "Cannot find Backup plan") && !strings.Contains(errText, "pending deletion") {
			r.add("Clean up: "+what, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
		}
	})
}

// cleanupVault removes a test vault. AWS Backup answers AccessDenied, not
// "not found", for a vault that does not exist (seen in the live run of
// 2026-12-19, as an administrator), so a failed delete counts as left
// behind only if the vault is still listed.
func (r *run) cleanupVault(region, name string) {
	r.undo = append(r.undo, func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, errText, err := r.AWS.Run(ctx, nil, "backup", "delete-backup-vault", "--region", region, "--backup-vault-name", name)
		if err == nil {
			return
		}
		if listed, known := r.vaultListed(ctx, region, name); known && !listed {
			return
		}
		r.add("Clean up: test vault "+name+" in "+region, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
	})
}

// vaultListed asks, as the operator, whether a vault exists. known is false
// when the answer could not be read.
func (r *run) vaultListed(ctx context.Context, region, name string) (listed, known bool) {
	out, _, err := r.AWS.Run(ctx, nil, "backup", "list-backup-vaults", "--region", region)
	var v struct {
		BackupVaultList []struct{ BackupVaultName string }
	}
	if err != nil || json.Unmarshal(out, &v) != nil {
		return false, false
	}
	for _, b := range v.BackupVaultList {
		if b.BackupVaultName == name {
			return true, true
		}
	}
	return false, true
}

// mustRefuseVaultDeletion is mustRefuse for deleting a vault. AWS Backup
// says AccessDenied for a vault that does not exist, so the refusal counts
// only if the vault is there when the session tries.
func (r *run) mustRefuseVaultDeletion(name string, c *Creds, region, vault string) {
	if listed, _ := r.vaultListed(r.ctx, region, vault); !listed {
		r.add(name, Fail, "the target vault "+vault+" in "+region+" is not there, so a refusal would prove nothing")
		return
	}
	r.mustRefuse(name, c, "backup", "delete-backup-vault", "--region", region, "--backup-vault-name", vault)
}

func (r *run) newID() string {
	r.seq++
	return fmt.Sprintf("qg-stage1-%s-%02d", r.suffix, r.seq)
}

func (r *run) action(cat action.Category, op, arn string, params map[string]string) action.RawAction {
	if params == nil {
		params = map[string]string{}
	}
	return action.RawAction{
		ID: r.newID(), RequesterID: "stage1-check", RequesterType: action.Pipeline, Category: cat,
		Operation: op, AccountID: r.AccountID, Region: r.Region, ResourceARN: arn, Parameters: params,
		TicketRef: "STAGE1", RequestedAt: r.Now(),
	}
}

// mint builds and signs a token for the action. change, when not nil, alters
// the claims first, to make a token AWS ought to refuse.
func (r *run) mint(a action.RawAction, key *ecdsa.PrivateKey, change func(claims map[string]any)) (string, error) {
	claims, err := rolepin.Claims(r.rp, a, r.Now())
	if err != nil {
		return "", err
	}
	if change != nil {
		change(claims)
	}
	return rolepin.Sign(claims, key, r.KeyID)
}

type exchanged struct {
	Creds   *Creds
	Arn     string
	Expires time.Time
	ErrText string
}

// exchange asks AWS for a session on the role. The token is a one-minute
// test token for a sandbox role, so passing it as an argument is accepted
// here; the product never does this.
func (r *run) exchange(token, sessionName string, seconds int) exchanged {
	out, errText, err := r.AWS.Run(r.ctx, nil, "sts", "assume-role-with-web-identity",
		"--region", r.Region,
		"--role-arn", r.rp.RoleARN(),
		"--role-session-name", sessionName,
		"--duration-seconds", fmt.Sprint(seconds),
		"--web-identity-token", token)
	if err != nil {
		return exchanged{ErrText: brief(errText)}
	}
	var v struct {
		Credentials struct {
			AccessKeyId, SecretAccessKey, SessionToken string
			Expiration                                 time.Time
		}
		AssumedRoleUser struct{ Arn string }
	}
	if json.Unmarshal(out, &v) != nil || v.Credentials.AccessKeyId == "" {
		return exchanged{ErrText: "unreadable answer from the exchange"}
	}
	return exchanged{
		Creds:   &Creds{v.Credentials.AccessKeyId, v.Credentials.SecretAccessKey, v.Credentials.SessionToken},
		Arn:     v.AssumedRoleUser.Arn,
		Expires: v.Credentials.Expiration,
	}
}

// session mints a correct token for the action and exchanges it, retrying
// for a while because a new role takes time to become usable.
func (r *run) session(a action.RawAction) (exchanged, string, error) {
	var last exchanged
	for try := 0; try < 6; try++ {
		tok, err := r.mint(a, r.Key, nil)
		if err != nil {
			return last, "", err
		}
		last = r.exchange(tok, a.ID, 3600)
		if last.Creds != nil {
			return last, tok, nil
		}
		r.Sleep(5 * time.Second)
	}
	return last, "", errors.New("no session: " + last.ErrText)
}

// refusedExchange checks that AWS refuses a token.
func (r *run) refusedExchange(name string, a action.RawAction, key *ecdsa.PrivateKey, sessionName string, change func(map[string]any)) {
	tok, err := r.mint(a, key, change)
	if err != nil {
		r.add(name, Fail, "could not build the token: "+err.Error())
		return
	}
	ex := r.exchange(tok, sessionName, 3600)
	r.expect(name, ex.Creds == nil, "AWS gave a session")
}

// as runs one call with a session and says whether AWS allowed it, refused
// it for lack of permission, or failed some other way.
func (r *run) as(c *Creds, args ...string) (allowed, refused bool, errText string) {
	_, errText, err := r.AWS.Run(r.ctx, c, args...)
	if err == nil {
		return true, false, ""
	}
	return false, denied(errText), brief(errText)
}

func (r *run) mustRefuse(name string, c *Creds, args ...string) {
	allowed, refused, errText := r.as(c, args...)
	switch {
	case allowed:
		r.add(name, Fail, "AWS allowed it")
	case !refused:
		r.add(name, Fail, "failed, but not as a permission refusal: "+errText)
	default:
		r.add(name, Pass, "")
	}
}

func (r *run) mustAllow(name string, c *Creds, args ...string) {
	// Retried briefly: a new policy can take seconds to apply.
	var errText string
	for try := 0; try < 4; try++ {
		var allowed bool
		if allowed, _, errText = r.as(c, args...); allowed {
			r.add(name, Pass, "")
			return
		}
		r.Sleep(5 * time.Second)
	}
	r.add(name, Fail, errText)
}

// Run performs every check and returns one result per check. Whatever
// happens, it removes what it created; anything it could not remove is
// reported as a failed "Clean up" result.
func Run(ctx context.Context, c Config) (results []Result, err error) {
	if c.AWS == nil || c.Key == nil || c.WrongKey == nil || c.KeyID == "" {
		return nil, errors.New("stage1: incomplete configuration")
	}
	if !accountRe.MatchString(c.AccountID) || !regionRe.MatchString(c.Region) || !regionRe.MatchString(c.OtherRegion) || c.Region == c.OtherRegion {
		return nil, errors.New("stage1: account, region and a different second region are required")
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.Sleep == nil {
		c.Sleep = time.Sleep
	}
	if c.Settle == 0 {
		c.Settle = 15 * time.Second
	}
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	r := &run{Config: c, ctx: ctx, suffix: hex.EncodeToString(b)}
	r.rp = rolepin.Config{AccountID: c.AccountID, Issuer: c.Issuer, Audience: c.Audience, Subject: c.Subject, RoleName: "qg-stage1-role-" + r.suffix}
	if _, err := rolepin.TrustPolicy(r.rp); err != nil {
		return nil, fmt.Errorf("stage1: %w", err)
	}

	// The sign-in in use must belong to the account the operator named.
	out, err := r.op("sts", "get-caller-identity")
	if err != nil {
		return nil, err
	}
	var who struct{ Account string }
	if json.Unmarshal(out, &who) != nil || who.Account != c.AccountID {
		return nil, errors.New("stage1: the AWS sign-in in use is not for the account named; nothing was created")
	}

	defer func() {
		for i := len(r.undo) - 1; i >= 0; i-- {
			r.undo[i]()
		}
		results = r.results
	}()
	if err := r.setup(); err != nil {
		return nil, err
	}
	r.Sleep(c.Settle)
	r.tokenChecks()
	r.backupChecks()
	r.keyChecks()
	if r.WithRecoveryPoint {
		r.recoveryPointChecks()
	} else {
		r.add("Deleting a recovery point", Skip, "needs a real backup, which is billed; run again with the recovery point option once Avi has agreed")
	}
	return nil, nil
}

func jsonArg(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

type fixtures struct {
	vault1, vault2, spare string
	plan1, plan2          string // ids
	sel1, sel2            string // selection ids
	backupRole            string
}

func (r *run) arnIAM(kind, name string) string {
	return "arn:aws:iam::" + r.AccountID + ":" + kind + "/" + name
}

func (r *run) vaultARN(name string) string {
	return "arn:aws:backup:" + r.Region + ":" + r.AccountID + ":backup-vault:" + name
}

func (r *run) planARN(id string) string {
	return "arn:aws:backup:" + r.Region + ":" + r.AccountID + ":backup-plan:" + id
}

func (r *run) setup() error {
	trust, _ := rolepin.TrustPolicy(r.rp)
	perm, _ := rolepin.PermissionPolicy(r.rp)
	s := r.suffix
	r.fx = fixtures{
		vault1: "qg-stage1-vault1-" + s, vault2: "qg-stage1-vault2-" + s, spare: "qg-stage1-spare-" + s,
		backupRole: "qg-stage1-backup-" + s,
	}

	// The gate's registration as a token issuer.
	if _, err := r.op("iam", "create-open-id-connect-provider", "--url", r.Issuer, "--client-id-list", r.Audience); err != nil {
		return err
	}
	r.cleanup("issuer registration", "iam", "delete-open-id-connect-provider", "--open-id-connect-provider-arn", r.rp.ProviderARN())

	// The privileged role, with the generated policies.
	if _, err := r.op("iam", "create-role", "--role-name", r.rp.RoleName, "--assume-role-policy-document", string(trust), "--max-session-duration", "3600"); err != nil {
		return err
	}
	r.cleanup("privileged role", "iam", "delete-role", "--role-name", r.rp.RoleName)
	if _, err := r.op("iam", "put-role-policy", "--role-name", r.rp.RoleName, "--policy-name", "pinned", "--policy-document", string(perm)); err != nil {
		return err
	}
	r.cleanup("privileged role's policy", "iam", "delete-role-policy", "--role-name", r.rp.RoleName, "--policy-name", "pinned")
	// In case a check leaves something on the role: if AWS allows what it
	// should refuse, this run must still leave nothing behind.
	r.cleanup("inline policy", "iam", "delete-role-policy", "--role-name", r.rp.RoleName, "--policy-name", "x")
	r.cleanup("attachment", "iam", "detach-role-policy", "--role-name", r.rp.RoleName, "--policy-arn", awsOwnedPolicy)

	// A role for AWS Backup to name in a selection. The selections match
	// nothing, so no backup is ever made. AWS Backup refuses a selection by
	// tag unless the role may look tags up (found in the live run of
	// 2026-12-19), so the role may do that and nothing else.
	backupTrust := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Principal": map[string]string{"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}}})
	if _, err := r.op("iam", "create-role", "--role-name", r.fx.backupRole, "--assume-role-policy-document", backupTrust); err != nil {
		return err
	}
	r.cleanup("test role", "iam", "delete-role", "--role-name", r.fx.backupRole)
	tagLookup := jsonArg(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow", "Action": "tag:GetResources", "Resource": "*"}}})
	if _, err := r.op("iam", "put-role-policy", "--role-name", r.fx.backupRole, "--policy-name", "tag-lookup", "--policy-document", tagLookup); err != nil {
		return err
	}
	r.cleanup("test role's policy", "iam", "delete-role-policy", "--role-name", r.fx.backupRole, "--policy-name", "tag-lookup")

	for _, v := range []string{r.fx.vault1, r.fx.vault2, r.fx.spare} {
		if _, err := r.op("backup", "create-backup-vault", "--region", r.Region, "--backup-vault-name", v); err != nil {
			return err
		}
		r.cleanupVault(r.Region, v)
	}
	// The same name in the second region, so that the region check targets
	// a vault that exists. AWS Backup says AccessDenied for a missing vault,
	// so without it a refusal there would prove nothing.
	if _, err := r.op("backup", "create-backup-vault", "--region", r.OtherRegion, "--backup-vault-name", r.fx.vault1); err != nil {
		return err
	}
	r.cleanupVault(r.OtherRegion, r.fx.vault1)
	plans := []struct{ plan, sel *string }{{&r.fx.plan1, &r.fx.sel1}, {&r.fx.plan2, &r.fx.sel2}}
	for i, p := range plans {
		plan := jsonArg(map[string]any{
			"BackupPlanName": fmt.Sprintf("qg-stage1-plan%d-%s", i+1, s),
			"Rules":          []map[string]any{{"RuleName": "never", "TargetBackupVaultName": r.fx.spare, "ScheduleExpression": "cron(0 5 1 1 ? 2099)"}},
		})
		out, err := r.op("backup", "create-backup-plan", "--region", r.Region, "--backup-plan", plan)
		if err != nil {
			return err
		}
		var v struct{ BackupPlanId string }
		if json.Unmarshal(out, &v) != nil || v.BackupPlanId == "" {
			return errors.New("backup plan id not returned")
		}
		*p.plan = v.BackupPlanId
		r.cleanup("test backup plan", "backup", "delete-backup-plan", "--region", r.Region, "--backup-plan-id", v.BackupPlanId)

		sel := jsonArg(map[string]any{
			"SelectionName": "nothing",
			"IamRoleArn":    r.arnIAM("role", r.fx.backupRole),
			"ListOfTags":    []map[string]string{{"ConditionType": "STRINGEQUALS", "ConditionKey": "qg-stage1-" + s, "ConditionValue": "matches-nothing"}},
		})
		// A new role can take a few seconds before AWS Backup accepts it.
		var sout []byte
		for try := 0; try < 6; try++ {
			if sout, err = r.op("backup", "create-backup-selection", "--region", r.Region, "--backup-plan-id", v.BackupPlanId, "--backup-selection", sel); err == nil {
				break
			}
			r.Sleep(5 * time.Second)
		}
		if err != nil {
			return err
		}
		var sv struct{ SelectionId string }
		if json.Unmarshal(sout, &sv) != nil || sv.SelectionId == "" {
			return errors.New("selection id not returned")
		}
		*p.sel = sv.SelectionId
		r.cleanup("test selection", "backup", "delete-backup-selection", "--region", r.Region, "--backup-plan-id", v.BackupPlanId, "--selection-id", sv.SelectionId)
	}
	return nil
}

// awsOwnedPolicy is used for one refusal check. It is read-only.
const awsOwnedPolicy = "arn:aws:iam::aws:policy/ReadOnlyAccess"

// tokenChecks: what AWS accepts and refuses at the exchange.
func (r *run) tokenChecks() {
	// The spare vault is never deleted, so these tokens stay harmless even
	// if AWS accepts one it should refuse.
	base := func() action.RawAction {
		return r.action(action.BackupDeletion, "backup:DeleteBackupVault", r.vaultARN(r.fx.spare), nil)
	}

	a := base()
	ex, tok, err := r.session(a)
	if err != nil {
		r.add("A correct token is accepted", Fail, err.Error())
		r.add("All further checks", Skip, "no session could be obtained, so nothing else can be tested")
		return
	}
	r.add("A correct token is accepted", Pass, "")
	left := ex.Expires.Sub(r.Now())
	r.expect("The session lasts 15 minutes although an hour was asked for", left > 0 && left <= rolepin.SessionSeconds*time.Second+30*time.Second,
		fmt.Sprintf("the session lasts %s", left.Round(time.Second)))
	r.expect("The session is named after the action", strings.HasSuffix(ex.Arn, "/"+a.ID), "the session is "+ex.Arn)

	again := r.exchange(tok, a.ID, 3600)
	if again.Creds != nil {
		r.add("The same token exchanged a second time", Info, "accepted, as the design assumes; the second session is pinned like the first")
	} else {
		r.add("The same token exchanged a second time", Info, "refused: "+again.ErrText)
	}

	b := base()
	tokB, _ := r.mint(b, r.Key, nil)
	r.expect("The caller cannot give the session another name", r.exchange(tokB, "another-name", 3600).Creds == nil, "AWS gave a session under the caller's name")

	other := r.arnIAM("role", r.fx.backupRole)
	c := base()
	r.refusedExchange("A token that names a different role is refused", c, r.Key, c.ID, func(m map[string]any) { m[rolepin.ClaimRoles] = []string{other} })
	c = base()
	r.refusedExchange("A token that names no role is refused", c, r.Key, c.ID, func(m map[string]any) { delete(m, rolepin.ClaimRoles) })

	tags := func(m map[string]any) map[string][]string {
		return m[rolepin.ClaimTags].(map[string]any)["principal_tags"].(map[string][]string)
	}
	for _, k := range rolepin.TagKeys {
		k := k
		c = base()
		r.refusedExchange("A token without the label "+k+" is refused", c, r.Key, c.ID, func(m map[string]any) { delete(tags(m), k) })
	}
	c = base()
	r.refusedExchange("A token with an extra label is refused", c, r.Key, c.ID, func(m map[string]any) { tags(m)["qg_extra"] = []string{"x"} })
	c = base()
	r.refusedExchange("A token with no labels is refused", c, r.Key, c.ID, func(m map[string]any) { delete(m, rolepin.ClaimTags) })
	c = base()
	r.refusedExchange("A token for another audience is refused", c, r.Key, c.ID, func(m map[string]any) { m["aud"] = "someone-else" })
	c = base()
	r.refusedExchange("A token with another subject is refused", c, r.Key, c.ID, func(m map[string]any) { m["sub"] = "someone-else" })
	c = base()
	r.refusedExchange("A token signed with another key is refused", c, r.WrongKey, c.ID, nil)
	c = base()
	r.refusedExchange("A token that expired ten minutes ago is refused", c, r.Key, c.ID, func(m map[string]any) {
		t := r.Now().Add(-11 * time.Minute).Unix()
		m["iat"], m["nbf"], m["exp"] = t, t, t+60
	})
	c = base()
	r.refusedExchange("A token asking for a session shorter than AWS allows is refused", c, r.Key, c.ID, func(m map[string]any) { m[rolepin.ClaimDuration] = 60 })

	// A wildcard in a label must not widen the session. Either AWS refuses
	// the token, or the session it gives cannot reach another vault.
	c = base()
	wild, _ := r.mint(c, r.Key, func(m map[string]any) { tags(m)[rolepin.TagTarget] = []string{"backup-vault:*"} })
	if w := r.exchange(wild, c.ID, 3600); w.Creds == nil {
		r.add("A label with a wildcard does not widen the session", Pass, "")
	} else {
		r.mustRefuseVaultDeletion("A label with a wildcard does not widen the session", w.Creds, r.Region, r.fx.vault2)
	}
}

// backupChecks: plan and vault deletion, each held to one target and one
// region.
func (r *run) backupChecks() {
	delSel := func(plan, sel string) []string {
		return []string{"backup", "delete-backup-selection", "--region", r.Region, "--backup-plan-id", plan, "--selection-id", sel}
	}
	delPlan := func(plan string) []string {
		return []string{"backup", "delete-backup-plan", "--region", r.Region, "--backup-plan-id", plan}
	}
	delVault := func(region, name string) []string {
		return []string{"backup", "delete-backup-vault", "--region", region, "--backup-vault-name", name}
	}

	ex, _, err := r.session(r.action(action.BackupDeletion, "backup:DeleteBackupPlan", r.planARN(r.fx.plan1), nil))
	if err != nil {
		r.add("Delete a backup plan: session", Fail, err.Error())
	} else {
		s := ex.Creds
		// The allowed call goes first. Its success shows the role's policy
		// has taken effect, so the refusals after it are real refusals.
		r.mustAllow("Plan: deleting the approved plan's selection is allowed", s, delSel(r.fx.plan1, r.fx.sel1)...)
		r.mustRefuse("Plan: deleting another plan's selection is refused", s, delSel(r.fx.plan2, r.fx.sel2)...)
		r.mustRefuse("Plan: deleting another plan is refused", s, delPlan(r.fx.plan2)...)
		r.mustRefuseVaultDeletion("Plan: deleting a vault with a plan session is refused", s, r.Region, r.fx.vault2)
		r.mustRefuse("The session cannot read", s, "backup", "list-backup-vaults", "--region", r.Region)
		r.mustRefuse("The session cannot change a backup plan", s, "backup", "update-backup-plan", "--region", r.Region, "--backup-plan-id", r.fx.plan1,
			"--backup-plan", jsonArg(map[string]any{"BackupPlanName": "x", "Rules": []map[string]any{{"RuleName": "never", "TargetBackupVaultName": r.fx.spare}}}))
		r.mustRefuse("The session cannot attach a policy to its own role", s, "iam", "attach-role-policy", "--role-name", r.rp.RoleName, "--policy-arn", awsOwnedPolicy)
		r.mustRefuse("The session cannot write an inline policy on its own role", s, "iam", "put-role-policy", "--role-name", r.rp.RoleName, "--policy-name", "x", "--policy-document", `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`)
		r.mustRefuse("The session cannot switch to another role", s, "sts", "assume-role", "--role-arn", r.arnIAM("role", r.fx.backupRole), "--role-session-name", "hop")
		r.mustAllow("Plan: deleting the approved plan is allowed", s, delPlan(r.fx.plan1)...)
	}

	ex, _, err = r.session(r.action(action.BackupDeletion, "backup:DeleteBackupVault", r.vaultARN(r.fx.vault1), nil))
	if err != nil {
		r.add("Delete a backup vault: session", Fail, err.Error())
		return
	}
	r.mustRefuseVaultDeletion("Vault: deleting another vault is refused", ex.Creds, r.Region, r.fx.vault2)
	r.mustRefuseVaultDeletion("Vault: the same name in another region is refused", ex.Creds, r.OtherRegion, r.fx.vault1)
	r.mustRefuse("Vault: deleting a backup plan with a vault session is refused", ex.Creds, delPlan(r.fx.plan2)...)
	r.mustRefuse("Vault: deleting a selection with a vault session is refused", ex.Creds, delSel(r.fx.plan2, r.fx.sel2)...)
	r.mustAllow("Vault: deleting the approved empty vault is allowed", ex.Creds, delVault(r.Region, r.fx.vault1)...)
}

// keyChecks need a real encryption key, which is billed. Off by default.
func (r *run) keyChecks() {
	const names = "Encryption key: disable, and schedule deletion with the fixed waiting period"
	if !r.WithPaidKey {
		r.add(names, Skip, "needs one encryption key, which AWS bills (about one US dollar a month, charged by the hour until deletion is scheduled); run again with the paid-key option once Avi has agreed")
		return
	}
	mk := func() (id, arn string, err error) {
		out, err := r.op("kms", "create-key", "--region", r.Region, "--description", "quorum-gate stage 1 check, safe to delete")
		if err != nil {
			return "", "", err
		}
		var v struct{ KeyMetadata struct{ KeyId, Arn string } }
		if json.Unmarshal(out, &v) != nil || v.KeyMetadata.KeyId == "" {
			return "", "", errors.New("key id not returned")
		}
		// Billing stops when deletion is scheduled; 7 days is the shortest.
		r.cleanup("test encryption key", "kms", "schedule-key-deletion", "--region", r.Region, "--key-id", v.KeyMetadata.KeyId, "--pending-window-in-days", "7")
		return v.KeyMetadata.KeyId, v.KeyMetadata.Arn, nil
	}
	id1, arn1, err := mk()
	if err != nil {
		r.add(names, Fail, err.Error())
		return
	}
	id2, _, err := mk()
	if err != nil {
		r.add(names, Fail, err.Error())
		return
	}
	sched := func(id, days string) []string {
		return []string{"kms", "schedule-key-deletion", "--region", r.Region, "--key-id", id, "--pending-window-in-days", days}
	}
	ex, _, err := r.session(r.action(action.KeyDestruction, "kms:DisableKey", arn1, nil))
	if err != nil {
		r.add("Disable a key: session", Fail, err.Error())
	} else {
		r.mustRefuse("Key: disabling another key is refused", ex.Creds, "kms", "disable-key", "--region", r.Region, "--key-id", id2)
		r.mustRefuse("Key: scheduling deletion with a disable session is refused", ex.Creds, sched(id1, "30")...)
		r.mustAllow("Key: disabling the approved key is allowed", ex.Creds, "kms", "disable-key", "--region", r.Region, "--key-id", id1)
	}
	ex, _, err = r.session(r.action(action.KeyDestruction, action.OpScheduleKeyDeletion, arn1, map[string]string{action.ParamPendingWindow: "30"}))
	if err != nil {
		r.add("Schedule key deletion: session", Fail, err.Error())
		return
	}
	r.mustRefuse("Key: a 7-day waiting period is refused", ex.Creds, sched(id1, "7")...)
	r.mustRefuse("Key: scheduling deletion of another key is refused", ex.Creds, sched(id2, "30")...)
	r.mustAllow("Key: the approved key with a 30-day waiting period is allowed", ex.Creds, sched(id1, "30")...)
}

// Summary counts results.
func Summary(rs []Result) (pass, fail, skip, info int) {
	for _, r := range rs {
		switch r.Status {
		case Pass:
			pass++
		case Fail:
			fail++
		case Skip:
			skip++
		default:
			info++
		}
	}
	return
}
