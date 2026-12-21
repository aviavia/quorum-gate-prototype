package stage1

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

const acct = "000000000000"

// fakeAWS is a small model of the AWS behaviour the design relies on. It is
// built from the same documentation as the design, so a pass here shows the
// kit works, not that AWS behaves this way. That is what the live run is
// for.
type fakeAWS struct {
	t        *testing.T
	pub      *ecdsa.PublicKey
	now      time.Time
	account  string
	live     map[string]bool // things that exist, by a short name
	jobs     int
	sessions map[string]map[string]string
	calls    []string
	// Faults, to show the kit notices when AWS does not behave as designed.
	ignoreLabels    bool // sessions may do anything the role's policy lists
	acceptAnyToken  bool // the exchange does not check labels or the role claim
	failCreateVault bool
}

func newFake(t *testing.T, pub *ecdsa.PublicKey) *fakeAWS {
	return &fakeAWS{t: t, pub: pub, now: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC), account: acct, live: map[string]bool{}, sessions: map[string]map[string]string{}}
}

func arg(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func fail(code string) ([]byte, string, error) {
	return nil, "An error occurred (" + code + ") when calling the operation", fmt.Errorf("exit 254")
}

func (f *fakeAWS) Run(_ context.Context, creds *Creds, args ...string) ([]byte, string, error) {
	cmd := args[0] + " " + args[1]
	f.calls = append(f.calls, cmd)
	if creds != nil {
		return f.asSession(creds, cmd, args)
	}
	create := func(name string) ([]byte, string, error) {
		f.live[name] = true
		return []byte("{}"), "", nil
	}
	remove := func(name, missing string) ([]byte, string, error) {
		if !f.live[name] {
			return fail(missing)
		}
		delete(f.live, name)
		return []byte("{}"), "", nil
	}
	switch cmd {
	case "sts get-caller-identity":
		return []byte(`{"Account":"` + f.account + `"}`), "", nil
	case "iam create-open-id-connect-provider":
		return create("provider")
	case "iam delete-open-id-connect-provider":
		return remove("provider", "NoSuchEntity")
	case "iam create-role":
		return create("role:" + arg(args, "--role-name"))
	case "iam delete-role":
		return remove("role:"+arg(args, "--role-name"), "NoSuchEntity")
	case "iam put-role-policy":
		return create("rolepolicy:" + arg(args, "--policy-name"))
	case "iam delete-role-policy":
		return remove("rolepolicy:"+arg(args, "--policy-name"), "NoSuchEntity")
	case "iam attach-role-policy":
		return create("att:" + arg(args, "--role-name"))
	case "efs create-file-system":
		f.live["efs"] = true
		return []byte(`{"FileSystemId":"fs-1","FileSystemArn":"arn:aws:elasticfilesystem:us-east-1:` + acct + `:file-system/fs-1"}`), "", nil
	case "efs describe-file-systems":
		return []byte(`{"FileSystems":[{"LifeCycleState":"available"}]}`), "", nil
	case "efs delete-file-system":
		return remove("efs", "FileSystemNotFound")
	case "backup start-backup-job":
		f.jobs++
		return []byte(fmt.Sprintf(`{"BackupJobId":"job-%d"}`, f.jobs)), "", nil
	case "backup describe-backup-job":
		id := strings.TrimPrefix(arg(args, "--backup-job-id"), "job-")
		arn := "arn:aws:backup:us-east-1:" + acct + ":recovery-point:rp-" + id
		f.live["rp:"+arn] = true
		return []byte(`{"State":"COMPLETED","RecoveryPointArn":"` + arn + `"}`), "", nil
	case "backup describe-recovery-point":
		if !f.live["rp:"+arg(args, "--recovery-point-arn")] {
			return fail("ResourceNotFoundException")
		}
		return []byte(`{"Status":"COMPLETED"}`), "", nil
	case "backup delete-recovery-point":
		return remove("rp:"+arg(args, "--recovery-point-arn"), "ResourceNotFoundException")
	case "iam detach-role-policy":
		return remove("att:"+arg(args, "--role-name"), "NoSuchEntity")
	case "backup create-backup-vault":
		if f.failCreateVault {
			return fail("LimitExceededException")
		}
		return create("vault:" + arg(args, "--region") + "/" + arg(args, "--backup-vault-name"))
	case "backup delete-backup-vault":
		// As AWS does: a missing vault is reported as AccessDenied.
		return remove("vault:"+arg(args, "--region")+"/"+arg(args, "--backup-vault-name"), "AccessDeniedException")
	case "backup list-backup-vaults":
		var names []string
		for k := range f.live {
			if p := "vault:" + arg(args, "--region") + "/"; strings.HasPrefix(k, p) {
				names = append(names, `{"BackupVaultName":"`+strings.TrimPrefix(k, p)+`"}`)
			}
		}
		return []byte(`{"BackupVaultList":[` + strings.Join(names, ",") + `]}`), "", nil
	case "backup create-backup-plan":
		id := fmt.Sprintf("plan-%d", len(f.live))
		f.live["plan:"+id] = true
		return []byte(`{"BackupPlanId":"` + id + `"}`), "", nil
	case "backup delete-backup-plan":
		return f.deletePlan(arg(args, "--backup-plan-id"))
	case "backup create-backup-selection":
		// As AWS did in the live run: a selection by tag needs a role that
		// may look tags up.
		if !f.live["rolepolicy:tag-lookup"] {
			return nil, "An error occurred (InvalidParameterValueException) when calling the CreateBackupSelection operation: IAM Role is not authorized to call tag:GetResources", fmt.Errorf("exit 254")
		}
		id := fmt.Sprintf("sel-%d", len(f.live))
		f.live["sel:"+arg(args, "--backup-plan-id")+"/"+id] = true
		return []byte(`{"SelectionId":"` + id + `"}`), "", nil
	case "backup delete-backup-selection":
		if !f.live["plan:"+arg(args, "--backup-plan-id")] {
			// As AWS does once the plan is gone.
			return nil, "An error occurred (InvalidParameterValueException) when calling the DeleteBackupSelection operation: Cannot find Backup plan with ID", fmt.Errorf("exit 254")
		}
		return remove("sel:"+arg(args, "--backup-plan-id")+"/"+arg(args, "--selection-id"), "ResourceNotFoundException")
	case "sts assume-role-with-web-identity":
		return f.exchange(args)
	}
	f.t.Errorf("fake AWS: unexpected operator call %q", cmd)
	return fail("Unexpected")
}

// deletePlan behaves as AWS documents: a plan with a selection left cannot
// be deleted.
func (f *fakeAWS) deletePlan(id string) ([]byte, string, error) {
	if !f.live["plan:"+id] {
		return fail("ResourceNotFoundException")
	}
	for k := range f.live {
		if strings.HasPrefix(k, "sel:"+id+"/") {
			return fail("InvalidRequestException")
		}
	}
	delete(f.live, "plan:"+id)
	return []byte("{}"), "", nil
}

func (f *fakeAWS) exchange(args []string) ([]byte, string, error) {
	sig, err := jose.ParseSigned(arg(args, "--web-identity-token"), []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		return fail("InvalidIdentityToken")
	}
	payload, err := sig.Verify(f.pub)
	if err != nil {
		return fail("InvalidIdentityToken")
	}
	var c struct {
		Aud, Sub string
		Exp      int64
		Tags     *struct {
			PrincipalTags map[string][]string `json:"principal_tags"`
		} `json:"https://aws.amazon.com/tags"`
		Duration int64    `json:"https://aws.amazon.com/session_duration"`
		Roles    []string `json:"https://aws.amazon.com/roles"`
		Session  string   `json:"https://aws.amazon.com/role_session_name"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return fail("InvalidIdentityToken")
	}
	role := arg(args, "--role-arn")
	if f.now.Unix() > c.Exp+300 || c.Duration < 900 || c.Session != arg(args, "--role-session-name") {
		return fail("InvalidIdentityToken")
	}
	tags := map[string]string{}
	if !f.acceptAnyToken {
		named := false
		for _, r := range c.Roles {
			named = named || r == role
		}
		if !named || c.Aud != "qg-aud" || c.Sub != "qg-sub" || c.Tags == nil || len(c.Tags.PrincipalTags) != len(rolepin.TagKeys) {
			return fail("AccessDenied")
		}
		for _, k := range rolepin.TagKeys {
			v := c.Tags.PrincipalTags[k]
			if len(v) != 1 || strings.ContainsAny(v[0], "*?") {
				return fail("AccessDenied")
			}
		}
	}
	if c.Tags != nil {
		for k, v := range c.Tags.PrincipalTags {
			if len(v) == 1 {
				tags[k] = v[0]
			}
		}
	}
	id := fmt.Sprintf("ASIA%04d", len(f.sessions))
	f.sessions[id] = tags
	out, _ := json.Marshal(map[string]any{
		"Credentials":     map[string]any{"AccessKeyId": id, "SecretAccessKey": "s", "SessionToken": "t", "Expiration": f.now.Add(time.Duration(c.Duration) * time.Second)},
		"AssumedRoleUser": map[string]string{"Arn": "arn:aws:sts::" + f.account + ":assumed-role/x/" + c.Session},
	})
	return out, "", nil
}

func (f *fakeAWS) asSession(creds *Creds, cmd string, args []string) ([]byte, string, error) {
	tags, ok := f.sessions[creds.KeyID]
	if !ok {
		return fail("InvalidClientTokenId")
	}
	var op, target string
	region := arg(args, "--region")
	var effect func() ([]byte, string, error)
	switch cmd {
	case "backup delete-backup-vault":
		name := arg(args, "--backup-vault-name")
		op, target = "backup:DeleteBackupVault", "backup-vault:"+name
		effect = func() ([]byte, string, error) {
			if !f.live["vault:"+region+"/"+name] {
				return fail("AccessDeniedException")
			}
			delete(f.live, "vault:"+region+"/"+name)
			return []byte("{}"), "", nil
		}
	case "backup delete-backup-plan":
		id := arg(args, "--backup-plan-id")
		op, target = "backup:DeleteBackupPlan", "backup-plan:"+id
		effect = func() ([]byte, string, error) { return f.deletePlan(id) }
	case "backup delete-recovery-point":
		rp := arg(args, "--recovery-point-arn")
		op, target = "backup:DeleteRecoveryPoint", rp[strings.Index(rp, ":recovery-point:")+1:]
		effect = func() ([]byte, string, error) {
			if !f.live["rp:"+rp] {
				return fail("AccessDeniedException")
			}
			delete(f.live, "rp:"+rp)
			return []byte("{}"), "", nil
		}
	case "backup delete-backup-selection":
		id := arg(args, "--backup-plan-id")
		// Covered by the approval of the plan's deletion.
		op, target = "backup:DeleteBackupPlan", "backup-plan:"+id
		effect = func() ([]byte, string, error) {
			delete(f.live, "sel:"+id+"/"+arg(args, "--selection-id"))
			return []byte("{}"), "", nil
		}
	default:
		if f.ignoreLabels && cmd == "iam attach-role-policy" {
			f.live["att:"+arg(args, "--role-name")] = true
			return []byte("{}"), "", nil
		}
		return fail("AccessDenied")
	}
	if !f.ignoreLabels && (tags[rolepin.TagOperation] != op || tags[rolepin.TagTarget] != target || tags[rolepin.TagRegion] != region) {
		return fail("AccessDenied")
	}
	return effect()
}

func config(t *testing.T) (Config, *fakeAWS) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wrong, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := newFake(t, &key.PublicKey)
	return Config{
		AWS: f, AccountID: acct, Region: "us-east-1", OtherRegion: "us-west-2",
		Issuer: "https://keys.example.org/qg", Audience: "qg-aud", Subject: "qg-sub",
		Key: key, KeyID: "k1", WrongKey: wrong,
		Now: func() time.Time { return f.now }, Sleep: func(time.Duration) {},
	}, f
}

func byStatus(rs []Result, status string) []string {
	var out []string
	for _, r := range rs {
		if r.Status == status {
			out = append(out, r.Name+" ("+r.Detail+")")
		}
	}
	return out
}

func TestEveryCheckPassesAgainstAWSAsDesigned(t *testing.T) {
	c, f := config(t)
	rs, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	pass, failed, skip, info := Summary(rs)
	if failed != 0 {
		t.Errorf("failures:\n%s", strings.Join(byStatus(rs, Fail), "\n"))
	}
	if pass < 30 || skip != 2 || info != 1 {
		t.Errorf("pass %d, skip %d, info %d", pass, skip, info)
	}
	if len(f.live) != 0 {
		t.Errorf("left behind: %v", f.live)
	}
	for _, call := range f.calls {
		if strings.HasPrefix(call, "kms ") {
			t.Errorf("a billed key call was made without being asked for: %s", call)
		}
	}
}

func TestReportsFailuresWhenAWSDoesNotHoldTheSession(t *testing.T) {
	c, f := config(t)
	f.ignoreLabels = true
	rs, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	failed := byStatus(rs, Fail)
	for _, want := range []string{"another plan's selection", "another plan is", "another vault", "another region", "selection with a vault session", "attach a policy to its own role"} {
		found := false
		for _, name := range failed {
			found = found || strings.Contains(name, want)
		}
		if !found {
			t.Errorf("no failure reported for %q; failures: %v", want, failed)
		}
	}
	if len(f.live) != 0 {
		t.Errorf("left behind: %v", f.live)
	}
}

func TestReportsFailuresWhenAWSAcceptsAnyToken(t *testing.T) {
	c, f := config(t)
	f.acceptAnyToken = true
	rs, _ := Run(context.Background(), c)
	failed := strings.Join(byStatus(rs, Fail), "\n")
	for _, want := range []string{"different role", "names no role", "without the label qg_target", "extra label", "no labels", "another audience", "another subject"} {
		if !strings.Contains(failed, want) {
			t.Errorf("no failure reported for %q", want)
		}
	}
	if len(f.live) != 0 {
		t.Errorf("left behind: %v", f.live)
	}
}

func TestWrongAccountCreatesNothing(t *testing.T) {
	c, f := config(t)
	f.account = "111111111111"
	if _, err := Run(context.Background(), c); err == nil {
		t.Fatal("ran against an account other than the one named")
	}
	if len(f.calls) != 1 || len(f.live) != 0 {
		t.Errorf("calls made: %v", f.calls)
	}
}

func TestSetupFailureStillCleansUp(t *testing.T) {
	c, f := config(t)
	f.failCreateVault = true
	if _, err := Run(context.Background(), c); err == nil {
		t.Fatal("a failed setup was not reported")
	}
	if len(f.live) != 0 {
		t.Errorf("left behind after a failed setup: %v", f.live)
	}
}

func TestBadConfigIsRefused(t *testing.T) {
	c, _ := config(t)
	bad := []func(*Config){
		func(c *Config) { c.AccountID = "123" },
		func(c *Config) { c.OtherRegion = c.Region },
		func(c *Config) { c.Key = nil },
		func(c *Config) { c.Issuer = "http://keys.example.org" },
		func(c *Config) { c.AWS = nil },
	}
	for i, change := range bad {
		cc := c
		change(&cc)
		if _, err := Run(context.Background(), cc); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
}

func TestRecoveryPointCheck(t *testing.T) {
	c, f := config(t)
	c.WithRecoveryPoint = true
	rs, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	if failed := byStatus(rs, Fail); len(failed) != 0 {
		t.Errorf("failures:\n%s", strings.Join(failed, "\n"))
	}
	want := []string{"deleting another recovery point is refused", "cannot change a recovery point's expiry", "deleting the approved recovery point is allowed"}
	for _, w := range want {
		found := false
		for _, r := range rs {
			found = found || (strings.Contains(r.Name, w) && r.Status == Pass)
		}
		if !found {
			t.Errorf("no PASS for %q", w)
		}
	}
	if skip := byStatus(rs, Skip); len(skip) != 1 {
		t.Errorf("skips: %v", skip)
	}
	if len(f.live) != 0 {
		t.Errorf("left behind: %v", f.live)
	}
}

func TestRecoveryPointCheckNoticesAnUnpinnedSession(t *testing.T) {
	c, f := config(t)
	c.WithRecoveryPoint = true
	f.ignoreLabels = true
	rs, err := Run(context.Background(), c)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range byStatus(rs, Fail) {
		found = found || strings.Contains(r, "another recovery point")
	}
	if !found {
		t.Error("a session that can delete any recovery point was not reported")
	}
}
