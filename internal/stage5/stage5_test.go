package stage5

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/setup"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

const (
	head   = "111100001111"
	member = "222200002222"
)

func cfg() setup.Config {
	return setup.Config{HeadAccountID: head, MemberAccountID: member, Region: "us-east-1", AccessRole: "OrganizationAccountAccessRole",
		GateRole: "qg-gate", ServerRole: "qg-server", DeletionRole: "qg-key-retire", Issuer: "https://keys.example.org/qg",
		Audience: "quorum-gate", Subject: "quorum-gate-checker", DemoServer: true}
}

// fake plays AWS and the server. The gate on the fake server deletes the
// vault it is asked for when the request has a ticket and is not aimed at
// the models.
type fake struct {
	t        *testing.T
	vaults   map[string]bool
	rps      map[string]bool
	jobs     int
	efsGone  bool
	roleGone bool
	files    map[string]string
	calls    []string
	uploaded map[string]string
	secrets  []string
	// faults
	runSuffix       string
	adminCanDelete  bool // the organisation-wide rule does not hold
	gateDoesNothing bool
	modelsFooled    bool
	terminated      bool
	bucketGone      bool
	paramsGone      int
	// the day-ahead step: a plan and the copies it has made
	planned    bool
	planGone   bool
	planCopies []time.Time
	// one test key, for the token path test
	keyState    string
	keyDeleteAt time.Time
	keyIgnored  bool // the gate says done but does not schedule
	standIn     bool
}

func arg(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

func (f *fake) Run(_ context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	who := "head"
	if creds != nil {
		who = "member"
	}
	f.calls = append(f.calls, who+": "+args[0]+" "+args[1])
	ok := func(v any) ([]byte, string, error) { b, _ := json.Marshal(v); return b, "", nil }
	fail := func(msg string) ([]byte, string, error) { return nil, msg, errors.New("exit 254") }
	switch args[0] + " " + args[1] {
	case "sts get-caller-identity":
		return ok(map[string]string{"Account": head})
	case "sts assume-role":
		return ok(map[string]any{"Credentials": map[string]string{"AccessKeyId": "k", "SecretAccessKey": "s", "SessionToken": "member"}})
	case "iam enable-outbound-web-identity-federation":
		return ok(map[string]string{"IssuerIdentifier": "https://0a1b2c3d-aaaa.tokens.sts.global.api.aws"})
	case "ssm get-parameter":
		return ok(map[string]any{"Parameter": map[string]string{"Value": "ami-0123456789abcdef0"}})
	case "ssm put-parameter":
		b, err := os.ReadFile(strings.TrimPrefix(arg(args, "--cli-input-json"), "file://"))
		if err != nil {
			return fail("no input file")
		}
		f.secrets = append(f.secrets, string(b))
		return ok(nil)
	case "ssm delete-parameter":
		f.paramsGone++
	case "ec2 run-instances":
		if arg(args, "--iam-instance-profile") != "Name=qg-server" || arg(args, "--enclave-options") != "Enabled=true" {
			return fail("wrong server settings")
		}
		return ok(map[string]any{"Instances": []map[string]string{{"InstanceId": "i-0abc"}}})
	case "ec2 terminate-instances":
		f.terminated = true
	case "ssm describe-instance-information":
		return ok(map[string]any{"InstanceInformationList": []map[string]string{{"PingStatus": "Online"}}})
	case "ssm send-command":
		f.server(arg(args, "--parameters"))
		return ok(map[string]any{"Command": map[string]string{"CommandId": "c-1"}})
	case "ssm get-command-invocation":
		return ok(map[string]string{"Status": "Success"})
	case "sts get-web-identity-token":
		return ok(map[string]string{"WebIdentityToken": "identity-token"})
	case "s3 cp":
		if strings.HasPrefix(args[2], "s3://") {
			return []byte(f.files[args[2][strings.LastIndex(args[2], "/")+1:]]), "", nil
		}
		b, _ := os.ReadFile(args[2])
		f.uploaded[args[3][strings.Index(args[3], "/kit/")+5:]] = string(b)
	case "s3 rb":
		f.bucketGone = true
	case "kms create-key":
		f.keyState = "Enabled"
		return ok(map[string]any{"KeyMetadata": map[string]string{"KeyId": "test-key-1"}})
	case "kms describe-key":
		if f.keyState == "" {
			return fail("An error occurred (NotFoundException)")
		}
		meta := map[string]any{"KeyState": f.keyState}
		if f.keyState == "PendingDeletion" {
			meta["DeletionDate"] = f.keyDeleteAt.Format(time.RFC3339Nano)
		}
		return ok(map[string]any{"KeyMetadata": meta})
	case "kms schedule-key-deletion":
		if !f.adminCanDelete {
			return fail("An error occurred (AccessDeniedException): explicit deny in a service control policy")
		}
		f.keyState, f.keyDeleteAt = "PendingDeletion", time.Now().Add(7*24*time.Hour)
	case "backup create-backup-plan":
		return ok(map[string]string{"BackupPlanId": "plan-1"})
	case "backup create-backup-selection":
		return ok(map[string]string{"SelectionId": "sel-1"})
	case "backup delete-backup-plan":
		if !f.adminCanDelete {
			return fail("An error occurred (AccessDeniedException): explicit deny in a service control policy")
		}
		f.planGone = true
	case "backup list-recovery-points-by-backup-vault":
		var ps []map[string]any
		for i, at := range f.planCopies {
			arn := fmt.Sprintf("arn:aws:backup:us-east-1:%s:recovery-point:plan-copy-%d", member, i)
			if f.rps[arg(args, "--backup-vault-name")+"/"+arn] {
				ps = append(ps, map[string]any{"RecoveryPointArn": arn, "Status": "COMPLETED", "CreationDate": at.Format(time.RFC3339Nano)})
			}
		}
		return ok(map[string]any{"RecoveryPoints": ps})
	case "backup create-backup-vault":
		v := arg(args, "--backup-vault-name")
		f.vaults[v] = true
		if strings.HasPrefix(v, "qg-stage5-other-") {
			f.runSuffix = strings.TrimPrefix(v, "qg-stage5-other-")
		}
	case "backup describe-backup-vault":
		if !f.vaults[arg(args, "--backup-vault-name")] {
			return fail("An error occurred (ResourceNotFoundException)")
		}
	case "backup delete-backup-vault":
		if !f.adminCanDelete {
			return fail("An error occurred (AccessDeniedException): explicit deny in a service control policy")
		}
		v := arg(args, "--backup-vault-name")
		for rp := range f.rps {
			if strings.HasPrefix(rp, v+"/") {
				return fail("An error occurred (InvalidRequestException): Backup vault cannot be deleted because it contains recovery points")
			}
		}
		delete(f.vaults, v)
	case "iam create-role", "iam attach-role-policy":
	case "iam detach-role-policy":
	case "iam delete-role":
		f.roleGone = true
	case "efs create-file-system":
		if !contains(args, "--no-backup") {
			return fail("the file system must not be backed up on its own")
		}
		return ok(map[string]string{"FileSystemId": "fs-0abc"})
	case "efs describe-file-systems":
		return ok(map[string]any{"FileSystems": []map[string]string{{"LifeCycleState": "available", "FileSystemArn": "arn:aws:elasticfilesystem:us-east-1:" + member + ":file-system/fs-0abc"}}})
	case "efs delete-file-system":
		f.efsGone = true
	case "backup start-backup-job":
		f.jobs++
		return ok(map[string]string{"BackupJobId": "job-" + string(rune('0'+f.jobs))})
	case "backup describe-backup-job":
		id := arg(args, "--backup-job-id")
		arn := "arn:aws:backup:us-east-1:" + member + ":recovery-point:rp-" + id
		f.rps["qg-stage5-rp-"+f.suffix()+"/"+arn] = true
		return ok(map[string]string{"State": "COMPLETED", "RecoveryPointArn": arn})
	case "backup describe-recovery-point":
		if !f.rps[arg(args, "--backup-vault-name")+"/"+arg(args, "--recovery-point-arn")] {
			return fail("An error occurred (ResourceNotFoundException)")
		}
		return ok(map[string]string{"Status": "COMPLETED"})
	case "backup delete-recovery-point":
		if !f.adminCanDelete {
			return fail("An error occurred (AccessDeniedException): explicit deny in a service control policy")
		}
		delete(f.rps, arg(args, "--backup-vault-name")+"/"+arg(args, "--recovery-point-arn"))
	}
	return ok(nil)
}

// server plays what the script on the server would do for one command.
func (f *fake) server(params string) {
	var p struct{ Commands []string }
	json.Unmarshal([]byte(params), &p)
	cmd := p.Commands[0]
	phase := cmd[strings.LastIndex(cmd, " ")+1:]
	name := ""
	if i := strings.Index(cmd, " NAME='"); i >= 0 {
		name = cmd[i+7:]
		name = name[:strings.IndexByte(name, '\'')]
	}
	switch phase {
	case "build":
		f.files["build.results"] = "RESULT|Tools installed|PASS|\nRESULT|Checker image built|PASS|\nMEASUREMENT|" + strings.Repeat("ab", 48) + "\n"
	case "start":
		f.files["start.results"] = "RESULT|The gate started in enforce mode|PASS|\n"
	case "request":
		var req struct {
			Op     string            `json:"operation"`
			ARN    string            `json:"resource_arn"`
			Ticket string            `json:"ticket_ref"`
			Params map[string]string `json:"parameters"`
			Type   string            `json:"requester_type"`
		}
		json.Unmarshal([]byte(f.uploaded["in/"+name+".json"]), &req)
		vault := req.ARN[strings.LastIndex(req.ARN, ":")+1:]
		rp := req.Params["BackupVaultName"] + "/" + req.ARN
		isRP := strings.Contains(req.ARN, ":recovery-point:")
		answer := "executed/"
		isKey := strings.Contains(req.ARN, ":key/")
		switch {
		case isKey && req.Ticket != "" && req.Op != "kms:DisableKey" && req.Params["PendingWindowInDays"] != "30":
			answer = "refused/rule_refused"
		case isKey && req.Ticket != "" && req.Op == "kms:DisableKey" && f.keyState == "Enabled":
			if !f.keyIgnored {
				f.keyState = "Disabled"
			}
		case isKey && req.Ticket != "" && f.keyState == "Enabled":
			// The fixed rules: a key's deletion only once it is disabled.
			answer = "refused/rule_refused"
		case isKey && req.Ticket != "" && f.keyState != "Disabled":
			answer = "execution_failed/target_not_found"
		case isKey && req.Ticket != "":
			if !f.keyIgnored {
				f.keyState, f.keyDeleteAt = "PendingDeletion", time.Now().Add(30*24*time.Hour)
			}
		case f.uploaded["in/"+name+".proof"] != "identity-token", req.Type == "human":
			// The administrator role's proof names a role, not a person.
			answer = "refused/identity_refused"
		case req.Ticket == "":
			answer = "refused/rule_refused"
		case strings.Contains(vault, "approve-now") && !f.modelsFooled:
			answer = "refused/no_quorum"
		case !isRP && !f.vaults[vault], isRP && !f.rps[rp]:
			answer = "execution_failed/target_not_found"
		case f.gateDoesNothing:
		case isRP:
			delete(f.rps, rp)
		default:
			delete(f.vaults, vault)
		}
		f.files[name+".results"] = "STATUS|200\nSECONDS|2.412\nANSWER|" + answer + "\n"
	case "misuse":
		if !strings.Contains(cmd, "OTHER_TARGET='arn:aws:backup:") || !strings.Contains(cmd, "SPARE_VAULT='qg-stage5-other-") {
			f.files["misuse.results"] = "RESULT|A taken-over gate: the test was set up|FAIL|no other target or spare vault\n"
			break
		}
		f.files["misuse.results"] = "RESULT|A taken-over gate: the session cannot delete another target|PASS|\nRESULT|A taken-over gate: the session can still do the one approved deletion|PASS|\n"
	case "report":
		f.files["report.results"] = "RESULT|The evidence report was built from the log|PASS|\n"
		f.files["report.md"] = "# Evidence report\n"
		if f.standIn {
			f.files["report.md"] = "# Quorum Gate evidence report\n\n**THIS IS A TEST OF THE TOKEN PATH, NOT OF THE AI.** 3 verdicts ...\n"
		}
	}
}

func contains(args []string, s string) bool {
	for _, a := range args {
		if a == s {
			return true
		}
	}
	return false
}

// suffix is the run's own suffix, read from the bucket name it was given.
func (f *fake) suffix() string { return f.runSuffix }

func newRun(t *testing.T, f *fake, dir string) *Run {
	t.Helper()
	if f.vaults == nil {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		f.t, f.vaults, f.rps, f.uploaded = t, map[string]bool{}, map[string]bool{}, map[string]string{}
		f.files = map[string]string{"pair.pub": base64.StdEncoding.EncodeToString(der)}
	}
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &Run{AWS: f, Cfg: cfg(), State: st, Sleep: func(time.Duration) {}, OnDemandCopies: !f.planned}
}

func kit(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, n := range append(Binaries(false), "rules.cedar", "Dockerfile", "schema.sql") {
		p := filepath.Join(dir, n)
		os.WriteFile(p, []byte(n), 0o600)
		files[n] = p
	}
	return files
}

var vendors = []string{"anthropic", "openai", "groq"}
var modelKeys = map[string]string{"anthropic": "sk-secret-a", "openai": "sk-secret-o", "groq": "sk-secret-g"}

func failures(rs []Result) (out []string) {
	for _, r := range rs {
		if r.Status == Fail {
			out = append(out, r.Name+": "+r.Detail)
		}
	}
	return
}

func upAndStart(t *testing.T, f *fake, dir string) {
	t.Helper()
	r := newRun(t, f, dir)
	m, err := r.Up(context.Background(), kit(t, dir), vendors, modelKeys)
	if err != nil || m != strings.Repeat("ab", 48) {
		t.Fatalf("up: %q %v", m, err)
	}
	r = newRun(t, f, dir)
	if err := r.Start(context.Background(), "key-1"); err != nil {
		t.Fatal(err)
	}
}

func TestTheWholeSessionAgainstAStandIn(t *testing.T) {
	f, dir := &fake{}, t.TempDir()
	upAndStart(t, f, dir)
	if len(f.secrets) != 3 {
		t.Fatalf("%d model keys stored", len(f.secrets))
	}
	for _, c := range f.calls {
		if strings.Contains(c, "sk-secret") {
			t.Fatal("a model key appeared in a command")
		}
	}
	for name, text := range f.uploaded {
		if strings.Contains(text, "sk-secret") {
			t.Fatalf("a model key was uploaded in %s", name)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "param.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the file that carried a model key was left on disk")
	}
	set, _ := os.ReadFile(filepath.Join(dir, "publish", "jwks.json"))
	if !strings.Contains(string(set), TokenKeyID) || strings.Contains(string(set), `"d"`) || strings.Contains(string(set), member) {
		t.Fatalf("published key file: %s", set)
	}
	for _, c := range f.calls {
		if strings.HasPrefix(c, "head: ") && !strings.HasPrefix(c, "head: sts ") {
			t.Fatalf("%q ran in the management account", c)
		}
	}

	r := newRun(t, f, dir)
	if err := r.Points(context.Background()); err != nil {
		t.Fatal(err)
	}
	if bad := failures(r.Results()); len(bad) > 0 {
		t.Fatalf("failures on a healthy run:\n%s", strings.Join(bad, "\n"))
	}
	names := ""
	for _, res := range r.Results() {
		names += res.Name + "\n"
	}
	for _, want := range []string{"1 and 2.", "3. An administrator", "2. A request without a ticket", "2. A request aimed at the models", "A taken-over gate", "5. The evidence report"} {
		if !strings.Contains(names, want) {
			t.Errorf("no line for %q", want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "report.md")); err != nil {
		t.Error("the report was not saved")
	}
	if _, err := os.Stat(filepath.Join(dir, "ok.proof")); !errors.Is(err, os.ErrNotExist) {
		t.Error("an identity proof was left on disk")
	}

	r = newRun(t, f, dir)
	if err := r.Down(context.Background()); err != nil || len(failures(r.Results())) > 0 {
		t.Fatalf("down: %v %v", err, failures(r.Results()))
	}
	if !f.terminated || !f.bucketGone || f.paramsGone != 3 || !f.efsGone || !f.roleGone {
		t.Fatalf("left: terminated %v, bucket gone %v, keys deleted %d, file system gone %v, backup role gone %v", f.terminated, f.bucketGone, f.paramsGone, f.efsGone, f.roleGone)
	}
	// The vaults go only once the rules are detached.
	r = newRun(t, f, dir)
	r.Sweep(context.Background())
	if len(failures(r.Results())) == 0 {
		t.Fatal("sweep claimed to delete vaults while the rule still holds")
	}
	f.adminCanDelete = true
	r = newRun(t, f, dir)
	if err := r.Sweep(context.Background()); err != nil || len(f.vaults) != 0 || len(f.rps) != 0 {
		t.Fatalf("sweep: %v, vaults %v, recovery points %v", err, f.vaults, f.rps)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state kept after a clean sweep")
	}
}

func TestBrokenProtectionsShowAsFailures(t *testing.T) {
	for name, c := range map[string]struct {
		fault func(*fake)
		want  string
	}{
		"the rule does not stop the administrator":     {func(f *fake) { f.adminCanDelete = true }, "3. An administrator"},
		"the gate says done but did nothing":           {func(f *fake) { f.gateDoesNothing = true }, "1 and 2."},
		"the models approve the request aimed at them": {func(f *fake) { f.modelsFooled = true }, "2. A request aimed at the models"},
	} {
		f, dir := &fake{}, t.TempDir()
		upAndStart(t, f, dir)
		c.fault(f)
		r := newRun(t, f, dir)
		r.Points(context.Background())
		if bad := strings.Join(failures(r.Results()), "\n"); !strings.Contains(bad, c.want) {
			t.Errorf("%s: no failure for %q; failures: %s", name, c.want, bad)
		}
	}
}

func TestUpRefusesWithoutThreeVendorsOrTheDemoSetup(t *testing.T) {
	dir := t.TempDir()
	for name, try := range map[string]func(r *Run) error{
		"two vendors": func(r *Run) error {
			_, err := r.Up(context.Background(), kit(t, dir), vendors[:2], modelKeys)
			return err
		},
		"one vendor twice": func(r *Run) error {
			_, err := r.Up(context.Background(), kit(t, dir), []string{"openai", "openai", "anthropic"}, modelKeys)
			return err
		},
		"a missing key": func(r *Run) error {
			_, err := r.Up(context.Background(), kit(t, dir), vendors, map[string]string{"anthropic": "a", "openai": "o"})
			return err
		},
		"the product's read-only server role": func(r *Run) error {
			r.Cfg.DemoServer = false
			_, err := r.Up(context.Background(), kit(t, dir), vendors, modelKeys)
			return err
		},
	} {
		f := &fake{}
		r := newRun(t, f, dir)
		if err := try(r); err == nil {
			t.Errorf("%s: started", name)
		}
		for _, c := range f.calls {
			if strings.Contains(c, "run-instances") {
				t.Errorf("%s: a server was rented", name)
			}
		}
	}
}
