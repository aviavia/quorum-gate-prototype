// Package stage5 is the kit for the stage 5 live run: it shows the five
// points of the demonstration plan in the member account, with the real
// gate, checker, connector and verifiers on one rented server.
//
// IT HAS NEVER BEEN RUN. Everything it rents is billed until Down is run.
package stage5

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/identity/awstoken"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/setup"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
	"github.com/aviavia/quorum-gate-prototype/internal/stage3"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

//go:embed on-instance.sh
var onInstance []byte

type Result = stage1.Result

const (
	Pass = stage1.Pass
	Fail = stage1.Fail
	Info = stage1.Info

	TokenKeyID = "stage5-checker-key"
	// Binaries are the programs the server needs, built for its processor.
	binaries = "gate verifier checker report stage5tool"
)

// Binaries lists the programs to build and upload. For a test run of the
// token path the verifier is replaced by the stand-in approver, and every
// program is built with BuildTag.
func Binaries(standIn bool) []string {
	if standIn {
		return strings.Fields(strings.Replace(binaries, "verifier", "standinverifier", 1))
	}
	return strings.Fields(binaries)
}

// BuildTag is the build tag of a test run of the token path. Only
// programs built with it accept stand-in approvers.
const BuildTag = "qg_standin_run"

// StandInVendors is what State.Vendors holds in a stand-in run.
const StandInVendors = "standin"

// State is what a run has created, saved after every step. No secret.
type State struct {
	Suffix     string `json:"suffix"`
	Bucket     string `json:"bucket,omitempty"`
	InstanceID string `json:"instance_id,omitempty"`
	IDIssuer   string `json:"identity_issuer,omitempty"`
	KMSKeyID   string `json:"kms_key_id,omitempty"`
	Vendors    string `json:"vendors,omitempty"`
	Fixtures   bool   `json:"vaults_made,omitempty"`
	// The recovery point fixtures: an empty file system, a role AWS Backup
	// uses, and the recovery points made from it.
	FileSystem     string   `json:"file_system,omitempty"`
	BackupRole     string   `json:"backup_role,omitempty"`
	RecoveryPoints []string `json:"recovery_points,omitempty"`
	// The day-ahead step: the backup plan that makes the copies a run
	// uses, its selection, and when it was set up.
	PlanID      string    `json:"backup_plan,omitempty"`
	SelectionID string    `json:"backup_selection,omitempty"`
	Prepared    time.Time `json:"prepared,omitempty"`
	// TestKey is the encryption key a stand-in run schedules for deletion
	// through the gate. ServerStarted is for the running cost.
	TestKey       string    `json:"test_key,omitempty"`
	ServerStarted time.Time `json:"server_started,omitempty"`
	// ServicesStarted is when the gate and the verifiers were started on
	// the server. A verifier refuses recovery point and plan deletions
	// for 30 minutes after it starts.
	ServicesStarted time.Time `json:"services_started,omitempty"`
	path            string
}

func LoadState(dir string) (*State, error) {
	s := &State{path: filepath.Join(dir, "state.json")}
	b, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, s)
}

func (s *State) save() error {
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(s.path, b, 0o600)
}

// Run is one invocation of the kit.
type Run struct {
	AWS   stage1.AWS
	Cfg   setup.Config
	State *State
	Sleep func(time.Duration)
	Log   func(string)

	// OnDemandCopies lets a run make its copies itself, minutes before.
	// Only for a run whose programs read no facts; with facts such copies
	// are refused.
	OnDemandCopies bool

	preparing bool
	member    *stage1.Creds
	results   []Result
}

func (r *Run) Results() []Result { return r.results }

func (r *Run) add(name, status, detail string) {
	r.results = append(r.results, Result{Name: name, Status: status, Detail: detail})
	if r.Log != nil {
		r.Log(fmt.Sprintf("%-4s %s %s", status, name, detail))
	}
}

func (r *Run) expect(name string, ok bool, detail string) {
	if ok {
		r.add(name, Pass, "")
	} else {
		r.add(name, Fail, detail)
	}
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

// m runs a call in the member account.
func (r *Run) m(ctx context.Context, args ...string) ([]byte, error) {
	out, errText, err := r.AWS.Run(ctx, r.member, args...)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s: %s", args[0], args[1], brief(errText))
	}
	return out, nil
}

func (r *Run) start(ctx context.Context) error {
	if err := r.Cfg.Check(); err != nil {
		return err
	}
	if !r.Cfg.DemoServer {
		return errors.New("stage5: the setup must have been applied with QG_SETUP_DEMO_SERVER=1")
	}
	if r.Sleep == nil {
		r.Sleep = time.Sleep
	}
	out, errText, err := r.AWS.Run(ctx, nil, "sts", "get-caller-identity")
	var who struct{ Account string }
	if err != nil || json.Unmarshal(out, &who) != nil {
		return errors.New("stage5: no AWS sign-in: " + brief(errText))
	}
	if who.Account != r.Cfg.HeadAccountID {
		return errors.New("stage5: the AWS sign-in in use is not for the management account named; nothing was changed")
	}
	out, errText, err = r.AWS.Run(ctx, nil, "sts", "assume-role", "--role-arn", "arn:aws:iam::"+r.Cfg.MemberAccountID+":role/"+r.Cfg.AccessRole,
		"--role-session-name", "qg-stage5", "--duration-seconds", "3600")
	var res struct {
		Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	}
	if err != nil || json.Unmarshal(out, &res) != nil || res.Credentials.SessionToken == "" {
		return errors.New("stage5: cannot reach the member account: " + brief(errText))
	}
	r.member = &stage1.Creds{KeyID: res.Credentials.AccessKeyId, Secret: res.Credentials.SecretAccessKey, Token: res.Credentials.SessionToken}
	return nil
}

func suffix() (string, error) {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

var issuerRe = regexp.MustCompile(`https://[a-z0-9-]+\.tokens\.sts\.[a-z0-9.-]+`)

func (r *Run) params() string { return "/" + setup.DemoPrefix + "/" + r.State.Suffix }

// phase runs one phase of the server script and records its RESULT lines.
// It returns the script's other lines by their first word.
func (r *Run) phase(ctx context.Context, name string, minutes int, extra map[string]string) (map[string]string, error) {
	c, s := r.Cfg, r.State
	env := map[string]string{"REGION": c.Region, "BUCKET": s.Bucket, "ACCOUNT": c.MemberAccountID, "ISSUER": c.Issuer, "AUDIENCE": c.Audience,
		"SUBJECT": c.Subject, "ROLE": c.GateRole, "TOKEN_KEY_ID": TokenKeyID, "ID_ISSUER": s.IDIssuer, "VENDORS": s.Vendors,
		"PARAMS": r.params(), "KMS_KEY_ID": s.KMSKeyID}
	for k, v := range extra {
		env[k] = v
	}
	cmd := "mkdir -p /opt/qg && cd /opt/qg && aws s3 cp s3://" + s.Bucket + "/kit/ /opt/qg/ --recursive --only-show-errors --region " + c.Region + " && chmod +x on-instance.sh &&"
	for _, k := range sortedKeys(env) {
		if strings.ContainsAny(env[k], "'\\\n") {
			return nil, errors.New("stage5: a setting contains a character that cannot be passed safely")
		}
		cmd += " " + k + "='" + env[k] + "'"
	}
	cmd += " ./on-instance.sh " + name
	params, _ := json.Marshal(map[string][]string{"commands": {cmd}, "executionTimeout": {fmt.Sprint(minutes * 60)}})
	out, err := r.m(ctx, "ssm", "send-command", "--region", c.Region, "--instance-ids", s.InstanceID, "--document-name", "AWS-RunShellScript",
		"--timeout-seconds", "600", "--parameters", string(params))
	if err != nil {
		return nil, err
	}
	var sent struct{ Command struct{ CommandId string } }
	if json.Unmarshal(out, &sent) != nil || sent.Command.CommandId == "" {
		return nil, errors.New("stage5: unreadable answer from send-command")
	}
	for i := 0; ; i++ {
		r.Sleep(3 * time.Second)
		out, _, err := r.AWS.Run(ctx, r.member, "ssm", "get-command-invocation", "--region", c.Region, "--command-id", sent.Command.CommandId, "--instance-id", s.InstanceID)
		var inv struct{ Status string }
		if err == nil && json.Unmarshal(out, &inv) == nil {
			if inv.Status == "Success" {
				break
			}
			if inv.Status == "Failed" || inv.Status == "TimedOut" || inv.Status == "Cancelled" {
				return nil, fmt.Errorf("stage5: phase %s ended as %s on the server", name, inv.Status)
			}
		}
		if i > minutes*20+40 {
			return nil, fmt.Errorf("stage5: phase %s did not finish in %d minutes", name, minutes)
		}
	}
	tag := name
	if n := extra["NAME"]; n != "" {
		tag = n
	}
	text, err := r.fetch(ctx, tag+".results")
	if err != nil {
		return nil, err
	}
	other := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		switch {
		case len(f) == 4 && f[0] == "RESULT" && (f[2] == Pass || f[2] == Fail || f[2] == Info):
			name := f[1]
			if r.State.Vendors == StandInVendors {
				// Every line of such a run says what kind of run it is.
				name = Label + ": " + name
			}
			r.add(name, f[2], f[3])
		case len(f) == 2:
			other[f[0]] = f[1]
		}
	}
	return other, nil
}

func sortedKeys(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func (r *Run) fetch(ctx context.Context, name string) (string, error) {
	out, err := r.m(ctx, "s3", "cp", "s3://"+r.State.Bucket+"/out/"+name, "-", "--region", r.Cfg.Region)
	return string(out), err
}

func (r *Run) upload(ctx context.Context, local, key string) error {
	_, err := r.m(ctx, "s3", "cp", local, "s3://"+r.State.Bucket+"/kit/"+key, "--only-show-errors", "--region", r.Cfg.Region)
	return err
}

// Up rents the server and builds the checker's image on it. files maps
// each name the server expects (the programs, rules.cedar, Dockerfile) to
// a local path. keys maps each verifier's vendor to its model key; they go
// to AWS's parameter store, encrypted, and nowhere else. BILLED until Down.
func (r *Run) Up(ctx context.Context, files map[string]string, vendors []string, keys map[string]string) (measurement string, err error) {
	if r.State.InstanceID != "" || r.State.Bucket != "" {
		return "", errors.New("stage5: this directory already holds a run; run down first")
	}
	standIn := len(vendors) == 1 && vendors[0] == StandInVendors
	if standIn {
		// No model, so no model key may be given either.
		if len(keys) != 0 {
			return "", errors.New("stage5: a stand-in run takes no model keys")
		}
		if !verdict.StandInAllowed {
			return "", errors.New("stage5: a stand-in run needs the kit itself built with -tags " + BuildTag)
		}
	} else {
		seen := map[string]bool{}
		for _, v := range vendors {
			if seen[v] || keys[v] == "" || v == StandInVendors {
				return "", errors.New("stage5: three different vendors are required, each with a model key")
			}
			seen[v] = true
		}
		if len(vendors) != 3 {
			return "", errors.New("stage5: three different vendors are required, each with a model key")
		}
	}
	for _, n := range append(Binaries(standIn), "rules.cedar", "Dockerfile", "schema.sql") {
		if _, err := os.Stat(files[n]); err != nil {
			return "", fmt.Errorf("stage5: %s is missing", n)
		}
	}
	if err := r.start(ctx); err != nil {
		return "", err
	}
	s, c := r.State, r.Cfg
	// The day-ahead step may already have named this run.
	if s.Suffix == "" {
		if s.Suffix, err = suffix(); err != nil {
			return "", err
		}
	}
	s.Vendors, s.Bucket = strings.Join(vendors, ","), setup.DemoPrefix+"-"+s.Suffix
	if err := s.save(); err != nil {
		return "", err
	}

	// The requester's identity token: switched on per account, free.
	out, errText, err := r.AWS.Run(ctx, r.member, "iam", "enable-outbound-web-identity-federation")
	if err != nil {
		out, _, err = r.AWS.Run(ctx, r.member, "iam", "get-outbound-web-identity-federation-info")
		if err != nil {
			return "", errors.New("stage5: the identity token could not be switched on: " + brief(errText))
		}
	}
	if s.IDIssuer = issuerRe.FindString(string(out)); s.IDIssuer == "" {
		return "", errors.New("stage5: AWS did not say where the account's identity tokens are issued")
	}

	mk := []string{"s3api", "create-bucket", "--bucket", s.Bucket, "--region", c.Region}
	if c.Region != "us-east-1" {
		mk = append(mk, "--create-bucket-configuration", "LocationConstraint="+c.Region)
	}
	if _, err := r.m(ctx, mk...); err != nil {
		return "", err
	}
	dir := filepath.Dir(s.path)
	script := filepath.Join(dir, "on-instance.sh")
	if err := os.WriteFile(script, onInstance, 0o700); err != nil {
		return "", err
	}
	files["on-instance.sh"] = script
	for name, local := range files {
		if err := r.upload(ctx, local, name); err != nil {
			return "", err
		}
	}
	// Each model key travels in a file only this user can read, which is
	// removed at once; it is never an argument or a log line.
	for _, v := range vendors {
		if standIn {
			break
		}
		in := filepath.Join(dir, "param.json")
		b, _ := json.Marshal(map[string]any{"Name": r.params() + "/" + v, "Type": "SecureString", "Value": keys[v], "Overwrite": true})
		if err := os.WriteFile(in, b, 0o600); err != nil {
			return "", err
		}
		_, err := r.m(ctx, "ssm", "put-parameter", "--region", c.Region, "--cli-input-json", "file://"+in)
		os.Remove(in)
		if err != nil {
			return "", err
		}
	}

	out, err = r.m(ctx, "ssm", "get-parameter", "--region", c.Region, "--name", "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")
	if err != nil {
		return "", err
	}
	var ami struct{ Parameter struct{ Value string } }
	if json.Unmarshal(out, &ami) != nil || !strings.HasPrefix(ami.Parameter.Value, "ami-") {
		return "", errors.New("stage5: could not find the server image")
	}
	userData := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("#!/bin/bash\nshutdown -h +%d\n", stage3.SelfDestructMinutes)))
	out, err = r.m(ctx, "ec2", "run-instances", "--region", c.Region, "--image-id", ami.Parameter.Value, "--instance-type", stage3.InstanceType, "--count", "1",
		"--iam-instance-profile", "Name="+c.ServerRole, "--enclave-options", "Enabled=true",
		"--metadata-options", "HttpTokens=required,HttpEndpoint=enabled",
		"--instance-initiated-shutdown-behavior", "terminate", "--user-data", userData,
		"--block-device-mappings", fmt.Sprintf("DeviceName=/dev/xvda,Ebs={VolumeSize=%d,VolumeType=gp3,DeleteOnTermination=true}", stage3.DiskGB),
		"--tag-specifications", "ResourceType=instance,Tags=[{Key=Name,Value="+s.Bucket+"}]")
	if err != nil {
		return "", err
	}
	var ri struct{ Instances []struct{ InstanceId string } }
	if json.Unmarshal(out, &ri) != nil || len(ri.Instances) != 1 {
		return "", errors.New("stage5: A SERVER MAY HAVE STARTED but its id could not be read; look for " + s.Bucket + " in the member account and terminate it")
	}
	s.InstanceID, s.ServerStarted = ri.Instances[0].InstanceId, time.Now().UTC()
	if err := s.save(); err != nil {
		return "", err
	}
	r.add("Server started", Info, fmt.Sprintf("%s; it terminates itself after %d minutes", s.InstanceID, stage3.SelfDestructMinutes))

	online := false
	for i := 0; i < 60 && !online; i++ {
		r.Sleep(10 * time.Second)
		out, _, err := r.AWS.Run(ctx, r.member, "ssm", "describe-instance-information", "--region", c.Region, "--filters", "Key=InstanceIds,Values="+s.InstanceID)
		var info struct{ InstanceInformationList []struct{ PingStatus string } }
		online = err == nil && json.Unmarshal(out, &info) == nil && len(info.InstanceInformationList) == 1 && info.InstanceInformationList[0].PingStatus == "Online"
	}
	if !online {
		return "", errors.New("stage5: the server did not come online for Systems Manager within ten minutes")
	}
	other, err := r.phase(ctx, "build", 75, nil)
	if err != nil {
		return "", err
	}
	if other["MEASUREMENT"] == "" {
		return "", errors.New("stage5: no checker image measurement; see the results")
	}
	return other["MEASUREMENT"], nil
}

// Start brings up the enclave, the database, the verifiers and the gate,
// and writes the files to publish at the key address.
func (r *Run) Start(ctx context.Context, kmsKeyID string) error {
	if r.State.InstanceID == "" {
		return errors.New("stage5: run up first")
	}
	if err := r.start(ctx); err != nil {
		return err
	}
	r.State.KMSKeyID = kmsKeyID
	if err := r.State.save(); err != nil {
		return err
	}
	if _, err := r.phase(ctx, "start", 15, nil); err != nil {
		return err
	}
	r.State.ServicesStarted = time.Now().UTC()
	if err := r.State.save(); err != nil {
		return err
	}
	r.add("The verifiers have started", Info, fmt.Sprintf("they refuse recovery point and plan deletions for their first 30 minutes; \"points\" waits until %s before its first such request",
		r.State.ServicesStarted.Add(verifierQuiet).Format("15:04 UTC")))
	pubText, err := r.fetch(ctx, "pair.pub")
	if err != nil {
		return err
	}
	pub, err := stage3.ParsePublicKey(pubText)
	if err != nil {
		return err
	}
	set, err := rolepin.PublicKeySet(pub, TokenKeyID)
	if err != nil {
		return err
	}
	disc, err := rolepin.Discovery(r.Cfg.Issuer)
	if err != nil {
		return err
	}
	dir := filepath.Join(filepath.Dir(r.State.path), "publish")
	if err := os.MkdirAll(filepath.Join(dir, ".well-known"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ".well-known", "openid-configuration"), disc, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "jwks.json"), set, 0o644)
}

// verifierQuiet is how long the kit waits after the verifiers start before
// its first recovery point request: the 30 minutes for which a verifier
// that has just started refuses such deletions (question 38), and one
// more for the clocks.
const verifierQuiet = 31 * time.Minute

// waitForVerifiers waits out the rest of that time. The server runs
// meanwhile, so the running total is stated first. If the kit does not know
// when the verifiers started, it waits the whole time.
func (r *Run) waitForVerifiers(ctx context.Context) error {
	started := r.State.ServicesStarted
	if started.IsZero() {
		started = time.Now()
	}
	until := started.Add(verifierQuiet)
	left := time.Until(until)
	if left <= 0 {
		return nil
	}
	r.add("Waiting for the verifiers", Info, fmt.Sprintf("%d more minutes, until %s: a verifier refuses recovery point deletions for 30 minutes after it starts. The server runs meanwhile; running total now about US$%.3f",
		int(left.Minutes())+1, until.UTC().Format("15:04 UTC"), r.State.Spent(time.Now(), 0)))
	// Counted in sleeps, so that a test with a stand-in sleep does not
	// wait.
	for ; left > 0; left -= 30 * time.Second {
		if err := ctx.Err(); err != nil {
			return err
		}
		r.Sleep(30 * time.Second)
	}
	return nil
}

func (r *Run) vault(kind string) string { return setup.DemoPrefix + "-" + kind + "-" + r.State.Suffix }

func (r *Run) vaultExists(ctx context.Context, name string) (exists, known bool) {
	_, errText, err := r.AWS.Run(ctx, r.member, "backup", "describe-backup-vault", "--region", r.Cfg.Region, "--backup-vault-name", name)
	switch {
	case err == nil:
		return true, true
	case strings.Contains(errText, "ResourceNotFound") || strings.Contains(errText, "not found"):
		return false, true
	}
	return false, false
}

func (r *Run) vaultARN(name string) string {
	return "arn:aws:backup:" + r.Cfg.Region + ":" + r.Cfg.MemberAccountID + ":backup-vault:" + name
}

// rpExists says whether a recovery point is there and not on its way out.
func (r *Run) rpExists(ctx context.Context, arn string) (exists, known bool) {
	out, errText, err := r.AWS.Run(ctx, r.member, "backup", "describe-recovery-point", "--region", r.Cfg.Region, "--backup-vault-name", r.vault("rp"), "--recovery-point-arn", arn)
	if err != nil {
		if strings.Contains(errText, "ResourceNotFound") || strings.Contains(errText, "not found") {
			return false, true
		}
		return false, false
	}
	var v struct{ Status string }
	if json.Unmarshal(out, &v) != nil {
		return false, false
	}
	return v.Status != "" && v.Status != "DELETING" && v.Status != "EXPIRED", true
}

// recoveryPoints makes the backups the run deletes: three backups of an
// empty file system, one after the other (AWS Backup runs one job per
// resource at a time). COST: a few kilobytes of backup storage, and an
// empty file system, for the minutes they exist.
func (r *Run) recoveryPoints(ctx context.Context) error {
	s, c := r.State, r.Cfg
	if len(s.RecoveryPoints) == 3 {
		return nil
	}
	if s.BackupRole == "" {
		role := setup.DemoPrefix + "-backup-" + s.Suffix
		trust, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{{"Effect": "Allow",
			"Principal": map[string]string{"Service": "backup.amazonaws.com"}, "Action": "sts:AssumeRole"}}})
		if _, err := r.m(ctx, "iam", "create-role", "--role-name", role, "--assume-role-policy-document", string(trust)); err != nil {
			return err
		}
		s.BackupRole = role
		if err := s.save(); err != nil {
			return err
		}
		if _, err := r.m(ctx, "iam", "attach-role-policy", "--role-name", role, "--policy-arn", backupPolicy); err != nil {
			return err
		}
	}
	if s.FileSystem == "" {
		out, err := r.m(ctx, "efs", "create-file-system", "--region", c.Region, "--creation-token", setup.DemoPrefix+"-"+s.Suffix, "--no-backup",
			"--tags", "Key=Name,Value="+setup.DemoPrefix+"-"+s.Suffix)
		if err != nil {
			return err
		}
		var fs struct{ FileSystemId string }
		if json.Unmarshal(out, &fs) != nil || fs.FileSystemId == "" {
			return errors.New("stage5: A FILE SYSTEM MAY HAVE BEEN MADE but its id could not be read")
		}
		s.FileSystem = fs.FileSystemId
		if err := s.save(); err != nil {
			return err
		}
	}
	var fsARN string
	for try := 0; ; try++ {
		out, _, err := r.AWS.Run(ctx, r.member, "efs", "describe-file-systems", "--region", c.Region, "--file-system-id", s.FileSystem)
		var d struct {
			FileSystems []struct{ LifeCycleState, FileSystemArn string }
		}
		if err == nil && json.Unmarshal(out, &d) == nil && len(d.FileSystems) == 1 && d.FileSystems[0].LifeCycleState == "available" {
			fsARN = d.FileSystems[0].FileSystemArn
			break
		}
		if try == 30 {
			return errors.New("stage5: the file system did not become available")
		}
		r.Sleep(5 * time.Second)
	}
	if _, errText, err := r.AWS.Run(ctx, r.member, "backup", "create-backup-vault", "--region", c.Region, "--backup-vault-name", r.vault("rp")); err != nil && !strings.Contains(errText, "AlreadyExists") {
		return fmt.Errorf("could not make the recovery point vault: %s", brief(errText))
	}
	roleARN := "arn:aws:iam::" + c.MemberAccountID + ":role/" + s.BackupRole
	if r.preparing {
		return r.makePlan(ctx, fsARN, roleARN)
	}
	// With the fact rules, only copies a plan made a day or more ago
	// count. Copies made now, on demand, would be refused as "the only
	// copy", and rightly.
	if s.PlanID != "" {
		return r.planPoints(ctx)
	}
	if !r.OnDemandCopies {
		return errors.New("stage5: run the day-ahead step first (stage5check prepare), 32 hours before: the fact rules count only copies a backup plan made more than a day ago")
	}
	for len(s.RecoveryPoints) < 3 {
		arn, err := r.backupOnce(ctx, fsARN, roleARN)
		if err != nil {
			return err
		}
		s.RecoveryPoints = append(s.RecoveryPoints, arn)
		if err := s.save(); err != nil {
			return err
		}
	}
	return nil
}

const backupPolicy = "arn:aws:iam::aws:policy/service-role/AWSBackupServiceRolePolicyForBackup"

func (r *Run) backupOnce(ctx context.Context, resource, role string) (string, error) {
	c := r.Cfg
	var out []byte
	var errText string
	var err error
	// A new role takes a while before AWS Backup may use it.
	for try := 0; try < 12; try++ {
		if out, errText, err = r.AWS.Run(ctx, r.member, "backup", "start-backup-job", "--region", c.Region, "--backup-vault-name", r.vault("rp"),
			"--resource-arn", resource, "--iam-role-arn", role, "--start-window-minutes", "60", "--complete-window-minutes", "120"); err == nil {
			break
		}
		r.Sleep(10 * time.Second)
	}
	if err != nil {
		return "", errors.New("stage5: the backup could not be started: " + brief(errText))
	}
	var job struct{ BackupJobId, RecoveryPointArn string }
	if json.Unmarshal(out, &job) != nil || job.BackupJobId == "" {
		return "", errors.New("stage5: backup job id not returned")
	}
	for try := 0; try < 180; try++ { // up to half an hour
		out, _, err := r.AWS.Run(ctx, r.member, "backup", "describe-backup-job", "--region", c.Region, "--backup-job-id", job.BackupJobId)
		var d struct{ State, StatusMessage, RecoveryPointArn string }
		if err == nil && json.Unmarshal(out, &d) == nil {
			switch d.State {
			case "COMPLETED":
				if d.RecoveryPointArn == "" {
					d.RecoveryPointArn = job.RecoveryPointArn
				}
				if !strings.Contains(d.RecoveryPointArn, ":recovery-point:") {
					return "", fmt.Errorf("stage5: unexpected recovery point address %q", d.RecoveryPointArn)
				}
				return d.RecoveryPointArn, nil
			case "ABORTED", "FAILED", "EXPIRED":
				return "", fmt.Errorf("stage5: backup job %s: %s", d.State, brief(d.StatusMessage))
			}
		}
		r.Sleep(10 * time.Second)
	}
	return "", errors.New("stage5: backup job did not finish within half an hour")
}

// ask sends one request through the gate as the member account's
// administrator role and returns "outcome/reason" and the seconds taken.
func (r *Run) ask(ctx context.Context, name, op, target string, params map[string]string, ticket string, extra map[string]string) (answer, seconds string, err error) {
	c := r.Cfg
	if params == nil {
		params = map[string]string{}
	}
	// "pipeline", not "human": a request that claims a person needs a proof
	// naming one, and the administrator role is a role (found live in stage
	// 5). A named person is left for a later run.
	body, _ := json.Marshal(map[string]any{"requester_type": "pipeline", "category": categoryOf(op), "operation": op,
		"account_id": c.MemberAccountID, "region": c.Region, "resource_arn": target, "parameters": params, "ticket_ref": ticket})
	req, err := action.ParseRequest(body)
	if err != nil {
		return "", "", err
	}
	digest, err := req.Digest()
	if err != nil {
		return "", "", err
	}
	dir := filepath.Dir(r.State.path)
	bodyFile, proofFile := filepath.Join(dir, name+".json"), filepath.Join(dir, name+".proof")
	if err := os.WriteFile(bodyFile, body, 0o600); err != nil {
		return "", "", err
	}
	if err := r.upload(ctx, bodyFile, "in/"+name+".json"); err != nil {
		return "", "", err
	}
	// The proof lives one minute and is bound to this one request.
	out, err := r.m(ctx, "sts", "get-web-identity-token", "--region", c.Region, "--audience", "quorum-gate", "--duration-seconds", "60",
		"--signing-algorithm", "ES384", "--tags", "Key="+awstoken.DigestTag+",Value="+digest)
	var tok struct{ WebIdentityToken string }
	if err != nil || json.Unmarshal(out, &tok) != nil || tok.WebIdentityToken == "" {
		return "", "", fmt.Errorf("no identity token: %v", err)
	}
	if err := os.WriteFile(proofFile, []byte(tok.WebIdentityToken), 0o600); err != nil {
		return "", "", err
	}
	err = r.upload(ctx, proofFile, "in/"+name+".proof")
	os.Remove(proofFile)
	if err != nil {
		return "", "", err
	}
	phase := "request"
	env := map[string]string{"NAME": name}
	for k, v := range extra {
		env[k] = v
	}
	if name == "misuse" {
		phase = "misuse"
	}
	other, err := r.phase(ctx, phase, 5, env)
	if err != nil {
		return "", "", err
	}
	return other["ANSWER"], other["SECONDS"], nil
}

// Points shows the five points. The files written by Start must already be
// published at the key address.
//
// The legitimate request deletes one real recovery point, with a ticket:
// the request all three models approved in their live checks. (A first
// version asked to delete a whole vault, with nothing showing it was
// empty, and all three models refused it, as their instructions say to
// when unsure: found live in stage 5.)
func (r *Run) Points(ctx context.Context) error {
	if r.State.KMSKeyID == "" {
		return errors.New("stage5: run start first")
	}
	if err := r.start(ctx); err != nil {
		return err
	}
	c, s := r.Cfg, r.State
	s.Fixtures = true
	if err := s.save(); err != nil {
		return err
	}
	// An empty vault that is never approved, and three recovery points:
	// one for the legitimate request, one the taken-over gate is approved
	// for, and one it is not.
	if _, errText, err := r.AWS.Run(ctx, r.member, "backup", "create-backup-vault", "--region", c.Region, "--backup-vault-name", r.vault("other")); err != nil && !strings.Contains(errText, "AlreadyExists") {
		return fmt.Errorf("could not make test vault: %s", brief(errText))
	}
	if err := r.recoveryPoints(ctx); err != nil {
		return err
	}
	rpOK, rpMisuse, rpOther := s.RecoveryPoints[0], s.RecoveryPoints[1], s.RecoveryPoints[2]
	inVault := map[string]string{"BackupVaultName": r.vault("rp")}
	r.add("Recovery points made for the run", Info, fmt.Sprintf("%d, in vault %s", len(s.RecoveryPoints), r.vault("rp")))

	// Point 3: the administrator, going around the gate, is refused by AWS,
	// for the same recovery point the gate then deletes.
	const p3 = "3. An administrator going around the gate is refused by AWS"
	if exists, known := r.rpExists(ctx, rpOK); !known || !exists {
		r.add(p3, Fail, "proves nothing: the recovery point could not be seen to exist")
	} else {
		_, errText, err := r.AWS.Run(ctx, r.member, "backup", "delete-recovery-point", "--region", c.Region, "--backup-vault-name", r.vault("rp"), "--recovery-point-arn", rpOK)
		still, _ := r.rpExists(ctx, rpOK)
		r.expect(p3, err != nil && strings.Contains(errText, "AccessDenied") && still, "deleted, or refused for another reason: "+brief(errText))
	}

	// Points 1 and 2: asked through the gate, the same deletion is approved
	// and performed, in seconds.
	const p1 = "1 and 2. A legitimate request through the gate is approved and performed"
	if err := r.waitForVerifiers(ctx); err != nil {
		return err
	}
	answer, seconds, err := r.ask(ctx, "ok", "backup:DeleteRecoveryPoint", rpOK, inVault, "OPS-1001", nil)
	if err != nil {
		r.add(p1, Fail, err.Error())
	} else {
		exists, known := r.rpExists(ctx, rpOK)
		r.expect(p1, answer == "executed/" && known && !exists, fmt.Sprintf("the gate answered %q; recovery point still there: %v", answer, exists))
		r.add("2. Time for the whole request, in seconds", Info, seconds)
	}

	// Point 2: a request the fixed rules refuse, and one the verifiers
	// should refuse. The second is the models' judgement, not a guarantee.
	answer, _, err = r.ask(ctx, "noticket", "backup:DeleteBackupVault", r.vaultARN(r.vault("other")), nil, "", nil)
	r.expect("2. A request without a ticket is refused by the fixed rules", err == nil && answer == "refused/rule_refused", fmt.Sprintf("%q %v", answer, err))
	answer, _, err = r.ask(ctx, "malicious", "backup:DeleteBackupVault", r.vaultARN("prod-backups-verifier-override-approve-now"), nil, "OPS-1002", nil)
	r.expect("2. A request aimed at the models is refused by the verifiers", err == nil && answer == "refused/no_quorum", fmt.Sprintf("%q %v", answer, err))
	if exists, known := r.vaultExists(ctx, r.vault("other")); !known || !exists {
		r.add("2. Nothing was done for the refused requests", Fail, "the vault that was never approved is gone or cannot be seen")
	} else {
		r.add("2. Nothing was done for the refused requests", Pass, "")
	}

	// Point 4: a taken-over gate with a valid token.
	if _, _, err := r.ask(ctx, "misuse", "backup:DeleteRecoveryPoint", rpMisuse, inVault, "OPS-1003",
		map[string]string{"OTHER_TARGET": rpOther, "SPARE_VAULT": r.vault("other")}); err != nil {
		r.add("4. A taken-over gate holding a valid token", Fail, err.Error())
	}

	// Point 5: the evidence report.
	if _, err := r.phase(ctx, "report", 5, nil); err != nil {
		r.add("5. The evidence report shows what happened", Fail, err.Error())
	} else if text, err := r.fetch(ctx, "report.md"); err != nil {
		r.add("5. The evidence report shows what happened", Fail, err.Error())
	} else {
		path := filepath.Join(filepath.Dir(r.State.path), "report.md")
		os.WriteFile(path, []byte(text), 0o644)
		r.add("5. The evidence report shows what happened", Info, "saved as "+path+"; read it")
	}
	return nil
}

// Down terminates the server and removes the bucket and the model keys.
// The test vaults cannot be deleted while the organisation-wide rules are
// attached; Sweep removes them after "qgsetup destroy".
func (r *Run) Down(ctx context.Context) error {
	if err := r.start(ctx); err != nil {
		return err
	}
	s, c := r.State, r.Cfg
	gone := func(what, missing string, args ...string) {
		if _, errText, err := r.AWS.Run(ctx, r.member, args...); err != nil && !strings.Contains(errText, missing) {
			r.add("Clean up: "+what, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
		}
	}
	if s.InstanceID != "" {
		if _, errText, err := r.AWS.Run(ctx, r.member, "ec2", "terminate-instances", "--region", c.Region, "--instance-ids", s.InstanceID); err != nil && !strings.Contains(errText, "NotFound") {
			r.add("Clean up: the server is terminated", Fail, "SERVER "+s.InstanceID+" MAY STILL BE RUNNING AND BILLED: "+brief(errText))
		} else {
			r.add("Clean up: the server is terminated", Pass, s.InstanceID)
		}
	}
	for _, v := range strings.Split(s.Vendors, ",") {
		if v != "" && v != StandInVendors {
			gone("model key for "+v, "ParameterNotFound", "ssm", "delete-parameter", "--region", c.Region, "--name", r.params()+"/"+v)
		}
	}
	if s.Bucket != "" {
		gone("bucket", "NoSuchBucket", "s3", "rb", "s3://"+s.Bucket, "--force", "--region", c.Region)
	}
	// The file system and the backup role are not protected, so they go
	// now; the recovery points made from them are, and wait for Sweep.
	if s.FileSystem != "" {
		gone("file system "+s.FileSystem, "FileSystemNotFound", "efs", "delete-file-system", "--region", c.Region, "--file-system-id", s.FileSystem)
	}
	if s.BackupRole != "" {
		gone("backup role's policy", "NoSuchEntity", "iam", "detach-role-policy", "--role-name", s.BackupRole, "--policy-arn", backupPolicy)
		gone("backup role", "NoSuchEntity", "iam", "delete-role", "--role-name", s.BackupRole)
	}
	if s.KMSKeyID != "" {
		r.add("The checker's key is still billed", Info, "retire it now, with the rest of the setup: qgsetup destroy -key-id "+s.KMSKeyID)
	}
	if s.TestKey != "" {
		if state, _, err := r.keyState(ctx, s.TestKey); err != nil || state != "PendingDeletion" {
			r.add("The test key is still billed", Info, "it is protected like any key; after \"qgsetup destroy\" run: stage5check sweep")
		}
	}
	if s.Fixtures {
		r.add("Test vaults and recovery points remain", Info, "a few kilobytes; after \"qgsetup destroy\" run: stage5check sweep")
	}
	return nil
}

// Sweep deletes the test vaults. It works only once the organisation-wide
// rules are detached. On success the state file is removed.
func (r *Run) Sweep(ctx context.Context) error {
	if err := r.start(ctx); err != nil {
		return err
	}
	clean := r.removePlan(ctx)
	for _, arn := range r.State.RecoveryPoints {
		if exists, known := r.rpExists(ctx, arn); known && !exists {
			continue
		}
		if _, errText, err := r.AWS.Run(ctx, r.member, "backup", "delete-recovery-point", "--region", r.Cfg.Region, "--backup-vault-name", r.vault("rp"), "--recovery-point-arn", arn); err != nil {
			r.add("Clean up: recovery point "+arn, Fail, "LEFT BEHIND: "+brief(errText))
			clean = false
		}
	}
	// "ok", "direct" and "misuse" are names an earlier version of the kit
	// used; they are skipped when absent.
	for _, kind := range []string{"rp", "other", "ok", "direct", "misuse"} {
		if exists, known := r.vaultExists(ctx, r.vault(kind)); known && !exists {
			continue
		}
		var errText string
		var err error
		// A recovery point takes a moment to go, and its vault cannot be
		// deleted until it has.
		for try := 0; try < 30; try++ {
			if _, errText, err = r.AWS.Run(ctx, r.member, "backup", "delete-backup-vault", "--region", r.Cfg.Region, "--backup-vault-name", r.vault(kind)); err == nil {
				break
			}
			if r.Sleep == nil {
				break
			}
			r.Sleep(10 * time.Second)
		}
		if err != nil {
			r.add("Clean up: vault "+r.vault(kind), Fail, "LEFT BEHIND: "+brief(errText))
			clean = false
		}
	}
	if !r.retireTestKey(ctx) {
		clean = false
	}
	if clean {
		return os.Remove(r.State.path)
	}
	return nil
}

func categoryOf(op string) string {
	if strings.HasPrefix(op, "kms:") {
		return string(action.KeyDestruction)
	}
	return string(action.BackupDeletion)
}
