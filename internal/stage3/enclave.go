package stage3

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

//go:embed on-instance.sh
var onInstance []byte

// What the live enclave test rents. Prices are from memory and must be
// confirmed on AWS's price pages before Avi approves the run.
const (
	InstanceType = "m6g.large" // two processors, 8 GB; burstable types cannot run enclaves
	DiskGB       = 30
	// SelfDestructMinutes: the server shuts itself down, which terminates
	// it, this long after starting, whatever else happens.
	SelfDestructMinutes = 360

	Audience   = "quorum-gate-stage3"
	Subject    = "quorum-gate-stage3-checker"
	TokenKeyID = "stage3-enclave-key"
)

// State is what a run has created, saved after every step so that "down"
// can remove it even if "up" stopped half way. It holds no secret.
type State struct {
	Suffix     string    `json:"suffix"`
	Issuer     string    `json:"issuer"`
	Bucket     string    `json:"bucket,omitempty"`
	Profile    string    `json:"instance_profile,omitempty"`
	InstanceID string    `json:"instance_id,omitempty"`
	Key        LockedKey `json:"key"`
	PinRole    string    `json:"token_role,omitempty"`
	Provider   bool      `json:"token_issuer_registered,omitempty"`
	path       string
}

// LoadState reads a state file; a missing file is an empty state.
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

func (e *Env) pin(s *State) rolepin.Config {
	return rolepin.Config{AccountID: e.AccountID, Issuer: s.Issuer, Audience: Audience, Subject: Subject, RoleName: "qg-stage3-token-" + s.Suffix}
}

// phase runs one phase of the on-server script and records its results. It
// returns the script's non-result lines, such as the image measurement.
func (e *Env) phase(ctx context.Context, s *State, name string, minutes int) (map[string]string, error) {
	p := e.pin(s)
	env := map[string]string{"REGION": e.Region, "BUCKET": s.Bucket, "ACCOUNT": e.AccountID, "KEY_ID": s.Key.KeyID,
		"ISSUER": s.Issuer, "AUDIENCE": Audience, "SUBJECT": Subject, "ROLE": p.RoleName, "TOKEN_KEY_ID": TokenKeyID}
	cmd := "mkdir -p /opt/qg && cd /opt/qg && aws s3 cp s3://" + s.Bucket + "/kit/ /opt/qg/ --recursive --region " + e.Region +
		" && chmod +x on-instance.sh stage3enclave &&"
	for _, k := range []string{"REGION", "BUCKET", "ACCOUNT", "KEY_ID", "ISSUER", "AUDIENCE", "SUBJECT", "ROLE", "TOKEN_KEY_ID"} {
		if strings.ContainsAny(env[k], "'\\\n") {
			return nil, errors.New("stage3: a setting contains a character that cannot be passed safely")
		}
		cmd += " " + k + "='" + env[k] + "'"
	}
	cmd += " ./on-instance.sh " + name
	params, _ := json.Marshal(map[string][]string{"commands": {cmd}, "executionTimeout": {fmt.Sprint(minutes * 60)}})
	out, err := e.op(ctx, "ssm", "send-command", "--region", e.Region, "--instance-ids", s.InstanceID, "--document-name", "AWS-RunShellScript",
		"--timeout-seconds", "600", "--parameters", string(params))
	if err != nil {
		return nil, err
	}
	var sent struct{ Command struct{ CommandId string } }
	if json.Unmarshal(out, &sent) != nil || sent.Command.CommandId == "" {
		return nil, errors.New("stage3: unreadable answer from send-command")
	}
	deadline := minutes*60/5 + 24
	for i := 0; ; i++ {
		e.Sleep(5 * time.Second)
		out, _, err := e.AWS.Run(ctx, nil, "ssm", "get-command-invocation", "--region", e.Region, "--command-id", sent.Command.CommandId, "--instance-id", s.InstanceID)
		var inv struct{ Status string }
		if err == nil && json.Unmarshal(out, &inv) == nil {
			if inv.Status == "Success" {
				break
			}
			if inv.Status == "Failed" || inv.Status == "TimedOut" || inv.Status == "Cancelled" {
				return nil, fmt.Errorf("stage3: phase %s ended as %s on the server; its log is s3://%s/out/%s.log if it got that far", name, inv.Status, s.Bucket, name)
			}
		}
		if i > deadline {
			return nil, fmt.Errorf("stage3: phase %s did not finish in %d minutes", name, minutes)
		}
	}
	text, err := e.fetch(ctx, s, name+".results")
	if err != nil {
		return nil, err
	}
	extra := map[string]string{}
	for _, line := range strings.Split(text, "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		switch {
		case len(f) == 4 && f[0] == "RESULT" && (f[2] == Pass || f[2] == Fail || f[2] == Info):
			e.add("Enclave: "+f[1], f[2], f[3])
		case len(f) == 2:
			extra[f[0]] = f[1]
		}
	}
	return extra, nil
}

// fetch reads one small file the server left in the bucket.
func (e *Env) fetch(ctx context.Context, s *State, name string) (string, error) {
	out, err := e.op(ctx, "s3", "cp", "s3://"+s.Bucket+"/out/"+name, "-", "--region", e.Region)
	return string(out), err
}

// Up rents the server, builds the enclave images, creates the locked key
// and runs the enclave and key checks. EVERYTHING IT CREATES IS BILLED
// UNTIL "Down" IS RUN. binary is the test program built for the server.
func Up(ctx context.Context, e *Env, s *State, binary string) error {
	if err := e.check(ctx); err != nil {
		return err
	}
	if s.Suffix != "" {
		return errors.New("stage3: this directory already holds a run; run down first")
	}
	if _, err := rolepin.Discovery(s.Issuer); err != nil {
		return err
	}
	sfx, err := suffix()
	if err != nil {
		return err
	}
	more, err := suffix()
	if err != nil {
		return err
	}
	s.Suffix = sfx
	if err := s.save(); err != nil {
		return err
	}

	// A private bucket carries the kit to the server and the results back.
	s.Bucket = "qg-stage3-" + sfx + more
	if err := s.save(); err != nil {
		return err
	}
	mk := []string{"s3api", "create-bucket", "--bucket", s.Bucket, "--region", e.Region}
	if e.Region != "us-east-1" {
		mk = append(mk, "--create-bucket-configuration", "LocationConstraint="+e.Region)
	}
	if _, err := e.op(ctx, mk...); err != nil {
		return err
	}
	script := filepath.Join(filepath.Dir(s.path), "on-instance.sh")
	if err := os.WriteFile(script, onInstance, 0o700); err != nil {
		return err
	}
	for _, f := range []string{script, binary} {
		if _, err := e.op(ctx, "s3", "cp", f, "s3://"+s.Bucket+"/kit/"+filepath.Base(f), "--region", e.Region); err != nil {
			return err
		}
	}

	// The server's role: reachable by Systems Manager, and its own bucket.
	use, del, err := e.CreateRoles(ctx, sfx)
	s.Key.UseRole, s.Key.DeletionRole = use, del
	if serr := s.save(); err != nil || serr != nil {
		return errors.Join(err, serr)
	}
	bucketPolicy, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{
		{"Effect": "Allow", "Action": []string{"s3:GetObject", "s3:PutObject"}, "Resource": "arn:aws:s3:::" + s.Bucket + "/*"},
		{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::" + s.Bucket},
	}})
	s.Profile = "qg-stage3-" + sfx
	if err := s.save(); err != nil {
		return err
	}
	for _, c := range [][]string{
		{"iam", "attach-role-policy", "--role-name", use, "--policy-arn", "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"},
		{"iam", "put-role-policy", "--role-name", use, "--policy-name", "bucket", "--policy-document", string(bucketPolicy)},
		{"iam", "create-instance-profile", "--instance-profile-name", s.Profile},
		{"iam", "add-role-to-instance-profile", "--instance-profile-name", s.Profile, "--role-name", use},
	} {
		if _, err := e.op(ctx, c...); err != nil {
			return err
		}
	}

	out, err := e.op(ctx, "ssm", "get-parameter", "--region", e.Region, "--name", "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64")
	if err != nil {
		return err
	}
	var ami struct{ Parameter struct{ Value string } }
	if json.Unmarshal(out, &ami) != nil || !strings.HasPrefix(ami.Parameter.Value, "ami-") {
		return errors.New("stage3: could not find the server image")
	}
	userData := base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("#!/bin/bash\nshutdown -h +%d\n", SelfDestructMinutes)))
	var last error
	for try := 0; try < 8 && s.InstanceID == ""; try++ {
		e.Sleep(10 * time.Second) // a new instance profile takes a while to be usable
		out, err := e.op(ctx, "ec2", "run-instances", "--region", e.Region, "--image-id", ami.Parameter.Value, "--instance-type", InstanceType, "--count", "1",
			"--iam-instance-profile", "Name="+s.Profile, "--enclave-options", "Enabled=true",
			"--metadata-options", "HttpTokens=required,HttpEndpoint=enabled",
			"--instance-initiated-shutdown-behavior", "terminate", "--user-data", userData,
			"--block-device-mappings", fmt.Sprintf("DeviceName=/dev/xvda,Ebs={VolumeSize=%d,VolumeType=gp3,DeleteOnTermination=true}", DiskGB),
			"--tag-specifications", "ResourceType=instance,Tags=[{Key=Name,Value=qg-stage3-"+sfx+"}]")
		if err != nil {
			last = err
			continue
		}
		var ri struct{ Instances []struct{ InstanceId string } }
		if json.Unmarshal(out, &ri) != nil || len(ri.Instances) != 1 {
			return errors.New("stage3: A SERVER MAY HAVE STARTED but its id could not be read; look for qg-stage3-" + sfx + " in the console and terminate it")
		}
		s.InstanceID = ri.Instances[0].InstanceId
		if err := s.save(); err != nil {
			return err
		}
	}
	if s.InstanceID == "" {
		return last
	}
	e.add("Enclave: server started", Info, s.InstanceID+", "+InstanceType+"; it terminates itself after "+fmt.Sprint(SelfDestructMinutes)+" minutes")

	online := false
	for i := 0; i < 60 && !online; i++ {
		e.Sleep(10 * time.Second)
		out, _, err := e.AWS.Run(ctx, nil, "ssm", "describe-instance-information", "--region", e.Region, "--filters", "Key=InstanceIds,Values="+s.InstanceID)
		var info struct{ InstanceInformationList []struct{ PingStatus string } }
		online = err == nil && json.Unmarshal(out, &info) == nil && len(info.InstanceInformationList) == 1 && info.InstanceInformationList[0].PingStatus == "Online"
	}
	if !online {
		return errors.New("stage3: the server did not come online for Systems Manager within ten minutes")
	}

	extra, err := e.phase(ctx, s, "build", 75)
	if err != nil {
		return err
	}
	measurement := extra["MEASUREMENT"]
	if measurement == "" {
		return errors.New("stage3: no enclave image measurement; see the build results")
	}
	k, err := e.CreateLockedKey(ctx, use, del, measurement)
	s.Key = k
	if serr := s.save(); err != nil || serr != nil {
		return errors.Join(err, serr)
	}
	if _, err := e.phase(ctx, s, "test", 20); err != nil {
		return err
	}
	if err := e.CheckLockedKey(ctx, k); err != nil {
		return err
	}

	// The public half, to publish so that AWS can check the enclave's token.
	pubText, err := e.fetch(ctx, s, "pair.pub")
	if err != nil {
		return err
	}
	pub, err := ParsePublicKey(pubText)
	if err != nil {
		return err
	}
	set, err := rolepin.PublicKeySet(pub, TokenKeyID)
	if err != nil {
		return err
	}
	disc, _ := rolepin.Discovery(s.Issuer)
	dir := filepath.Join(filepath.Dir(s.path), "publish")
	if err := os.MkdirAll(filepath.Join(dir, ".well-known"), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, ".well-known", "openid-configuration"), disc, 0o644); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "jwks.json"), set, 0o644)
}

// Token checks that AWS accepts a token signed inside the enclave. The
// files written by Up must be published at the issuer address first.
func Token(ctx context.Context, e *Env, s *State) error {
	if err := e.check(ctx); err != nil {
		return err
	}
	if s.InstanceID == "" || s.Key.KeyID == "" {
		return errors.New("stage3: run up first")
	}
	p := e.pin(s)
	trust, err := rolepin.TrustPolicy(p)
	if err != nil {
		return err
	}
	perm, err := rolepin.PermissionPolicy(p)
	if err != nil {
		return err
	}
	s.Provider, s.PinRole = true, p.RoleName
	if err := s.save(); err != nil {
		return err
	}
	for _, c := range [][]string{
		{"iam", "create-open-id-connect-provider", "--url", s.Issuer, "--client-id-list", Audience},
		{"iam", "create-role", "--role-name", p.RoleName, "--assume-role-policy-document", string(trust), "--max-session-duration", "3600"},
		{"iam", "put-role-policy", "--role-name", p.RoleName, "--policy-name", "pinned", "--policy-document", string(perm)},
	} {
		if _, errText, err := e.AWS.Run(ctx, nil, c...); err != nil && !strings.Contains(errText, "EntityAlreadyExists") {
			return fmt.Errorf("aws %s %s: %s", c[0], c[1], brief(errText))
		}
	}
	e.Sleep(15 * time.Second)
	const name = "Enclave: AWS accepts a token signed inside the enclave"
	var why string
	// The token lives one minute, so a slow round is simply tried again.
	for try := 0; try < 3; try++ {
		if _, err := e.phase(ctx, s, "token", 10); err != nil {
			return err
		}
		token, err := e.fetch(ctx, s, "token.txt")
		if err != nil {
			return err
		}
		token = strings.TrimSpace(token)
		session, err := sessionName(token)
		if err != nil {
			return err
		}
		_, errText, err := e.AWS.Run(ctx, nil, "sts", "assume-role-with-web-identity", "--region", e.Region, "--role-arn", p.RoleARN(),
			"--role-session-name", session, "--web-identity-token", token, "--duration-seconds", "900")
		if err == nil {
			e.add(name, Pass, "")
			return nil
		}
		why = brief(errText)
	}
	e.add(name, Fail, why)
	return nil
}

// sessionName reads the session name a token fixes. The token is not
// trusted here; AWS checks it.
func sessionName(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("stage3: the server returned something that is not a token")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	var c struct {
		JTI string `json:"jti"`
	}
	if err != nil || json.Unmarshal(b, &c) != nil || c.JTI == "" {
		return "", errors.New("stage3: unreadable token")
	}
	return c.JTI, nil
}

// Down removes everything a run created and stops all billing. It can be
// run again after a partial failure. It reports anything it could not
// remove.
func Down(ctx context.Context, e *Env, s *State) error {
	if err := e.check(ctx); err != nil {
		return err
	}
	gone := func(what string, missing string, args ...string) {
		if _, errText, err := e.AWS.Run(ctx, nil, args...); err != nil && !strings.Contains(errText, missing) {
			e.add("Clean up: "+what, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
		}
	}
	if s.InstanceID != "" {
		if _, errText, err := e.AWS.Run(ctx, nil, "ec2", "terminate-instances", "--region", e.Region, "--instance-ids", s.InstanceID); err != nil && !strings.Contains(errText, "NotFound") {
			e.add("Clean up: the server is terminated", Fail, "SERVER "+s.InstanceID+" MAY STILL BE RUNNING AND BILLED: "+brief(errText))
		} else {
			e.add("Clean up: the server is terminated", Pass, s.InstanceID)
		}
	}
	retired := e.RetireKey(ctx, s.Key)
	if s.PinRole != "" {
		gone("token role policy", "NoSuchEntity", "iam", "delete-role-policy", "--role-name", s.PinRole, "--policy-name", "pinned")
		gone("token role", "NoSuchEntity", "iam", "delete-role", "--role-name", s.PinRole)
	}
	if s.Provider {
		gone("token issuer registration", "NoSuchEntity", "iam", "delete-open-id-connect-provider", "--open-id-connect-provider-arn", e.pin(s).ProviderARN())
	}
	if use := s.Key.UseRole; use != "" {
		if s.Profile != "" {
			gone("server role from its profile", "NoSuchEntity", "iam", "remove-role-from-instance-profile", "--instance-profile-name", s.Profile, "--role-name", use)
			gone("server profile", "NoSuchEntity", "iam", "delete-instance-profile", "--instance-profile-name", s.Profile)
		}
		gone("server role's managed policy", "NoSuchEntity", "iam", "detach-role-policy", "--role-name", use, "--policy-arn", "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore")
		gone("server role's bucket policy", "NoSuchEntity", "iam", "delete-role-policy", "--role-name", use, "--policy-name", "bucket")
		if retired {
			e.DeleteRoles(ctx, use, s.Key.DeletionRole)
		} else {
			e.add("Clean up: roles", Info, "kept, because the deletion role is the only way to delete the key")
		}
	}
	if s.Bucket != "" {
		gone("bucket", "NoSuchBucket", "s3", "rb", "s3://"+s.Bucket, "--force", "--region", e.Region)
	}
	for _, r := range e.results {
		if r.Status == Fail {
			return nil // keep the state file: something is left
		}
	}
	return os.Remove(s.path)
}
