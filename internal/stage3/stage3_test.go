package stage3

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

const account = "111122223333"

// fakeAWS models the parts of AWS the kit touches. For the key service it
// evaluates the key policy the kit itself generated, the way AWS would:
// nobody may do anything the policy does not give them.
type fakeAWS struct {
	roles    map[string]bool
	policy   map[string]any
	keyID    string
	state    string // Enabled, Disabled, PendingDeletion
	calls    []string
	files    map[string]string // bucket files the "server" left
	uploaded []string
	// faults
	ignorePolicy   bool // the key service allows everything
	noDeletionRole bool // the deletion role cannot be taken
	scheduleBroken bool
	terminated     bool
	bucketGone     bool
}

func arg(args []string, name string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
	}
	return ""
}

var kmsActions = map[string]string{
	"put-key-policy": "kms:PutKeyPolicy", "create-grant": "kms:CreateGrant", "replicate-key": "kms:ReplicateKey",
	"update-primary-region": "kms:UpdatePrimaryRegion", "tag-resource": "kms:TagResource", "create-alias": "kms:CreateAlias",
	"generate-data-key-pair": "kms:GenerateDataKeyPair", "generate-data-key-pair-without-plaintext": "kms:GenerateDataKeyPairWithoutPlaintext",
	"decrypt": "kms:Decrypt", "schedule-key-deletion": "kms:ScheduleKeyDeletion", "cancel-key-deletion": "kms:CancelKeyDeletion",
	"enable-key": "kms:EnableKey", "disable-key": "kms:DisableKey",
}

func has(v any, want string) bool {
	switch x := v.(type) {
	case string:
		return x == want
	case []any:
		for _, e := range x {
			if e == want {
				return true
			}
		}
	}
	return false
}

func (f *fakeAWS) allowed(principal, act string, args []string) bool {
	if f.ignorePolicy {
		return true
	}
	for _, s := range f.policy["Statement"].([]any) {
		st := s.(map[string]any)
		if !has(st["Principal"].(map[string]any)["AWS"], principal) || !has(st["Action"], act) {
			continue
		}
		cond, _ := st["Condition"].(map[string]any)
		ok := true
		for op, kv := range cond {
			for k, v := range kv.(map[string]any) {
				switch {
				case op == "NumericEquals" && k == "kms:ScheduleKeyDeletionPendingWindowInDays":
					ok = ok && arg(args, "--pending-window-in-days") == v
				default:
					ok = false // an attestation condition is never met outside an enclave
				}
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func (f *fakeAWS) Run(_ context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	f.calls = append(f.calls, strings.Join(args[:2], " "))
	fail := func(msg string) ([]byte, string, error) { return nil, msg, errors.New("exit 254") }
	ok := func(v any) ([]byte, string, error) { b, _ := json.Marshal(v); return b, "", nil }
	switch args[0] + " " + args[1] {
	case "sts get-caller-identity":
		return ok(map[string]string{"Account": account})
	case "iam create-role":
		f.roles[arg(args, "--role-name")] = true
		return ok(nil)
	case "iam delete-role":
		delete(f.roles, arg(args, "--role-name"))
		return ok(nil)
	case "sts assume-role":
		name := arg(args, "--role-arn")
		name = name[strings.LastIndex(name, "/")+1:]
		if !f.roles[name] || (f.noDeletionRole && strings.Contains(name, "delete")) {
			return fail("AccessDenied: cannot assume")
		}
		return ok(map[string]any{"Credentials": map[string]string{"AccessKeyId": "k", "SecretAccessKey": "s", "SessionToken": name}})
	case "kms create-key":
		if arg(args, "--policy") == "" || !contains(args, "--bypass-policy-lockout-safety-check") || !contains(args, "--no-multi-region") {
			return fail("ValidationException")
		}
		if err := json.Unmarshal([]byte(arg(args, "--policy")), &f.policy); err != nil {
			return fail("MalformedPolicyDocumentException")
		}
		f.keyID, f.state = "1d9f6b3a-8e2c-4a71-9b0d-5c4e7f2a6b18", "Enabled"
		return ok(map[string]any{"KeyMetadata": map[string]string{"KeyId": f.keyID}})
	case "ssm get-parameter":
		return ok(map[string]any{"Parameter": map[string]string{"Value": "ami-0123456789abcdef0"}})
	case "ec2 run-instances":
		if !contains(args, "Enabled=true") || !contains(args, "terminate") {
			return fail("the server must have enclaves on and terminate on shutdown")
		}
		return ok(map[string]any{"Instances": []map[string]string{{"InstanceId": "i-0abc"}}})
	case "ssm describe-instance-information":
		return ok(map[string]any{"InstanceInformationList": []map[string]string{{"PingStatus": "Online"}}})
	case "ssm send-command":
		return ok(map[string]any{"Command": map[string]string{"CommandId": "c-1"}})
	case "ssm get-command-invocation":
		return ok(map[string]string{"Status": "Success"})
	case "s3 cp":
		if strings.HasPrefix(args[2], "s3://") {
			name := args[2][strings.LastIndex(args[2], "/")+1:]
			return []byte(f.files[name]), "", nil
		}
		f.uploaded = append(f.uploaded, filepath.Base(args[2]))
		return ok(nil)
	case "ec2 terminate-instances":
		f.terminated = true
		return ok(nil)
	case "s3 rb":
		f.bucketGone = true
		return ok(nil)
	case "sts assume-role-with-web-identity":
		if arg(args, "--role-session-name") != "the-action-id" {
			return fail("AccessDenied: session name")
		}
		return ok(nil)
	}
	if args[0] == "kms" {
		act := kmsActions[args[1]]
		principal := "arn:aws:iam::" + account + ":root-admin"
		if creds != nil {
			principal = "arn:aws:iam::" + account + ":role/" + creds.Token
		}
		if act == "" {
			return fail("unknown kms call " + args[1])
		}
		if !f.allowed(principal, act, args) {
			return fail("An error occurred (AccessDeniedException) when calling the operation: not authorized")
		}
		switch act {
		case "kms:ScheduleKeyDeletion":
			if f.scheduleBroken {
				return fail("InternalFailure")
			}
			f.state = "PendingDeletion"
		case "kms:CancelKeyDeletion":
			f.state = "Disabled"
		case "kms:EnableKey":
			f.state = "Enabled"
		case "kms:GenerateDataKeyPairWithoutPlaintext":
			return ok(map[string]string{"PrivateKeyCiphertextBlob": "QUJD"})
		}
		return ok(nil)
	}
	return ok(nil) // other iam and s3api calls succeed
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func newEnv(f *fakeAWS) *Env {
	f.roles = map[string]bool{}
	return &Env{AWS: f, AccountID: account, Region: "us-east-1", Sleep: func(time.Duration) {}}
}

func failures(rs []Result) (out []string) {
	for _, r := range rs {
		if r.Status == Fail {
			out = append(out, r.Name+": "+r.Detail)
		}
	}
	return
}

func TestKeyPolicyGivesTheClosedRoutesToNobody(t *testing.T) {
	c := KeyPolicyConfig{UseRoleARN: "arn:aws:iam::" + account + ":role/use", DeletionRoleARN: "arn:aws:iam::" + account + ":role/del",
		ImageSha384: strings.Repeat("AB", 48), PendingDays: 30}
	p, err := KeyPolicy(c)
	if err != nil {
		t.Fatal(err)
	}
	text := string(p)
	for _, never := range []string{"PutKeyPolicy", "CreateGrant", "ReplicateKey", "UpdatePrimaryRegion", "Tag", "Alias", "kms:*", `"*"}`, `"AWS": "*"`, ":root", "kms:Sign", "kms:Encrypt", `"kms:GenerateDataKeyPair"`, "kms:DisableKey"} {
		if strings.Contains(text, never) {
			t.Errorf("the key policy mentions %s", never)
		}
	}
	if !strings.Contains(text, strings.Repeat("ab", 48)) || !strings.Contains(text, `"kms:ScheduleKeyDeletionPendingWindowInDays": "30"`) {
		t.Error("the image or the waiting period is not pinned")
	}
	bad := []func(*KeyPolicyConfig){
		func(c *KeyPolicyConfig) { c.ImageSha384 = strings.Repeat("0", 96) }, // debug mode's measurement
		func(c *KeyPolicyConfig) { c.ImageSha384 = "abc" },
		func(c *KeyPolicyConfig) { c.DeletionRoleARN = c.UseRoleARN },
		func(c *KeyPolicyConfig) { c.UseRoleARN = "*" },
		func(c *KeyPolicyConfig) { c.PendingDays = 6 },
	}
	for i, change := range bad {
		x := c
		change(&x)
		if _, err := KeyPolicy(x); err == nil {
			t.Errorf("bad config %d accepted", i)
		}
	}
}

func TestKeyCheckPassesOnALockedKeyAndCleansUp(t *testing.T) {
	f := &fakeAWS{}
	rs, err := RunKeyCheck(context.Background(), newEnv(f))
	if err != nil {
		t.Fatal(err)
	}
	if bad := failures(rs); len(bad) > 0 {
		t.Fatalf("failures on a correctly locked key:\n%s", strings.Join(bad, "\n"))
	}
	if len(rs) < 30 {
		t.Fatalf("only %d checks ran", len(rs))
	}
	if f.state != "PendingDeletion" || len(f.roles) != 0 {
		t.Fatalf("left behind: key %s, roles %v", f.state, f.roles)
	}
}

func TestKeyCheckFailsWhenTheKeyServiceIgnoresThePolicy(t *testing.T) {
	f := &fakeAWS{ignorePolicy: true}
	rs, _ := RunKeyCheck(context.Background(), newEnv(f))
	bad := strings.Join(failures(rs), "\n")
	for _, want := range []string{"cannot change the key policy", "cannot create a grant", "cannot decrypt the key pair", "shorter wait", "administrator: cannot schedule deletion"} {
		if !strings.Contains(bad, want) {
			t.Errorf("no failure reported for: %s", want)
		}
	}
	if f.state != "PendingDeletion" {
		t.Fatal("the key was left behind")
	}
}

func TestNoKeyIsCreatedUnlessItCanBeDeleted(t *testing.T) {
	f := &fakeAWS{noDeletionRole: true}
	_, err := RunKeyCheck(context.Background(), newEnv(f))
	if err == nil || f.keyID != "" {
		t.Fatalf("a key was created that nobody could delete (err %v)", err)
	}
	if len(f.roles) != 0 {
		t.Fatalf("roles left: %v", f.roles)
	}
}

func TestRolesAreKeptWhenTheKeyCannotBeRetired(t *testing.T) {
	f := &fakeAWS{scheduleBroken: true}
	rs, _ := RunKeyCheck(context.Background(), newEnv(f))
	if !strings.Contains(strings.Join(failures(rs), "\n"), "KEY LEFT BEHIND AND STILL BILLED") {
		t.Fatal("a key left behind was not reported")
	}
	if len(f.roles) != 2 {
		t.Fatalf("the deletion role was removed while the key still exists: %v", f.roles)
	}
}

func TestWrongAccountCreatesNothing(t *testing.T) {
	f := &fakeAWS{}
	e := newEnv(f)
	e.AccountID = "999900001111"
	if _, err := RunKeyCheck(context.Background(), e); err == nil || len(f.calls) != 1 {
		t.Fatalf("err %v after calls %v", err, f.calls)
	}
}

func pkcs8(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, der
}

func askOver(t *testing.T, d Decrypter) Answer {
	t.Helper()
	a, b := net.Pipe()
	go ServeOne(b, d)
	ans, err := AskEnclave(a, Ask{Region: "us-east-1", Claims: map[string]any{"jti": "the-action-id", "iss": "https://x.example"}, TokenKeyID: TokenKeyID})
	if err != nil {
		t.Fatal(err)
	}
	return ans
}

func TestEnclaveProgramSignsOnlyWhenTheKeyIsReleased(t *testing.T) {
	key, der := pkcs8(t)
	ans := askOver(t, func(Ask) ([]byte, error) { return der, nil })
	if ans.Error != "" || ans.Token == "" {
		t.Fatalf("%+v", ans)
	}
	if strings.Contains(ans.Token, base64.StdEncoding.EncodeToString(der)[:20]) {
		t.Fatal("the answer carries the key")
	}
	if err := VerifyToken(ans.Token, &key.PublicKey); err != nil {
		t.Fatalf("the token is not signed by the released key: %v", err)
	}
	other, _ := pkcs8(t)
	if VerifyToken(ans.Token, &other.PublicKey) == nil {
		t.Fatal("the token verifies under another key")
	}
	if s, err := sessionName(ans.Token); err != nil || s != "the-action-id" {
		t.Fatalf("session name %q, %v", s, err)
	}

	ans = askOver(t, func(Ask) ([]byte, error) { return nil, errors.New("AccessDeniedException") })
	if ans.Token != "" || !strings.Contains(ans.Error, "did not release the key") {
		t.Fatalf("%+v", ans)
	}
	ans = askOver(t, func(Ask) ([]byte, error) { return []byte("not a key"), nil })
	if ans.Token != "" || ans.Error == "" {
		t.Fatalf("%+v", ans)
	}

	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if pub, err := ParsePublicKey(base64.StdEncoding.EncodeToString(pubDER) + "\n"); err != nil || !pub.Equal(&key.PublicKey) {
		t.Fatalf("public key round trip: %v", err)
	}
	if _, err := ParsePublicKey("AAAA"); err == nil {
		t.Fatal("junk accepted as a public key")
	}
}

func TestEnclaveRunFromUpToDown(t *testing.T) {
	key, _ := pkcs8(t)
	pubDER, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	token, err := rolepin.Sign(map[string]any{"jti": "the-action-id"}, key, TokenKeyID)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAWS{files: map[string]string{
		"build.results": "RESULT|Enclave tools installed|PASS|\nRESULT|Two enclave images built, with different measurements|PASS|\nMEASUREMENT|" + strings.Repeat("cd", 48) + "\n",
		"test.results":  "RESULT|The measured image gets the key and signs a token with it|PASS|\nRESULT|A different image does not get the key|FAIL|status 0\nRESULT|Randomness source inside the enclave|INFO|RANDOMNESS: nsm-hwrng\n",
		"token.results": "RESULT|Token minted inside the enclave|PASS|\n",
		"pair.pub":      base64.StdEncoding.EncodeToString(pubDER),
		"token.txt":     token + "\n",
	}}
	e := newEnv(f)
	dir := t.TempDir()
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	st.Issuer = "https://keys.example.org/qg"
	bin := filepath.Join(dir, "stage3enclave")
	os.WriteFile(bin, []byte("binary"), 0o700)
	if err := Up(context.Background(), e, st, bin); err != nil {
		t.Fatal(err)
	}
	bad := failures(e.Results())
	if len(bad) != 1 || !strings.Contains(bad[0], "A different image does not get the key") {
		t.Fatalf("the server's one failed check was not carried through exactly: %v", bad)
	}
	if !strings.Contains(string(mustJSON(f.policy)), strings.Repeat("cd", 48)) {
		t.Fatal("the key was not locked to the measured image")
	}
	if len(f.uploaded) != 2 {
		t.Fatalf("uploaded %v", f.uploaded)
	}
	set, err := os.ReadFile(filepath.Join(dir, "publish", "jwks.json"))
	if err != nil || !strings.Contains(string(set), TokenKeyID) || strings.Contains(string(set), account) || strings.Contains(string(set), `"d"`) {
		t.Fatalf("published key file: %s, %v", set, err)
	}
	saved, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if !strings.Contains(string(saved), "i-0abc") || !strings.Contains(string(saved), f.keyID) {
		t.Fatalf("state not saved: %s", saved)
	}
	if err := Up(context.Background(), e, st, bin); err == nil {
		t.Fatal("a second run was started in the same directory")
	}

	// A fresh process, as the command would be.
	e2 := &Env{AWS: f, AccountID: account, Region: "us-east-1", Sleep: func(time.Duration) {}}
	st2, _ := LoadState(dir)
	if err := Token(context.Background(), e2, st2); err != nil {
		t.Fatal(err)
	}
	if bad := failures(e2.Results()); len(bad) > 0 {
		t.Fatalf("token step: %v", bad)
	}

	e3 := &Env{AWS: f, AccountID: account, Region: "us-east-1", Sleep: func(time.Duration) {}}
	st3, _ := LoadState(dir)
	if err := Down(context.Background(), e3, st3); err != nil {
		t.Fatal(err)
	}
	if bad := failures(e3.Results()); len(bad) > 0 {
		t.Fatalf("down: %v", bad)
	}
	if !f.terminated || !f.bucketGone || f.state != "PendingDeletion" || len(f.roles) != 0 {
		t.Fatalf("left behind: terminated %v, bucket gone %v, key %s, roles %v", f.terminated, f.bucketGone, f.state, f.roles)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("state file kept after a clean removal")
	}
}

func TestDownKeepsTheStateWhenTheKeyIsLeft(t *testing.T) {
	f := &fakeAWS{scheduleBroken: true}
	e := newEnv(f)
	f.roles["qg-stage3-use-x"], f.roles["qg-stage3-delete-x"] = true, true
	dir := t.TempDir()
	st, _ := LoadState(dir)
	st.Suffix, st.InstanceID, st.Bucket = "x", "i-0abc", "b"
	st.Key = LockedKey{KeyID: "k", UseRole: "qg-stage3-use-x", DeletionRole: "qg-stage3-delete-x"}
	f.policy = map[string]any{"Statement": []any{}}
	f.ignorePolicy = true
	st.save()
	if err := Down(context.Background(), e, st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(failures(e.Results()), "\n"), "KEY LEFT BEHIND") || !f.roles["qg-stage3-delete-x"] {
		t.Fatal("a key that could not be retired was not reported, or its deletion role was removed")
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatal("the state file was removed although something is left")
	}
	if !f.terminated {
		t.Fatal("the server was not terminated")
	}
}

func mustJSON(v any) []byte { b, _ := json.Marshal(v); return b }
