package stage3

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

// Result and the statuses are the stage 1 kit's.
type Result = stage1.Result

const (
	Pass = stage1.Pass
	Fail = stage1.Fail
	Info = stage1.Info
)

// PendingDays is the fixed waiting period the kit's key policy allows.
const PendingDays = 30

// Env is what every stage 3 step needs.
type Env struct {
	AWS       stage1.AWS
	AccountID string
	Region    string
	Sleep     func(time.Duration)
	Log       func(string)
	results   []Result
}

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
)

func (e *Env) check(ctx context.Context) error {
	if e.AWS == nil || !accountRe.MatchString(e.AccountID) || !regionRe.MatchString(e.Region) {
		return errors.New("stage3: an AWS client, the account and the region are required")
	}
	if e.Sleep == nil {
		e.Sleep = time.Sleep
	}
	out, err := e.op(ctx, "sts", "get-caller-identity")
	if err != nil {
		return err
	}
	var who struct{ Account string }
	if json.Unmarshal(out, &who) != nil || who.Account != e.AccountID {
		return errors.New("stage3: the AWS sign-in in use is not for the account named; nothing was created")
	}
	return nil
}

// Results returns what has been recorded so far.
func (e *Env) Results() []Result { return e.results }

func (e *Env) add(name, status, detail string) {
	e.results = append(e.results, Result{Name: name, Status: status, Detail: detail})
	if e.Log != nil {
		e.Log(fmt.Sprintf("%-4s %s %s", status, name, detail))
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

func (e *Env) op(ctx context.Context, args ...string) ([]byte, error) {
	out, errText, err := e.AWS.Run(ctx, nil, args...)
	if err != nil {
		return nil, fmt.Errorf("aws %s %s: %s", args[0], args[1], brief(errText))
	}
	return out, nil
}

func denied(errText string) bool {
	return strings.Contains(errText, "AccessDenied") || strings.Contains(errText, "not authorized")
}

func (e *Env) mustRefuse(ctx context.Context, name string, c *stage1.Creds, args ...string) {
	_, errText, err := e.AWS.Run(ctx, c, args...)
	switch {
	case err == nil:
		e.add(name, Fail, "AWS allowed it")
	case !denied(errText):
		e.add(name, Fail, "failed, but not as a permission refusal: "+brief(errText))
	default:
		e.add(name, Pass, "")
	}
}

func (e *Env) mustAllow(ctx context.Context, name string, c *stage1.Creds, args ...string) bool {
	var errText string
	for try := 0; try < 4; try++ {
		var err error
		if _, errText, err = e.AWS.Run(ctx, c, args...); err == nil {
			e.add(name, Pass, "")
			return true
		}
		e.Sleep(5 * time.Second)
	}
	e.add(name, Fail, brief(errText))
	return false
}

func suffix() (string, error) {
	b := make([]byte, 4)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (e *Env) roleARN(name string) string { return "arn:aws:iam::" + e.AccountID + ":role/" + name }

// assume returns a session as one of the kit's test roles.
func (e *Env) assume(ctx context.Context, role string) (*stage1.Creds, error) {
	var last error
	for try := 0; try < 6; try++ {
		out, err := e.op(ctx, "sts", "assume-role", "--role-arn", e.roleARN(role), "--role-session-name", "qg-stage3", "--duration-seconds", "900")
		if err == nil {
			var r struct {
				Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
			}
			if json.Unmarshal(out, &r) != nil || r.Credentials.SessionToken == "" {
				return nil, errors.New("stage3: unreadable answer from assume-role")
			}
			return &stage1.Creds{KeyID: r.Credentials.AccessKeyId, Secret: r.Credentials.SecretAccessKey, Token: r.Credentials.SessionToken}, nil
		}
		last = err
		e.Sleep(5 * time.Second)
	}
	return nil, last
}

// testRoleTrust lets the account's own administrators, and a server, take
// the role. Test roles only.
func (e *Env) testRoleTrust() string {
	b, _ := json.Marshal(map[string]any{"Version": "2012-10-17", "Statement": []map[string]any{
		{"Effect": "Allow", "Principal": map[string]any{"AWS": "arn:aws:iam::" + e.AccountID + ":root", "Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
	}})
	return string(b)
}

// LockedKey is a key created with the question 18 policy.
type LockedKey struct {
	KeyID        string `json:"key_id"`
	UseRole      string `json:"use_role"`
	DeletionRole string `json:"deletion_role"`
}

func (e *Env) keyARN(id string) string {
	return "arn:aws:kms:" + e.Region + ":" + e.AccountID + ":key/" + id
}

// CreateRoles makes the two roles the key policy names. They carry no
// permissions of their own: the key policy is what lets them act.
func (e *Env) CreateRoles(ctx context.Context, sfx string) (use, del string, err error) {
	use, del = "qg-stage3-use-"+sfx, "qg-stage3-delete-"+sfx
	for _, name := range []string{use, del} {
		if _, err := e.op(ctx, "iam", "create-role", "--role-name", name, "--assume-role-policy-document", e.testRoleTrust()); err != nil {
			return use, del, err
		}
	}
	return use, del, nil
}

// CreateLockedKey creates the key. BILLED from this moment, about one US
// dollar a month by the hour, until deletion is scheduled. Before creating
// it, it proves that the deletion role can be taken: once the key exists,
// that role is the only way to delete it.
func (e *Env) CreateLockedKey(ctx context.Context, use, del, imageSha384 string) (LockedKey, error) {
	k := LockedKey{UseRole: use, DeletionRole: del}
	if _, err := e.assume(ctx, del); err != nil {
		return k, fmt.Errorf("the deletion role cannot be taken, so no key was created: %w", err)
	}
	policy, err := KeyPolicy(KeyPolicyConfig{UseRoleARN: e.roleARN(use), DeletionRoleARN: e.roleARN(del), ImageSha384: imageSha384, PendingDays: PendingDays})
	if err != nil {
		return k, err
	}
	var last error
	for try := 0; try < 6; try++ {
		// Single-region, no tags, and AWS's lockout check off on purpose.
		out, err := e.op(ctx, "kms", "create-key", "--region", e.Region, "--key-spec", "SYMMETRIC_DEFAULT", "--key-usage", "ENCRYPT_DECRYPT",
			"--no-multi-region", "--bypass-policy-lockout-safety-check", "--description", "quorum-gate stage 3 test key", "--policy", string(policy))
		if err == nil {
			var r struct{ KeyMetadata struct{ KeyId string } }
			if json.Unmarshal(out, &r) != nil || r.KeyMetadata.KeyId == "" {
				return k, errors.New("stage3: a key was created but its id could not be read; find it in the console and schedule its deletion")
			}
			k.KeyID = r.KeyMetadata.KeyId
			return k, nil
		}
		last = err
		// A role made seconds ago may not be known to the key service yet.
		e.Sleep(10 * time.Second)
	}
	return k, last
}

// CheckLockedKey confirms the question 18 finding on a locked key: every
// closed route is refused, to the operator and to the deletion role, and
// deletion, cancelling and resuming work. It leaves the key enabled.
func (e *Env) CheckLockedKey(ctx context.Context, k LockedKey) error {
	arn := e.keyARN(k.KeyID)
	kms := func(args ...string) []string { return append([]string{"kms"}, append(args, "--region", e.Region)...) }
	del, err := e.assume(ctx, k.DeletionRole)
	if err != nil {
		return err
	}
	use, err := e.assume(ctx, k.UseRole)
	if err != nil {
		return err
	}
	open := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:aws:iam::` + e.AccountID + `:root"},"Action":"kms:*","Resource":"*"}]}`
	other := "us-west-2"
	if e.Region == other {
		other = "us-east-1"
	}
	who := []struct {
		name  string
		creds *stage1.Creds
	}{{"an administrator", nil}, {"the deletion role", del}, {"the use role", use}}
	for _, w := range who {
		p := "Locked key, " + w.name + ": "
		e.mustRefuse(ctx, p+"cannot change the key policy", w.creds, kms("put-key-policy", "--key-id", arn, "--policy-name", "default", "--policy", open)...)
		e.mustRefuse(ctx, p+"cannot create a grant", w.creds, kms("create-grant", "--key-id", arn, "--grantee-principal", "arn:aws:iam::"+e.AccountID+":root", "--operations", "Decrypt")...)
		e.mustRefuse(ctx, p+"cannot copy the key to another region", w.creds, kms("replicate-key", "--key-id", arn, "--replica-region", other)...)
		e.mustRefuse(ctx, p+"cannot move the primary region", w.creds, kms("update-primary-region", "--key-id", arn, "--primary-region", other)...)
		e.mustRefuse(ctx, p+"cannot tag the key", w.creds, kms("tag-resource", "--key-id", arn, "--tags", "TagKey=qg,TagValue=x")...)
		e.mustRefuse(ctx, p+"cannot give the key an alias", w.creds, kms("create-alias", "--alias-name", "alias/qg-stage3-"+k.KeyID[:8], "--target-key-id", arn)...)
		e.mustRefuse(ctx, p+"cannot get a key pair in the clear", w.creds, kms("generate-data-key-pair", "--key-id", arn, "--key-pair-spec", "ECC_NIST_P256")...)
	}
	e.mustRefuse(ctx, "Locked key, an administrator: cannot schedule deletion", nil, kms("schedule-key-deletion", "--key-id", arn, "--pending-window-in-days", fmt.Sprint(PendingDays))...)
	e.mustRefuse(ctx, "Locked key, an administrator: cannot disable the key", nil, kms("disable-key", "--key-id", arn)...)
	e.mustRefuse(ctx, "Locked key, the use role: cannot schedule deletion", use, kms("schedule-key-deletion", "--key-id", arn, "--pending-window-in-days", fmt.Sprint(PendingDays))...)

	// Outside the enclave, the use role can make a key pair but never read it.
	out, errText, err := e.AWS.Run(ctx, use, kms("generate-data-key-pair-without-plaintext", "--key-id", arn, "--key-pair-spec", "ECC_NIST_P256")...)
	var pair struct{ PrivateKeyCiphertextBlob string }
	if err != nil || json.Unmarshal(out, &pair) != nil || pair.PrivateKeyCiphertextBlob == "" {
		e.add("Locked key, the use role: can make a key pair that is not returned in the clear", Fail, brief(errText))
	} else {
		e.add("Locked key, the use role: can make a key pair that is not returned in the clear", Pass, "")
		e.mustRefuse(ctx, "Locked key, the use role: cannot decrypt the key pair outside the enclave", use, kms("decrypt", "--key-id", arn, "--ciphertext-blob", pair.PrivateKeyCiphertextBlob)...)
		e.mustRefuse(ctx, "Locked key, an administrator: cannot decrypt the key pair", nil, kms("decrypt", "--key-id", arn, "--ciphertext-blob", pair.PrivateKeyCiphertextBlob)...)
	}

	e.mustRefuse(ctx, "Locked key, the deletion role: cannot schedule deletion with a shorter wait", del, kms("schedule-key-deletion", "--key-id", arn, "--pending-window-in-days", "7")...)
	if e.mustAllow(ctx, "Locked key, the deletion role: can schedule deletion with the fixed wait", del, kms("schedule-key-deletion", "--key-id", arn, "--pending-window-in-days", fmt.Sprint(PendingDays))...) {
		if e.mustAllow(ctx, "Locked key, the deletion role: can cancel the deletion", del, kms("cancel-key-deletion", "--key-id", arn)...) {
			e.mustAllow(ctx, "Locked key, the deletion role: can re-enable the key", del, kms("enable-key", "--key-id", arn)...)
		}
	}
	return nil
}

// RetireKey schedules the key's deletion, which stops its billing. It is
// the one clean-up step that only the deletion role can do.
func (e *Env) RetireKey(ctx context.Context, k LockedKey) bool {
	const name = "Clean up: the key is scheduled for deletion and no longer billed"
	if k.KeyID == "" {
		return true
	}
	del, err := e.assume(ctx, k.DeletionRole)
	if err != nil {
		e.add(name, Fail, "KEY LEFT BEHIND AND STILL BILLED. Only role "+k.DeletionRole+" can delete it: "+err.Error())
		return false
	}
	_, errText, err := e.AWS.Run(ctx, del, "kms", "schedule-key-deletion", "--key-id", e.keyARN(k.KeyID), "--pending-window-in-days", fmt.Sprint(PendingDays), "--region", e.Region)
	if err != nil && !strings.Contains(errText, "pending deletion") {
		e.add(name, Fail, "KEY LEFT BEHIND AND STILL BILLED. Only role "+k.DeletionRole+" can delete it: "+brief(errText))
		return false
	}
	e.add(name, Pass, "")
	return true
}

// DeleteRoles removes the two test roles. Call it only after RetireKey has
// succeeded: without the deletion role nobody can delete the key.
func (e *Env) DeleteRoles(ctx context.Context, names ...string) {
	for _, n := range names {
		if _, errText, err := e.AWS.Run(ctx, nil, "iam", "delete-role", "--role-name", n); err != nil && !strings.Contains(errText, "NoSuchEntity") {
			e.add("Clean up: role "+n, Fail, "LEFT BEHIND, remove by hand: "+brief(errText))
		}
	}
}

// dummyMeasurement stands in for an enclave image in the key-only check.
var dummyMeasurement = strings.Repeat("ab", 48)

// RunKeyCheck is the stand-alone check of question 18. COST: one key for
// the minutes the check takes, a fraction of a US cent.
func RunKeyCheck(ctx context.Context, e *Env) ([]Result, error) {
	if err := e.check(ctx); err != nil {
		return nil, err
	}
	sfx, err := suffix()
	if err != nil {
		return nil, err
	}
	use, del, err := e.CreateRoles(ctx, sfx)
	clean := context.WithoutCancel(ctx)
	if err != nil {
		e.DeleteRoles(clean, use, del)
		return e.results, err
	}
	k, err := e.CreateLockedKey(ctx, use, del, dummyMeasurement)
	if err == nil {
		err = e.CheckLockedKey(ctx, k)
	}
	// The roles are kept if the key could not be retired: the deletion
	// role is then the only way left to delete it.
	if e.RetireKey(clean, k) {
		e.DeleteRoles(clean, use, del)
	}
	return e.results, err
}
