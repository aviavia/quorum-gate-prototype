package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
	"github.com/aviavia/quorum-gate-prototype/internal/stage3"
)

// PendingDays is the fixed waiting period for retiring the checker's key.
const PendingDays = stage3.PendingDays

func (r *Runner) deletionSession(ctx context.Context) (*stage1.Creds, error) {
	out, errText, err := r.AWS.Run(ctx, r.member, "sts", "assume-role", "--role-arn", "arn:aws:iam::"+r.Cfg.MemberAccountID+":role/"+r.Cfg.DeletionRole,
		"--role-session-name", "qg-setup-key", "--duration-seconds", "900")
	var res struct {
		Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	}
	if err != nil || json.Unmarshal(out, &res) != nil || res.Credentials.SessionToken == "" {
		return nil, errors.New("setup: the deletion role cannot be taken: " + brief(errText))
	}
	return &stage1.Creds{KeyID: res.Credentials.AccessKeyId, Secret: res.Credentials.SecretAccessKey, Token: res.Credentials.SessionToken}, nil
}

// CreateKey makes the checker's key, locked to one enclave image
// (question 18): only that image, on the gate's server, can
// decrypt with it; only the deletion role can retire it; nobody can change
// its policy, this program included.
//
// BILLED from this moment, about one US dollar a month by the hour, until
// RetireKey is run. It needs Avi's yes each time.
//
// It first proves the deletion role can be taken. Once the key exists,
// that role is the only way to delete it.
func (r *Runner) CreateKey(ctx context.Context, imageSha384 string) (string, error) {
	if err := r.start(ctx); err != nil {
		return "", err
	}
	if _, err := r.deletionSession(ctx); err != nil {
		return "", fmt.Errorf("%w; no key was created", err)
	}
	role := func(n string) string { return "arn:aws:iam::" + r.Cfg.MemberAccountID + ":role/" + n }
	policy, err := stage3.KeyPolicy(stage3.KeyPolicyConfig{UseRoleARN: role(r.Cfg.ServerRole), DeletionRoleARN: role(r.Cfg.DeletionRole),
		ImageSha384: imageSha384, PendingDays: PendingDays})
	if err != nil {
		return "", err
	}
	out, errText, err := r.AWS.Run(ctx, r.member, "kms", "create-key", "--region", r.Cfg.Region, "--key-spec", "SYMMETRIC_DEFAULT", "--key-usage", "ENCRYPT_DECRYPT",
		"--no-multi-region", "--bypass-policy-lockout-safety-check", "--description", "Quorum Gate checker key", "--policy", string(policy))
	if err != nil {
		return "", errors.New("setup: the key was not created: " + brief(errText))
	}
	var res struct{ KeyMetadata struct{ KeyId string } }
	if json.Unmarshal(out, &res) != nil || res.KeyMetadata.KeyId == "" {
		return "", errors.New("setup: A KEY WAS CREATED but its id could not be read. Find it in the member account and retire it")
	}
	return res.KeyMetadata.KeyId, nil
}

// RetireKey schedules the key's deletion, which stops its billing. Only
// the deletion role can do this, and only while the gated-operations rule
// is not attached: with the setup in place, use Destroy with the key's id.
func (r *Runner) RetireKey(ctx context.Context, keyID string) error {
	if err := r.start(ctx); err != nil {
		return err
	}
	return r.retire(ctx, keyID)
}

func (r *Runner) retire(ctx context.Context, keyID string) error {
	del, err := r.deletionSession(ctx)
	if err != nil {
		return fmt.Errorf("%w. THE KEY IS STILL BILLED", err)
	}
	_, errText, err := r.AWS.Run(ctx, del, "kms", "schedule-key-deletion", "--region", r.Cfg.Region,
		"--key-id", "arn:aws:kms:"+r.Cfg.Region+":"+r.Cfg.MemberAccountID+":key/"+keyID, "--pending-window-in-days", fmt.Sprint(PendingDays))
	if err != nil && !strings.Contains(errText, "pending deletion") {
		return errors.New("setup: THE KEY IS STILL BILLED; scheduling its deletion failed: " + brief(errText))
	}
	return nil
}
