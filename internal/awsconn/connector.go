// Package awsconn is the AWS connector: it performs one approved action.
//
// It asks the checker for the token, exchanges the token with AWS for a
// session on the privileged role, and makes the one call. It holds no
// standing permission to do any of the gated operations. What the session
// may do is fixed by AWS from what the checker wrote into the token, not by
// anything here: a faulty or taken-over connector can do only the approved
// operation on the approved target.
//
// Before asking for a token it confirms that the target exists, with
// read-only rights that are separate from the privileged role. Two things
// seen live on 2026-12-19 make this necessary: AWS Backup answers "access
// denied" for a vault that does not exist, and AWS's key service checks
// that a key exists before it applies an organisation-wide rule. Without
// the check, a refusal from AWS could not be told apart from a missing
// target.
package awsconn

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Signer is the checker, as seen from outside the enclave.
type Signer interface {
	Token(ctx context.Context, a action.RawAction, verdicts []verdict.Verdict) (string, error)
}

// Session is one short-lived set of credentials for the privileged role.
// It lives in memory only.
type Session struct{ KeyID, Secret, Token string }

// Call is one AWS operation on one target.
type Call struct {
	// Op is the AWS action, such as "backup:DeleteBackupVault".
	Op     string
	Region string
	// Target is the full address of what the call acts on.
	Target string
	// Params are the further values the call needs, by AWS's own names.
	Params map[string]string
}

// AWS is the part of AWS the connector uses. The real one is in sdk.go.
type AWS interface {
	// Exists reports whether the action's target exists, using the
	// server's own read-only rights. An error means it could not tell.
	Exists(ctx context.Context, c Call) (bool, error)
	// PlanSelections lists the ids of a backup plan's selections, with the
	// server's own read-only rights.
	PlanSelections(ctx context.Context, region, planID string) ([]string, error)
	// Exchange trades the checker's token for a session on the role.
	Exchange(ctx context.Context, region, roleARN, sessionName, token string) (Session, error)
	// Do makes one call with the session. Denied is true when AWS refused
	// it for lack of permission.
	Do(ctx context.Context, s Session, c Call) (denied bool, err error)
}

// Outcome is a way an approved action can end without being performed. Its
// Reason is a fixed word for the decision log.
type Outcome struct{ reason, text string }

func (o *Outcome) Error() string  { return o.text }
func (o *Outcome) Reason() string { return o.reason }

var (
	// ErrTargetNotFound: the target does not exist. No token was asked for.
	ErrTargetNotFound error = &Outcome{"target_not_found", "the target does not exist"}
	// ErrCannotConfirm: the connector could not tell whether the target
	// exists, so it went no further.
	ErrCannotConfirm error = &Outcome{"target_unconfirmed", "could not confirm that the target exists"}
	// ErrCheckerRefused: the checker did not accept the verdicts.
	ErrCheckerRefused error = &Outcome{"checker_refused", "the checker refused"}
	// ErrRefusedByAWS: the target exists and AWS refused the call.
	ErrRefusedByAWS error = &Outcome{"aws_refused", "AWS refused the call on an existing target"}
)

// Connector performs approved actions in the accounts it is configured for.
type Connector struct {
	signer Signer
	aws    AWS
	// roleName, issuer and so on are not secrets; they must match what the
	// checker's image holds, or AWS refuses the token.
	roleName string
	accounts map[string]bool
	refused  func(error) bool
}

// Config is what a connector needs.
type Config struct {
	Signer   Signer
	AWS      AWS
	RoleName string
	Accounts []string
	// CheckerRefused reports whether a Signer error is a refusal rather
	// than a fault. Optional.
	CheckerRefused func(error) bool
}

// New checks the configuration.
func New(c Config) (*Connector, error) {
	if c.Signer == nil || c.AWS == nil {
		return nil, errors.New("connector: needs the checker and AWS")
	}
	if len(c.Accounts) == 0 {
		return nil, errors.New("connector: no account")
	}
	// The check on the role name is rolepin's.
	if _, err := rolepin.OrgRule(c.RoleName); err != nil {
		return nil, fmt.Errorf("connector: %w", err)
	}
	accounts := map[string]bool{}
	for _, a := range c.Accounts {
		if len(a) != 12 || strings.Trim(a, "0123456789") != "" {
			return nil, errors.New("connector: invalid account")
		}
		accounts[a] = true
	}
	if c.CheckerRefused == nil {
		c.CheckerRefused = func(error) bool { return false }
	}
	return &Connector{signer: c.Signer, aws: c.AWS, roleName: c.RoleName, accounts: accounts, refused: c.CheckerRefused}, nil
}

// plan builds the calls for an action: the read that confirms the target
// and the one call that performs it.
func plan(a action.RawAction) (Call, error) {
	tags, err := rolepin.Tags(a)
	if err != nil {
		return Call{}, err
	}
	c := Call{Op: a.Operation, Region: a.Region, Target: a.ResourceARN, Params: map[string]string{}}
	switch a.Operation {
	case "backup:DeleteBackupVault":
		c.Params["BackupVaultName"] = strings.TrimPrefix(tags[rolepin.TagTarget], "backup-vault:")
	case "backup:DeleteBackupPlan":
		c.Params["BackupPlanId"] = strings.TrimPrefix(tags[rolepin.TagTarget], "backup-plan:")
	case "backup:DeleteRecoveryPoint":
		v := a.Parameters["BackupVaultName"]
		if v == "" {
			return Call{}, errors.New("deleting a recovery point needs the name of its vault")
		}
		c.Params["BackupVaultName"] = v
	case "kms:DisableKey":
	case action.OpScheduleKeyDeletion:
		c.Params[action.ParamPendingWindow] = a.Parameters[action.ParamPendingWindow]
	default:
		return Call{}, errors.New("no call is known for this operation")
	}
	return c, nil
}

// Execute performs one approved action. It implements the gate's Executor.
// The fingerprint is not used: the checker computes it again from the
// action.
func (c *Connector) Execute(ctx context.Context, a action.RawAction, _ string, verdicts []verdict.Verdict) error {
	if !c.accounts[a.AccountID] {
		return errors.New("connector: the action is for an account this gate does not serve")
	}
	call, err := plan(a)
	if err != nil {
		return fmt.Errorf("connector: %w", err)
	}

	// 1. The target must be seen to exist before anything else happens.
	exists, err := c.aws.Exists(ctx, call)
	if err != nil {
		return ErrCannotConfirm
	}
	if !exists {
		return ErrTargetNotFound
	}
	// AWS deletes a plan only after its selections. They are read now,
	// because the privileged session cannot read.
	var selections []string
	if a.Operation == "backup:DeleteBackupPlan" {
		if selections, err = c.aws.PlanSelections(ctx, a.Region, call.Params["BackupPlanId"]); err != nil {
			return ErrCannotConfirm
		}
	}

	// 2. The checker decides, and signs only for this action.
	token, err := c.signer.Token(ctx, a, verdicts)
	if err != nil {
		if c.refused(err) {
			return ErrCheckerRefused
		}
		return errors.New("connector: no token from the checker")
	}

	// 3. AWS turns the token into a session that can do this one thing.
	role := "arn:aws:iam::" + a.AccountID + ":role/" + c.roleName
	sess, err := c.aws.Exchange(ctx, a.Region, role, a.ID, token)
	if err != nil {
		return errors.New("connector: AWS did not accept the checker's token")
	}

	// 4. The one call. For a plan, its selections first.
	do := func(call Call) error {
		denied, err := c.aws.Do(ctx, sess, call)
		switch {
		case denied:
			return ErrRefusedByAWS
		case err != nil:
			return fmt.Errorf("connector: %s failed", call.Op)
		}
		return nil
	}
	for _, id := range selections {
		sel := Call{Op: "backup:DeleteBackupSelection", Region: a.Region, Target: a.ResourceARN,
			Params: map[string]string{"BackupPlanId": call.Params["BackupPlanId"], "SelectionId": id}}
		if err := do(sel); err != nil {
			return err
		}
	}
	return do(call)
}
