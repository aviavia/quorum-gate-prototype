package awsconn

import (
	"context"
	"errors"
	"strconv"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// SDK is the real AWS, through AWS's own Go library. It has never been run
// against AWS: that needs a session on the laptop.
//
// Reads use the server's own role, which must hold four read-only rights
// and nothing that changes anything: backup:DescribeBackupVault,
// backup:DescribeRecoveryPoint, backup:GetBackupPlan with
// backup:ListBackupSelections, and kms:DescribeKey.
type SDK struct {
	base aws.Config
}

// NewSDK loads the server's own credentials the standard way (on the
// gate's server, its instance role).
func NewSDK(ctx context.Context) (*SDK, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, errors.New("connector: no AWS credentials for the server")
	}
	return &SDK{base: cfg}, nil
}

// Credentials returns the server's own current credentials, for the
// checker's request to the key service.
func (s *SDK) Credentials(ctx context.Context) (keyID, secret, token string, err error) {
	c, err := s.base.Credentials.Retrieve(ctx)
	if err != nil {
		return "", "", "", err
	}
	return c.AccessKeyID, c.SecretAccessKey, c.SessionToken, nil
}

func (s *SDK) in(region string) aws.Config {
	c := s.base.Copy()
	c.Region = region
	return c
}

func (s *SDK) as(region string, sess Session) aws.Config {
	c := s.in(region)
	c.Credentials = credentials.NewStaticCredentialsProvider(sess.KeyID, sess.Secret, sess.Token)
	return c
}

// notFound says whether err is AWS saying the thing is not there. Anything
// else, "access denied" included, is not an answer.
func notFound(err error) bool {
	var b *backuptypes.ResourceNotFoundException
	var k *kmstypes.NotFoundException
	return errors.As(err, &b) || errors.As(err, &k)
}

func denied(err error) bool {
	var api smithy.APIError
	if !errors.As(err, &api) {
		return false
	}
	switch api.ErrorCode() {
	case "AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "KMSAccessDeniedException":
		return true
	}
	return false
}

func (s *SDK) Exists(ctx context.Context, c Call) (bool, error) {
	var err error
	switch c.Op {
	case "backup:DeleteBackupVault":
		_, err = backup.NewFromConfig(s.in(c.Region)).DescribeBackupVault(ctx, &backup.DescribeBackupVaultInput{BackupVaultName: aws.String(c.Params["BackupVaultName"])})
	case "backup:DeleteBackupPlan":
		_, err = backup.NewFromConfig(s.in(c.Region)).GetBackupPlan(ctx, &backup.GetBackupPlanInput{BackupPlanId: aws.String(c.Params["BackupPlanId"])})
	case "backup:DeleteRecoveryPoint":
		_, err = backup.NewFromConfig(s.in(c.Region)).DescribeRecoveryPoint(ctx, &backup.DescribeRecoveryPointInput{
			BackupVaultName: aws.String(c.Params["BackupVaultName"]), RecoveryPointArn: aws.String(c.Target)})
	case "kms:DisableKey", action.OpScheduleKeyDeletion:
		var out *kms.DescribeKeyOutput
		out, err = kms.NewFromConfig(s.in(c.Region)).DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(c.Target)})
		// A key already on its way out is not a target for either call.
		if err == nil && out.KeyMetadata != nil && out.KeyMetadata.KeyState == kmstypes.KeyStatePendingDeletion {
			return false, nil
		}
	default:
		return false, errors.New("no read is known for this operation")
	}
	if err == nil {
		return true, nil
	}
	if notFound(err) {
		return false, nil
	}
	return false, err
}

func (s *SDK) PlanSelections(ctx context.Context, region, planID string) ([]string, error) {
	client := backup.NewFromConfig(s.in(region))
	var ids []string
	var next *string
	for {
		out, err := client.ListBackupSelections(ctx, &backup.ListBackupSelectionsInput{BackupPlanId: aws.String(planID), NextToken: next})
		if err != nil {
			return nil, err
		}
		for _, sel := range out.BackupSelectionsList {
			ids = append(ids, aws.ToString(sel.SelectionId))
		}
		if next = out.NextToken; next == nil {
			return ids, nil
		}
	}
}

func (s *SDK) Exchange(ctx context.Context, region, roleARN, sessionName, token string) (Session, error) {
	// The exchange is not signed with any credentials: the token is the
	// proof. The session length is set by the token, not here.
	cfg := s.in(region)
	cfg.Credentials = aws.AnonymousCredentials{}
	out, err := sts.NewFromConfig(cfg).AssumeRoleWithWebIdentity(ctx, &sts.AssumeRoleWithWebIdentityInput{
		RoleArn: aws.String(roleARN), RoleSessionName: aws.String(sessionName), WebIdentityToken: aws.String(token)})
	if err != nil {
		return Session{}, err
	}
	if out.Credentials == nil {
		return Session{}, errors.New("no credentials in the answer")
	}
	return Session{KeyID: aws.ToString(out.Credentials.AccessKeyId), Secret: aws.ToString(out.Credentials.SecretAccessKey), Token: aws.ToString(out.Credentials.SessionToken)}, nil
}

func (s *SDK) Do(ctx context.Context, sess Session, c Call) (bool, error) {
	cfg := s.as(c.Region, sess)
	var err error
	switch c.Op {
	case "backup:DeleteBackupVault":
		_, err = backup.NewFromConfig(cfg).DeleteBackupVault(ctx, &backup.DeleteBackupVaultInput{BackupVaultName: aws.String(c.Params["BackupVaultName"])})
	case "backup:DeleteBackupSelection":
		_, err = backup.NewFromConfig(cfg).DeleteBackupSelection(ctx, &backup.DeleteBackupSelectionInput{
			BackupPlanId: aws.String(c.Params["BackupPlanId"]), SelectionId: aws.String(c.Params["SelectionId"])})
	case "backup:DeleteBackupPlan":
		_, err = backup.NewFromConfig(cfg).DeleteBackupPlan(ctx, &backup.DeleteBackupPlanInput{BackupPlanId: aws.String(c.Params["BackupPlanId"])})
	case "backup:DeleteRecoveryPoint":
		_, err = backup.NewFromConfig(cfg).DeleteRecoveryPoint(ctx, &backup.DeleteRecoveryPointInput{
			BackupVaultName: aws.String(c.Params["BackupVaultName"]), RecoveryPointArn: aws.String(c.Target)})
	case "kms:DisableKey":
		_, err = kms.NewFromConfig(cfg).DisableKey(ctx, &kms.DisableKeyInput{KeyId: aws.String(c.Target)})
	case action.OpScheduleKeyDeletion:
		days, perr := strconv.Atoi(c.Params[action.ParamPendingWindow])
		if perr != nil {
			return false, errors.New("no waiting period")
		}
		_, err = kms.NewFromConfig(cfg).ScheduleKeyDeletion(ctx, &kms.ScheduleKeyDeletionInput{KeyId: aws.String(c.Target), PendingWindowInDays: aws.Int32(int32(days))})
	default:
		return false, errors.New("no call is known for this operation")
	}
	return err != nil && denied(err), err
}
