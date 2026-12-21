package factread

import (
	"context"
	"errors"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/backup"
	backuptypes "github.com/aws/aws-sdk-go-v2/service/backup/types"
	"github.com/aws/aws-sdk-go-v2/service/kms"
)

// SDK is the real AWS, through AWS's own Go library, with the credentials
// of whoever runs it: the gate's server, or a verifier's own read-only
// role. It makes read and list calls only. It has not yet been run against
// AWS.
type SDK struct {
	base aws.Config
}

// NewSDK loads the caller's own credentials the standard way.
func NewSDK(ctx context.Context) (*SDK, error) {
	cfg, err := config.LoadDefaultConfig(ctx)
	if err != nil {
		return nil, errors.New("factread: no AWS credentials")
	}
	return &SDK{base: cfg}, nil
}

// The most items any one listing reads. Past it the listing fails, and the
// facts that depend on it stay absent, which refuses.
const maxItems = 5000

var errTooMany = errors.New("factread: too many items to count")

func (s *SDK) backup(region string) *backup.Client {
	c := s.base.Copy()
	c.Region = region
	return backup.NewFromConfig(c)
}

func (s *SDK) kms(region string) *kms.Client {
	c := s.base.Copy()
	c.Region = region
	return kms.NewFromConfig(c)
}

func at(t *time.Time) time.Time {
	if t == nil {
		return time.Time{}
	}
	return *t
}

func byPlan(c *backuptypes.RecoveryPointCreator) bool {
	return c != nil && aws.ToString(c.BackupPlanId) != ""
}

func (s *SDK) Point(ctx context.Context, region, vault, arn string) (Point, error) {
	out, err := s.backup(region).DescribeRecoveryPoint(ctx, &backup.DescribeRecoveryPointInput{BackupVaultName: aws.String(vault), RecoveryPointArn: aws.String(arn)})
	if err != nil {
		var gone *backuptypes.ResourceNotFoundException
		if errors.As(err, &gone) {
			return Point{}, ErrGone
		}
		return Point{}, err
	}
	p := Point{ARN: aws.ToString(out.RecoveryPointArn), ResourceARN: aws.ToString(out.ResourceArn), ResourceType: aws.ToString(out.ResourceType),
		Created: at(out.CreationDate), Complete: out.Status == backuptypes.RecoveryPointStatusCompleted, ByPlan: byPlan(out.CreatedBy)}
	if out.CalculatedLifecycle != nil {
		p.DeleteAt = at(out.CalculatedLifecycle.DeleteAt)
	}
	return p, nil
}

func (s *SDK) listPoints(ctx context.Context, region string, in *backup.ListRecoveryPointsByBackupVaultInput) ([]Point, error) {
	client := s.backup(region)
	var all []Point
	for {
		out, err := client.ListRecoveryPointsByBackupVault(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, rp := range out.RecoveryPoints {
			p := Point{ARN: aws.ToString(rp.RecoveryPointArn), ResourceARN: aws.ToString(rp.ResourceArn), ResourceType: aws.ToString(rp.ResourceType),
				Created: at(rp.CreationDate), Complete: rp.Status == backuptypes.RecoveryPointStatusCompleted, ByPlan: byPlan(rp.CreatedBy)}
			if rp.CalculatedLifecycle != nil {
				p.DeleteAt = at(rp.CalculatedLifecycle.DeleteAt)
			}
			all = append(all, p)
		}
		if len(all) > maxItems {
			return nil, errTooMany
		}
		if in.NextToken = out.NextToken; in.NextToken == nil {
			return all, nil
		}
	}
}

func (s *SDK) PointsOfResource(ctx context.Context, region, vault, resourceARN string) ([]Point, error) {
	return s.listPoints(ctx, region, &backup.ListRecoveryPointsByBackupVaultInput{BackupVaultName: aws.String(vault), ByResourceArn: aws.String(resourceARN)})
}

func (s *SDK) Vault(ctx context.Context, region, name string) (VaultInfo, error) {
	out, err := s.backup(region).DescribeBackupVault(ctx, &backup.DescribeBackupVaultInput{BackupVaultName: aws.String(name)})
	if err != nil {
		return VaultInfo{}, err
	}
	return VaultInfo{ARN: aws.ToString(out.BackupVaultArn), Points: out.NumberOfRecoveryPoints, Locked: aws.ToBool(out.Locked), Created: at(out.CreationDate)}, nil
}

func (s *SDK) VaultPointCount(ctx context.Context, region, name string) (int64, error) {
	all, err := s.listPoints(ctx, region, &backup.ListRecoveryPointsByBackupVaultInput{BackupVaultName: aws.String(name)})
	if err != nil {
		return 0, err
	}
	return int64(len(all)), nil
}

func (s *SDK) Plan(ctx context.Context, region, id string) (PlanInfo, error) {
	out, err := s.backup(region).GetBackupPlan(ctx, &backup.GetBackupPlanInput{BackupPlanId: aws.String(id)})
	if err != nil {
		return PlanInfo{}, err
	}
	p := PlanInfo{ID: aws.ToString(out.BackupPlanId), Created: at(out.CreationDate), LastRun: at(out.LastExecutionDate)}
	if out.BackupPlan != nil {
		p.Keep = map[string]int64{}
		for _, rule := range out.BackupPlan.Rules {
			switch lc := rule.Lifecycle; {
			case lc == nil:
				p.Keep[aws.ToString(rule.RuleId)] = 0
			case lc.DeleteAfterEvent != "":
				// Not a number of days: the rule is left out.
			default:
				p.Keep[aws.ToString(rule.RuleId)] = aws.ToInt64(lc.DeleteAfterDays)
			}
			p.VaultNames = append(p.VaultNames, aws.ToString(rule.TargetBackupVaultName))
			for _, c := range rule.CopyActions {
				p.CopyToVault = append(p.CopyToVault, aws.ToString(c.DestinationBackupVaultArn))
			}
		}
	}
	return p, nil
}

func (s *SDK) Plans(ctx context.Context, region string) ([]PlanInfo, error) {
	client := s.backup(region)
	var all []PlanInfo
	var next *string
	for {
		out, err := client.ListBackupPlans(ctx, &backup.ListBackupPlansInput{NextToken: next})
		if err != nil {
			return nil, err
		}
		for _, item := range out.BackupPlansList {
			p, err := s.Plan(ctx, region, aws.ToString(item.BackupPlanId))
			if err != nil {
				return nil, err
			}
			all = append(all, p)
			if len(all) > 500 {
				return nil, errTooMany
			}
		}
		if next = out.NextToken; next == nil {
			return all, nil
		}
	}
}

func (s *SDK) Jobs(ctx context.Context, region string, since time.Time) ([]Job, error) {
	client := s.backup(region)
	var all []Job
	in := &backup.ListBackupJobsInput{ByCreatedAfter: aws.Time(since), ByState: backuptypes.BackupJobStateCompleted}
	for {
		out, err := client.ListBackupJobs(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, j := range out.BackupJobs {
			job := Job{ResourceARN: aws.ToString(j.ResourceArn), Created: at(j.CreationDate)}
			if j.CreatedBy != nil {
				job.PlanID = aws.ToString(j.CreatedBy.BackupPlanId)
				job.RuleID = aws.ToString(j.CreatedBy.BackupRuleId)
			}
			all = append(all, job)
		}
		if len(all) > 4*maxItems {
			return nil, errTooMany
		}
		if in.NextToken = out.NextToken; in.NextToken == nil {
			return all, nil
		}
	}
}

func (s *SDK) Key(ctx context.Context, region, arn string) (KeyInfo, error) {
	out, err := s.kms(region).DescribeKey(ctx, &kms.DescribeKeyInput{KeyId: aws.String(arn)})
	if err != nil {
		return KeyInfo{}, err
	}
	if out.KeyMetadata == nil {
		return KeyInfo{}, errors.New("factread: no key description")
	}
	return KeyInfo{State: string(out.KeyMetadata.KeyState), Created: at(out.KeyMetadata.CreationDate)}, nil
}

func (s *SDK) VaultKeys(ctx context.Context, region string) ([]string, error) {
	client := s.backup(region)
	var all []string
	var next *string
	for {
		out, err := client.ListBackupVaults(ctx, &backup.ListBackupVaultsInput{NextToken: next})
		if err != nil {
			return nil, err
		}
		for _, v := range out.BackupVaultList {
			all = append(all, aws.ToString(v.EncryptionKeyArn))
		}
		if len(all) > maxItems {
			return nil, errTooMany
		}
		if next = out.NextToken; next == nil {
			return all, nil
		}
	}
}

// maxScan bounds how many recovery points one count of a key's copies
// looks through. Past it the count fails, and a missing count refuses.
const maxScan = 50_000

func (s *SDK) PointsEncryptedWith(ctx context.Context, region, keyARN string) (int64, error) {
	client := s.backup(region)
	var vaults []string
	var next *string
	for {
		out, err := client.ListBackupVaults(ctx, &backup.ListBackupVaultsInput{NextToken: next})
		if err != nil {
			return 0, err
		}
		for _, v := range out.BackupVaultList {
			vaults = append(vaults, aws.ToString(v.BackupVaultName))
		}
		if len(vaults) > maxItems {
			return 0, errTooMany
		}
		if next = out.NextToken; next == nil {
			break
		}
	}
	var seen, with int64
	for _, name := range vaults {
		in := &backup.ListRecoveryPointsByBackupVaultInput{BackupVaultName: aws.String(name), MaxResults: aws.Int32(1000)}
		for {
			out, err := client.ListRecoveryPointsByBackupVault(ctx, in)
			if err != nil {
				return 0, err
			}
			for _, rp := range out.RecoveryPoints {
				if aws.ToString(rp.EncryptionKeyArn) == keyARN {
					with++
				}
			}
			if seen += int64(len(out.RecoveryPoints)); seen > maxScan {
				return 0, errTooMany
			}
			if in.NextToken = out.NextToken; in.NextToken == nil {
				break
			}
		}
	}
	return with, nil
}

func (s *SDK) KeyLastUsed(ctx context.Context, region, arn string) (time.Time, error) {
	out, err := s.kms(region).GetKeyLastUsage(ctx, &kms.GetKeyLastUsageInput{KeyId: aws.String(arn)})
	if err != nil {
		return time.Time{}, err
	}
	if out.KeyLastUsage != nil && out.KeyLastUsage.Timestamp != nil {
		return *out.KeyLastUsage.Timestamp, nil
	}
	// Never used since AWS began tracking: counted from the start of
	// tracking, or from the key's creation if that is later. This is the
	// rule AWS's own policy condition uses.
	start := at(out.TrackingStartDate)
	if c := at(out.KeyCreationDate); c.After(start) {
		start = c
	}
	return start, nil
}
