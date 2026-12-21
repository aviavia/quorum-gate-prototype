// Package stage3 is the kit for stage 3 of the demonstration plan: the
// live enclave test (open question 14) and the live check of the checker's
// key policy (question 18). It has never been run against AWS.
package stage3

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// KeyPolicyConfig says who may do what with the checker's key.
type KeyPolicyConfig struct {
	// UseRoleARN is the role of the server the enclave runs on. It may
	// decrypt only from inside the measured enclave image.
	UseRoleARN string
	// ImageSha384 is the enclave image's measurement (PCR0), in hex.
	ImageSha384 string
	// DeletionRoleARN may schedule deletion with the fixed waiting period,
	// cancel it and re-enable the key. Nothing else.
	DeletionRoleARN string
	// PendingDays is the fixed waiting period, 7 to 30.
	PendingDays int
}

var (
	roleARNRe = regexp.MustCompile(`^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_-]{1,64}$`)
	sha384Re  = regexp.MustCompile(`^[0-9a-f]{96}$`)
)

// KeyPolicy writes the key policy of question 18. It gives changing the
// policy, grants, copies in other regions, tags and aliases to nobody, and
// names no wildcard action and no "everyone" principal. A key created with
// it cannot have its policy changed by anyone, the creator included, so it
// must be created with AWS's lockout check switched off.
func KeyPolicy(c KeyPolicyConfig) ([]byte, error) {
	c.ImageSha384 = strings.ToLower(c.ImageSha384)
	if !roleARNRe.MatchString(c.UseRoleARN) || !roleARNRe.MatchString(c.DeletionRoleARN) || c.UseRoleARN == c.DeletionRoleARN {
		return nil, errors.New("key policy: two different role ARNs are required")
	}
	if !sha384Re.MatchString(c.ImageSha384) || strings.Trim(c.ImageSha384, "0") == "" {
		return nil, errors.New("key policy: the image measurement must be 96 hex digits and not all zero")
	}
	if c.PendingDays < 7 || c.PendingDays > 30 {
		return nil, errors.New("key policy: the waiting period must be 7 to 30 days")
	}
	type m = map[string]any
	use, del := m{"AWS": c.UseRoleARN}, m{"AWS": c.DeletionRoleARN}
	return json.MarshalIndent(m{
		"Version": "2012-10-17",
		"Statement": []m{
			{"Sid": "DecryptOnlyInsideTheMeasuredEnclave", "Effect": "Allow", "Principal": use, "Action": "kms:Decrypt", "Resource": "*",
				"Condition": m{"StringEqualsIgnoreCase": m{"kms:RecipientAttestation:ImageSha384": c.ImageSha384}}},
			{"Sid": "MakeAKeyPairThatIsNeverReturnedInTheClear", "Effect": "Allow", "Principal": use, "Action": "kms:GenerateDataKeyPairWithoutPlaintext", "Resource": "*"},
			{"Sid": "Describe", "Effect": "Allow", "Principal": m{"AWS": []string{c.UseRoleARN, c.DeletionRoleARN}}, "Action": "kms:DescribeKey", "Resource": "*"},
			{"Sid": "ScheduleDeletionWithTheFixedWait", "Effect": "Allow", "Principal": del, "Action": "kms:ScheduleKeyDeletion", "Resource": "*",
				"Condition": m{"NumericEquals": m{"kms:ScheduleKeyDeletionPendingWindowInDays": strconv.Itoa(c.PendingDays)}}},
			{"Sid": "CancelDeletionAndResume", "Effect": "Allow", "Principal": del, "Action": []string{"kms:CancelKeyDeletion", "kms:EnableKey"}, "Resource": "*"},
		},
	}, "", "  ")
}
