// Package setup prepares one member account for the gate and takes that
// preparation away again. It generates every policy from the same tables
// the checker and the connector use (package rolepin), so what AWS is told
// to allow and what the gate asks for cannot drift apart.
//
// Nothing here has been run against AWS as a whole. The individual pieces
// (the role's policies, the organisation-wide rule, the locked key) were
// each proven live by the stage 1 and stage 3 kits on 2026-12-19.
package setup

import (
	"encoding/json"
	"errors"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
)

// Config says what to set up. Account numbers come from the environment at
// run time and are never written into the repository.
type Config struct {
	// HeadAccountID is the organisation's management account, where
	// organisation-wide rules live. MemberAccountID is where the gate and
	// the protected resources live. They must differ: organisation-wide
	// rules do not bind the management account.
	HeadAccountID   string
	MemberAccountID string
	Region          string
	// AccessRole is the role in the member account that the head account's
	// administrators use to reach it.
	AccessRole string

	// GateRole is the privileged role only the checker's token can obtain.
	GateRole string
	// ServerRole is the role of the server the gate and the enclave run
	// on. DeletionRole is the one role that may retire the checker's key.
	ServerRole   string
	DeletionRole string
	// Issuer is the public address where the checker's key is published.
	Issuer   string
	Audience string
	Subject  string

	// Protected narrows the rules that are scoped by name. Empty lists
	// mean everything in the account.
	ProtectedKeys   []string // key addresses or patterns
	ProtectedVaults []string // vault addresses or patterns
	ProtectedPlans  []string // plan addresses or patterns

	// DemoServer gives the server's role three more rights, for the stage 5
	// live run only: to be managed through AWS Systems Manager, to read
	// and write the run's own bucket, and to read the run's own
	// parameters. The product's server role stays read-only.
	DemoServer bool

	// DailyDeletions is the number of recovery points deleted in the
	// member account and region in 24 hours, by anyone, above which an
	// alarm is raised. Nothing is refused on it. Zero means the default.
	DailyDeletions int
}

// DefaultDailyDeletions is the alarm's number when none is stated.
const DefaultDailyDeletions = 100

func (c Config) dailyDeletions() int {
	if c.DailyDeletions == 0 {
		return DefaultDailyDeletions
	}
	return c.DailyDeletions
}

// DemoPrefix names the bucket and the parameters of a stage 5 live run.
const DemoPrefix = "qg-stage5"

var (
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	regionRe  = regexp.MustCompile(`^[a-z]{2}(-[a-z]+){1,3}-[0-9]$`)
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
	arnRe     = regexp.MustCompile(`^arn:aws:(kms|backup):[a-z0-9*-]*:[0-9*]{1,12}:[A-Za-z0-9_./:*-]{1,200}$`)
)

// AlarmTopic and RulePrefix name what the setup creates for alarms, so
// that the same names can be protected.
const (
	AlarmTopic = "qg-alarms"
	RulePrefix = "qg-alarm-"
)

func (c Config) pin() rolepin.Config {
	return rolepin.Config{AccountID: c.MemberAccountID, Issuer: c.Issuer, Audience: c.Audience, Subject: c.Subject, RoleName: c.GateRole}
}

// Check refuses a configuration that could not be set up safely.
func (c Config) Check() error {
	switch {
	case !accountRe.MatchString(c.HeadAccountID) || !accountRe.MatchString(c.MemberAccountID):
		return errors.New("setup: both account numbers are required")
	case c.HeadAccountID == c.MemberAccountID:
		return errors.New("setup: the gate must live in a member account; organisation-wide rules do not bind the management account")
	case !regionRe.MatchString(c.Region):
		return errors.New("setup: invalid region")
	}
	names := map[string]bool{}
	for _, n := range []string{c.AccessRole, c.GateRole, c.ServerRole, c.DeletionRole} {
		if !nameRe.MatchString(n) || strings.ContainsAny(n, "*?") {
			return errors.New("setup: every role needs a plain name")
		}
		names[n] = true
	}
	if len(names) != 4 {
		return errors.New("setup: the access, gate, server and deletion roles must be four different roles")
	}
	if _, err := rolepin.TrustPolicy(c.pin()); err != nil {
		return errors.New("setup: " + err.Error())
	}
	if c.DailyDeletions < 0 || c.DailyDeletions > 1_000_000 {
		return errors.New("setup: the daily number of deletions that raises an alarm must be between 1 and 1,000,000")
	}
	for _, list := range [][]string{c.ProtectedKeys, c.ProtectedVaults, c.ProtectedPlans} {
		for _, a := range list {
			if !arnRe.MatchString(a) {
				return errors.New("setup: a protected resource must be an AWS address or pattern")
			}
		}
	}
	return nil
}

type stmt = map[string]any

func doc(s ...stmt) []byte {
	b, _ := json.MarshalIndent(map[string]any{"Version": "2012-10-17", "Statement": s}, "", "  ")
	return b
}

func orAll(list []string) any {
	if len(list) == 0 {
		return "*"
	}
	out := append([]string(nil), list...)
	sort.Strings(out)
	return out
}

// The calls that change a role, and the calls that change a token issuer's
// registration.
var (
	roleChanges = []string{
		"iam:AttachRolePolicy", "iam:CreateRole", "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
		"iam:DetachRolePolicy", "iam:PutRolePermissionsBoundary", "iam:PutRolePolicy", "iam:TagRole", "iam:UntagRole",
		"iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:UpdateRoleDescription",
	}
	issuerChanges = []string{
		"iam:AddClientIDToOpenIDConnectProvider", "iam:CreateOpenIDConnectProvider", "iam:DeleteOpenIDConnectProvider",
		"iam:RemoveClientIDFromOpenIDConnectProvider", "iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider",
		"iam:UpdateOpenIDConnectProviderThumbprint",
	}
	alarmChanges = []string{
		"events:DeleteRule", "events:DisableRule", "events:PutRule", "events:PutTargets", "events:RemoveTargets",
		"sns:AddPermission", "sns:DeleteTopic", "sns:RemovePermission", "sns:SetTopicAttributes", "sns:Unsubscribe",
	}
	countChanges = []string{"cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions", "cloudwatch:PutMetricAlarm", "cloudwatch:SetAlarmState"}
	// Neighbours of the gated operations that AWS cannot hold to an
	// approved change (question 31). Blocked for everyone.
	vaultNeighbours = []string{"backup:DeleteBackupVaultAccessPolicy", "backup:DeleteBackupVaultLockConfiguration", "backup:PutBackupVaultAccessPolicy"}
	pointNeighbours = []string{"backup:DisassociateRecoveryPoint", "backup:UpdateRecoveryPointLifecycle"}
	planNeighbours  = []string{"backup:UpdateBackupPlan"}
	wideNeighbours  = []string{"backup:UpdateGlobalSettings", "backup:UpdateRegionSettings"}
	keyNeighbours   = []string{"kms:DeleteImportedKeyMaterial", "kms:PutKeyPolicy"}
)

// OwnSetupRule is the organisation-wide rule that blocks changes to the
// gate's own setup, for everyone, by name: its three roles, its
// registration as a token issuer and its alarms. There is no exception.
// Changing any of these means detaching this rule first, which only the
// management account can do and which itself raises an alarm.
func OwnSetupRule(c Config) ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	host := strings.TrimPrefix(c.Issuer, "https://")
	roles := []string{}
	for _, n := range []string{c.GateRole, c.ServerRole, c.DeletionRole} {
		roles = append(roles, "arn:aws:iam::*:role/"+n)
	}
	return doc(
		stmt{"Sid": "GateRolesAreFixed", "Effect": "Deny", "Action": roleChanges, "Resource": roles},
		stmt{"Sid": "TokenIssuerIsFixed", "Effect": "Deny", "Action": issuerChanges, "Resource": "arn:aws:iam::*:oidc-provider/" + host},
		stmt{"Sid": "AlarmsAreFixed", "Effect": "Deny", "Action": alarmChanges,
			"Resource": []string{"arn:aws:events:*:*:rule/" + RulePrefix + "*", "arn:aws:sns:*:*:" + AlarmTopic}},
		stmt{"Sid": "CountsAreFixed", "Effect": "Deny", "Action": countChanges, "Resource": "arn:aws:cloudwatch:*:*:alarm:" + RulePrefix + "*"},
	), nil
}

// NeighbourRule is the organisation-wide rule that blocks, for everyone,
// the operations next to the gated ones that would undo a protection
// without deleting anything by name: shortening a backup's life, rewriting
// a plan or a vault's access policy, switching backups off for a resource
// type, rewriting a key's policy.
func NeighbourRule(c Config) ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return doc(
		stmt{"Sid": "VaultNeighbours", "Effect": "Deny", "Action": vaultNeighbours, "Resource": orAll(c.ProtectedVaults)},
		// A recovery point's address does not name its vault, so these two
		// cannot be narrowed to chosen vaults.
		stmt{"Sid": "RecoveryPointNeighbours", "Effect": "Deny", "Action": pointNeighbours, "Resource": "*"},
		stmt{"Sid": "PlanNeighbours", "Effect": "Deny", "Action": planNeighbours, "Resource": orAll(c.ProtectedPlans)},
		stmt{"Sid": "AccountWideBackupSettings", "Effect": "Deny", "Action": wideNeighbours, "Resource": "*"},
		stmt{"Sid": "KeyNeighbours", "Effect": "Deny", "Action": keyNeighbours, "Resource": orAll(c.ProtectedKeys)},
	), nil
}

// GatedRule is the organisation-wide rule that takes the gated operations
// away from everyone but the gate's role (rolepin.OrgRule).
func GatedRule(c Config) ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	return rolepin.OrgRule(c.GateRole)
}

// ReadActions lists the read-only rights needed to confirm a target exists
// and to read the facts about it (question 33). The
// gate's server holds them, and so does each verifier's own role. None of
// them changes anything.
func ReadActions() []string {
	return []string{
		"backup:DescribeBackupVault", "backup:DescribeRecoveryPoint", "backup:GetBackupPlan", "backup:ListBackupJobs",
		"backup:ListBackupPlans", "backup:ListBackupSelections", "backup:ListBackupVaults", "backup:ListRecoveryPointsByBackupVault",
		"kms:DescribeKey", "kms:GetKeyLastUsage",
	}
}

// VerifierPolicy is what a verifier's own role may do in the customer's
// account: read the facts, and nothing else. Each verifier has its own
// role; none uses the gate's.
func VerifierPolicy() []byte {
	return doc(stmt{"Sid": "ReadFactsAboutATarget", "Effect": "Allow", "Action": ReadActions(), "Resource": "*"})
}

// ServerPolicy is what the gate's server may do in AWS by itself: read
// whether a target exists and the facts about it, and nothing that changes
// anything. Its use of
// the checker's key is granted by the key's own policy, not here.
func ServerPolicy(c Config) ([]byte, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	read := stmt{"Sid": "ReadATargetAndItsFacts", "Effect": "Allow",
		"Action":   ReadActions(),
		"Resource": "*"}
	if !c.DemoServer {
		return doc(read), nil
	}
	return doc(read,
		stmt{"Sid": "DemoRunBucket", "Effect": "Allow", "Action": []string{"s3:GetObject", "s3:PutObject"}, "Resource": "arn:aws:s3:::" + DemoPrefix + "-*/*"},
		stmt{"Sid": "DemoRunBucketList", "Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::" + DemoPrefix + "-*"},
		stmt{"Sid": "DemoRunParameters", "Effect": "Allow", "Action": "ssm:GetParameter",
			"Resource": "arn:aws:ssm:*:" + c.MemberAccountID + ":parameter/" + DemoPrefix + "/*"},
	), nil
}

// ServerTrust lets only a server take the server role.
func ServerTrust() []byte {
	return doc(stmt{"Effect": "Allow", "Principal": stmt{"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"})
}

// DeletionTrust lets only the access role take the deletion role. That
// keeps it apart from everyday administrator roles (Avi's condition on
// question 18); a customer may tighten it further.
func DeletionTrust(c Config) []byte {
	return doc(stmt{"Effect": "Allow", "Principal": stmt{"AWS": "arn:aws:iam::" + c.MemberAccountID + ":role/" + c.AccessRole}, "Action": "sts:AssumeRole"})
}

// Alarm is one rule that sends matching AWS activity to the alarm topic.
type Alarm struct {
	Name    string
	Head    bool // lives in the management account, in us-east-1
	Why     string
	Pattern []byte
	// Over, when above zero, makes this a count: the rule sends nothing to
	// the topic itself, and an alarm of the same name is raised when it
	// has matched more than this many times in 24 hours.
	Over int
}

func pattern(source string, events []string, more stmt) []byte {
	detail := stmt{"eventName": events}
	for k, v := range more {
		detail[k] = v
	}
	b, _ := json.Marshal(stmt{"source": []string{source}, "detail-type": []string{"AWS API Call via CloudTrail"}, "detail": detail})
	return b
}

// Alarms lists the alarms the setup creates.
func Alarms(c Config) ([]Alarm, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	gateRoles := []string{c.GateRole, c.ServerRole, c.DeletionRole}
	sso := []string{"CreateAccountAssignment", "DeleteAccountAssignment", "AttachManagedPolicyToPermissionSet", "DetachManagedPolicyFromPermissionSet",
		"PutInlinePolicyToPermissionSet", "DeleteInlinePolicyFromPermissionSet", "AttachCustomerManagedPolicyReferenceToPermissionSet",
		"CreatePermissionSet", "ProvisionPermissionSet", "UpdatePermissionSet", "PutPermissionsBoundaryToPermissionSet"}
	groups := []string{"CreateGroupMembership", "DeleteGroupMembership", "AddMemberToGroup", "RemoveMemberFromGroup"}
	// The gate's own sessions, and nothing else, start with this address.
	gate := "arn:aws:sts::" + c.MemberAccountID + ":assumed-role/" + c.GateRole + "/"
	done := stmt{"exists": false} // no error code: the call was carried out
	outside, _ := json.Marshal(stmt{"source": []string{"aws.backup", "aws.kms"}, "detail-type": []string{"AWS API Call via CloudTrail"},
		"detail": stmt{
			"eventName": []string{"DeleteRecoveryPoint", "DeleteBackupVault", "DeleteBackupPlan", "DisableKey", "ScheduleKeyDeletion"},
			"errorCode": []stmt{done},
			// A caller with no address at all is not the gate either.
			"$or": []stmt{
				{"userIdentity": stmt{"arn": []stmt{{"anything-but": stmt{"prefix": gate}}}}},
				{"userIdentity": stmt{"arn": []stmt{{"exists": false}}}},
			}}})
	return []Alarm{
		{Name: RulePrefix + "outside-the-gate", Why: "a backup, vault or plan was deleted, or a key disabled or scheduled for deletion, by something other than the gate",
			Pattern: outside},
		{Name: RulePrefix + "many-deletions", Over: c.dailyDeletions(), Why: "more recovery points were deleted in 24 hours than the stated number",
			Pattern: pattern("aws.backup", []string{"DeleteRecoveryPoint"}, stmt{"errorCode": []stmt{done}})},
		{Name: RulePrefix + "key-lifecycle", Why: "an encryption key was scheduled for deletion, had that cancelled, or was disabled or re-enabled",
			Pattern: pattern("aws.kms", []string{"ScheduleKeyDeletion", "CancelKeyDeletion", "EnableKey", "DisableKey"}, nil)},
		{Name: RulePrefix + "gate-roles", Why: "someone tried to change one of the gate's roles",
			Pattern: pattern("aws.iam", trim(roleChanges), stmt{"requestParameters": stmt{"roleName": gateRoles}})},
		{Name: RulePrefix + "token-issuer", Why: "someone tried to change a token issuer's registration",
			Pattern: pattern("aws.iam", trim(issuerChanges), nil)},
		{Name: RulePrefix + "sso-admin", Why: "admin rights were changed through single sign-on",
			Pattern: pattern("aws.sso", sso, nil)},
		{Name: RulePrefix + "sso-groups", Why: "group membership changed in the sign-in directory",
			Pattern: pattern("aws.sso-directory", groups, nil)},
		{Name: RulePrefix + "org-rules", Head: true, Why: "an organisation-wide rule was edited, detached or deleted, or an account was moved",
			Pattern: pattern("aws.organizations", []string{"UpdatePolicy", "DetachPolicy", "DeletePolicy", "AttachPolicy", "DisablePolicyType", "MoveAccount", "RemoveAccountFromOrganization", "LeaveOrganization"}, nil)},
		{Name: RulePrefix + "sso-admin-head", Head: true, Why: "admin rights were changed through single sign-on, from the management account",
			Pattern: pattern("aws.sso", sso, nil)},
		{Name: RulePrefix + "sso-groups-head", Head: true, Why: "group membership changed in the sign-in directory",
			Pattern: pattern("aws.sso-directory", groups, nil)},
	}, nil
}

func trim(actions []string) []string {
	out := make([]string, len(actions))
	for i, a := range actions {
		out[i] = a[strings.IndexByte(a, ':')+1:]
	}
	return out
}

// TopicPolicy lets AWS's event service and this account's own counting
// alarms, and nothing else, publish to the alarm topic.
func TopicPolicy(account, region string) []byte {
	arn := "arn:aws:sns:" + region + ":" + account + ":" + AlarmTopic
	return doc(
		stmt{"Sid": "EventsMayPublish", "Effect": "Allow", "Principal": stmt{"Service": "events.amazonaws.com"}, "Action": "sns:Publish", "Resource": arn},
		stmt{"Sid": "CountsMayPublish", "Effect": "Allow", "Principal": stmt{"Service": "cloudwatch.amazonaws.com"}, "Action": "sns:Publish", "Resource": arn,
			"Condition": stmt{
				"StringEquals": stmt{"aws:SourceAccount": account},
				"ArnLike":      stmt{"aws:SourceArn": "arn:aws:cloudwatch:" + region + ":" + account + ":alarm:" + RulePrefix + "*"}}},
	)
}

// MaxRuleBytes is AWS's size limit for one organisation-wide rule.
const MaxRuleBytes = 5120

// FromEnv reads a configuration from the QG_SETUP_ variables (listed at
// the top of cmd/qgsetup). The account numbers and the issuer have no
// defaults.
func FromEnv(getenv func(string) string) (Config, error) {
	env := func(name, fallback string) string {
		if v := getenv(name); v != "" {
			return v
		}
		return fallback
	}
	c := Config{
		HeadAccountID: getenv("QG_SETUP_HEAD_ACCOUNT_ID"), MemberAccountID: getenv("QG_SETUP_MEMBER_ACCOUNT_ID"),
		Issuer: getenv("QG_SETUP_ISSUER"), Region: env("QG_SETUP_REGION", "us-east-1"),
		AccessRole: env("QG_SETUP_ACCESS_ROLE", "OrganizationAccountAccessRole"), GateRole: env("QG_SETUP_GATE_ROLE", "qg-gate"),
		ServerRole: env("QG_SETUP_SERVER_ROLE", "qg-server"), DeletionRole: env("QG_SETUP_DELETION_ROLE", "qg-key-retire"),
		Audience: env("QG_SETUP_AUDIENCE", "quorum-gate"), Subject: env("QG_SETUP_SUBJECT", "quorum-gate-checker"),
		DemoServer: getenv("QG_SETUP_DEMO_SERVER") == "1",
	}
	if v := getenv("QG_SETUP_DAILY_DELETIONS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return c, errors.New("QG_SETUP_DAILY_DELETIONS must be a whole number, 1 or more")
		}
		c.DailyDeletions = n
	}
	if c.HeadAccountID == "" || c.MemberAccountID == "" || c.Issuer == "" {
		return c, errors.New("QG_SETUP_HEAD_ACCOUNT_ID, QG_SETUP_MEMBER_ACCOUNT_ID and QG_SETUP_ISSUER must be set")
	}
	return c, c.Check()
}
