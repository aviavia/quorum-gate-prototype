// Package rolepin is the part of the question 26 design that has AWS, not
// the gate, hold a session to the one approved operation on the one
// approved target.
//
// It does three things: it turns an approved action into the labels
// (session tags) the checker writes into its signed token; it builds that
// token's claims; and it generates the privileged role's permission and
// trust policies that enforce the labels.
//
// The design is from documentation only (question 26). The
// stage 1 live checks exist to confirm it. If they fail, this changes.
package rolepin

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// The labels written into the token. The trust policy requires exactly
// this set, so every token carries all of them.
const (
	TagOperation = "qg_operation"
	TagTarget    = "qg_target"
	TagRegion    = "qg_region"
)

// TagKeys is the exact set of labels, sorted.
var TagKeys = []string{TagOperation, TagRegion, TagTarget}

// Token claim names AWS documents for a customer's own token issuer.
const (
	ClaimTags        = "https://aws.amazon.com/tags"
	ClaimDuration    = "https://aws.amazon.com/session_duration"
	ClaimRoles       = "https://aws.amazon.com/roles"
	ClaimSessionName = "https://aws.amazon.com/role_session_name"
)

const (
	// SessionSeconds is the shortest session AWS allows.
	SessionSeconds = 900
	// TokenLifetime is how long the token itself is valid.
	TokenLifetime = time.Minute
)

// shape is one form a target's address can take for an operation.
type shape struct {
	service string
	// regional: the address names a region. account: it names the account.
	regional, account bool
	// prefix is how the part after the fifth colon must begin.
	prefix string
}

type opSpec struct {
	shapes []shape
	// also lists AWS operations the same approval covers, on the same
	// target.
	also   []string
	window bool // key deletion: the waiting period is fixed in the policy
}

// ops is the operations version one performs through the gate. No change
// of administrator rights is among them (decided
// 2026-12-19).
var ops = map[string]opSpec{
	"backup:DeleteBackupVault": {shapes: []shape{{"backup", true, true, "backup-vault:"}}},
	// AWS deletes a plan only after its selections are deleted, so the
	// approval of a plan's deletion covers them. AWS can hold that call to
	// the plan, not to one selection.
	"backup:DeleteBackupPlan": {shapes: []shape{{"backup", true, true, "backup-plan:"}}, also: []string{"backup:DeleteBackupSelection"}},
	// A recovery point's address depends on what was backed up. These are
	// the forms covered so far; any other is refused.
	"backup:DeleteRecoveryPoint": {shapes: []shape{
		{"backup", true, true, "recovery-point:"},
		{"ec2", true, false, "snapshot/"},
		{"ec2", true, false, "image/"},
		{"rds", true, true, "snapshot:"},
		{"rds", true, true, "cluster-snapshot:"},
	}},
	"kms:DisableKey":             {shapes: []shape{{"kms", true, true, "key/"}}},
	action.OpScheduleKeyDeletion: {shapes: []shape{{"kms", true, true, "key/"}}, window: true},
}

// Operations lists the operations this package can pin, sorted.
func Operations() []string {
	out := make([]string, 0, len(ops))
	for k := range ops {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	// tagValueRe is AWS's character set for a tag value, without the space.
	// It has no * and no ?, which would act as wildcards where the role's
	// policy compares a label with an address.
	tagValueRe = regexp.MustCompile(`^[A-Za-z0-9_.:/=+@-]{1,256}$`)
	arnPartsRe = regexp.MustCompile(`^arn:(aws[a-z-]{0,16}):([a-z0-9-]+):([a-z0-9-]*):([0-9]{12})?:(.+)$`)
	// sessionRe is AWS's rule for a session name.
	sessionRe = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{2,64}$`)
	issuerRe  = regexp.MustCompile(`^https://[a-z0-9.-]{1,200}(/[A-Za-z0-9._~/-]{0,200})?$`)
	roleRe    = regexp.MustCompile(`^[A-Za-z0-9_+=,.@-]{1,64}$`)
	accountRe = regexp.MustCompile(`^[0-9]{12}$`)
	audSubRe  = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
)

// Tags turns an action into the labels for its token. The action must be
// one of the gated operations, aimed at an address of the right kind in the
// stated account and region. Anything else is an error: no token.
func Tags(a action.RawAction) (map[string]string, error) {
	if err := a.Validate(); err != nil {
		return nil, fmt.Errorf("invalid action: %w", err)
	}
	spec, ok := ops[a.Operation]
	if !ok {
		return nil, errors.New("operation is not performed through the gate")
	}
	m := arnPartsRe.FindStringSubmatch(a.ResourceARN)
	if m == nil {
		return nil, errors.New("target address not understood")
	}
	service, region, account, rest := m[2], m[3], m[4], m[5]
	fits := false
	for _, s := range spec.shapes {
		if s.service != service || !strings.HasPrefix(rest, s.prefix) || len(rest) == len(s.prefix) {
			continue
		}
		if s.regional != (region != "") || (s.regional && region != a.Region) {
			continue
		}
		if s.account != (account != "") || (s.account && account != a.AccountID) {
			continue
		}
		fits = true
	}
	if !fits {
		return nil, errors.New("target is not of the kind this operation acts on, or not in the stated account and region")
	}
	tags := map[string]string{
		TagOperation: a.Operation,
		TagTarget:    rest,
		TagRegion:    a.Region,
	}
	for k, v := range tags {
		if !tagValueRe.MatchString(v) {
			return nil, fmt.Errorf("%s cannot be written as a label", k)
		}
	}
	return tags, nil
}

// Config describes one customer account's privileged role. Nothing in it is
// secret, but the account number must come from the environment at run
// time and never be written into the repository.
type Config struct {
	Partition string // empty means "aws"
	AccountID string
	// Issuer is the public https address where the checker's keys are
	// published, exactly as registered with AWS.
	Issuer   string
	Audience string
	Subject  string
	RoleName string
	// PendingWindowDays is the one waiting period a key deletion may use.
	// Zero means 30.
	PendingWindowDays int
}

func (c Config) check() (Config, error) {
	if c.Partition == "" {
		c.Partition = "aws"
	}
	if c.PendingWindowDays == 0 {
		c.PendingWindowDays = 30
	}
	switch {
	case c.Partition != "aws":
		return c, errors.New("only the standard AWS partition is supported")
	case !accountRe.MatchString(c.AccountID):
		return c, errors.New("invalid account id")
	case !issuerRe.MatchString(c.Issuer) || strings.HasSuffix(c.Issuer, "/"):
		return c, errors.New("issuer must be an https address with no port, query or trailing slash")
	case !audSubRe.MatchString(c.Audience) || !audSubRe.MatchString(c.Subject):
		return c, errors.New("invalid audience or subject")
	case !roleRe.MatchString(c.RoleName):
		return c, errors.New("invalid role name")
	case c.PendingWindowDays < 7 || c.PendingWindowDays > 30:
		return c, errors.New("waiting period must be 7 to 30 days")
	}
	return c, nil
}

// RoleARN is the privileged role's address.
func (c Config) RoleARN() string {
	return "arn:aws:iam::" + c.AccountID + ":role/" + c.RoleName
}

// issuerHost is the issuer as AWS names it in policies: without "https://".
func (c Config) issuerHost() string { return strings.TrimPrefix(c.Issuer, "https://") }

// ProviderARN is the address of the gate's registration as a token issuer.
func (c Config) ProviderARN() string {
	return "arn:aws:iam::" + c.AccountID + ":oidc-provider/" + c.issuerHost()
}

// Claims builds the token's contents for one approved action. The caller
// signs them. The session is named after the action, lasts 15 minutes, and
// can be exchanged only for the one role.
func Claims(c Config, a action.RawAction, now time.Time) (map[string]any, error) {
	c, err := c.check()
	if err != nil {
		return nil, err
	}
	tags, err := Tags(a)
	if err != nil {
		return nil, err
	}
	if a.AccountID != c.AccountID {
		return nil, errors.New("the action is for another account")
	}
	if !sessionRe.MatchString(a.ID) {
		return nil, errors.New("the action's id cannot name a session")
	}
	if tags[TagOperation] == action.OpScheduleKeyDeletion && a.Parameters[action.ParamPendingWindow] != fmt.Sprint(c.PendingWindowDays) {
		return nil, errors.New("the waiting period is not the one this account's role allows")
	}
	principal := map[string][]string{}
	for k, v := range tags {
		principal[k] = []string{v}
	}
	now = now.UTC().Truncate(time.Second)
	return map[string]any{
		"iss": c.Issuer,
		"aud": c.Audience,
		"sub": c.Subject,
		"iat": now.Unix(),
		"nbf": now.Unix(),
		"exp": now.Add(TokenLifetime).Unix(),
		"jti": a.ID,
		ClaimTags: map[string]any{
			"principal_tags": principal,
			// No label is carried over if the session were ever allowed
			// to switch roles.
			"transitive_tag_keys": []string{},
		},
		ClaimDuration:    SessionSeconds,
		ClaimRoles:       []string{c.RoleARN()},
		ClaimSessionName: a.ID,
	}, nil
}

type statement struct {
	Sid       string         `json:"Sid,omitempty"`
	Effect    string         `json:"Effect"`
	Principal map[string]any `json:"Principal,omitempty"`
	Action    any            `json:"Action"`
	Resource  any            `json:"Resource,omitempty"`
	Condition map[string]any `json:"Condition,omitempty"`
}

type document struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

func tagVar(key string) string { return "${aws:PrincipalTag/" + key + "}" }

// PermissionPolicy generates the role's own permission policy: one
// statement per operation, each allowed only when the session's labels name
// that operation, that target and that region. Only positive comparisons are used, so a missing label matches
// nothing. The role is given nothing else: it cannot read, cannot switch
// roles and cannot mint other credentials.
func PermissionPolicy(c Config) ([]byte, error) {
	c, err := c.check()
	if err != nil {
		return nil, err
	}
	doc := document{Version: "2012-10-17"}
	for _, name := range Operations() {
		spec := ops[name]
		var resources []string
		regional := false
		for _, s := range spec.shapes {
			region, account := "", ""
			if s.regional {
				// A variable is not allowed before the fifth colon, so the
				// region is held by a condition instead.
				region, regional = "*", true
			}
			if s.account {
				account = c.AccountID
			}
			r := "arn:aws:" + s.service + ":" + region + ":" + account + ":" + tagVar(TagTarget)
			if len(resources) == 0 || resources[len(resources)-1] != r {
				resources = append(resources, r)
			}
		}
		eq := map[string]string{"aws:PrincipalTag/" + TagOperation: name}
		if regional {
			eq["aws:RequestedRegion"] = tagVar(TagRegion)
		}
		cond := map[string]any{"StringEquals": eq}
		if spec.window {
			cond["NumericEquals"] = map[string]string{"kms:ScheduleKeyDeletionPendingWindowInDays": fmt.Sprint(c.PendingWindowDays)}
		}
		var res any = resources
		if len(resources) == 1 {
			res = resources[0]
		}
		var act any = name
		if len(spec.also) > 0 {
			act = append([]string{name}, spec.also...)
		}
		doc.Statement = append(doc.Statement, statement{
			Sid:       strings.NewReplacer(":", "", "-", "").Replace(name),
			Effect:    "Allow",
			Action:    act,
			Resource:  res,
			Condition: cond,
		})
	}
	return json.MarshalIndent(doc, "", "  ")
}

// TrustPolicy generates the role's trust policy. It accepts only the
// gate's registered issuer, the configured audience and subject, a token
// that names this role, and a token carrying exactly the three labels.
func TrustPolicy(c Config) ([]byte, error) {
	c, err := c.check()
	if err != nil {
		return nil, err
	}
	host := c.issuerHost()
	present := map[string]string{}
	for _, k := range TagKeys {
		present["aws:RequestTag/"+k] = "*"
	}
	doc := document{Version: "2012-10-17", Statement: []statement{{
		Sid:       "OnlyTheCheckersToken",
		Effect:    "Allow",
		Principal: map[string]any{"Federated": c.ProviderARN()},
		// Session tags need sts:TagSession beside the exchange itself.
		Action: []string{"sts:AssumeRoleWithWebIdentity", "sts:TagSession"},
		Condition: map[string]any{
			"StringEquals":              map[string]string{host + ":aud": c.Audience, host + ":sub": c.Subject},
			"Bool":                      map[string]string{"sts:RoleAuthorizedByIdp": "true"},
			"StringLike":                present,
			"ForAllValues:StringEquals": map[string][]string{"aws:TagKeys": TagKeys},
		},
	}}}
	return json.MarshalIndent(doc, "", "  ")
}
