package rolepin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

const acct = "000000000000"

var now = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

var cfg = Config{AccountID: acct, Issuer: "https://keys.example.org/qg", Audience: "quorum-gate-role", Subject: "quorum-gate-checker", RoleName: "qg-privileged"}

func act(t *testing.T, cat action.Category, op, arn string, params map[string]string) action.RawAction {
	t.Helper()
	if params == nil {
		params = map[string]string{}
	}
	a := action.RawAction{
		ID: "act-0001", RequesterID: "aws-sso:u1", RequesterType: action.Human, Category: cat,
		Operation: op, AccountID: acct, Region: "us-east-1", ResourceARN: arn, Parameters: params,
		TicketRef: "OPS-1", RequestedAt: now,
	}
	if err := a.Validate(); err != nil {
		t.Fatalf("test action invalid: %v", err)
	}
	return a
}

func TestTagsForEachOperation(t *testing.T) {
	cases := []struct {
		cat    action.Category
		op     string
		arn    string
		params map[string]string
		target string
	}{
		{action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:v1", nil, "backup-vault:v1"},
		{action.BackupDeletion, "backup:DeleteBackupPlan", "arn:aws:backup:us-east-1:" + acct + ":backup-plan:0c3b-1", nil, "backup-plan:0c3b-1"},
		{action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:backup:us-east-1:" + acct + ":recovery-point:abc", nil, "recovery-point:abc"},
		{action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:ec2:us-east-1::snapshot/snap-0a1", nil, "snapshot/snap-0a1"},
		{action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:rds:us-east-1:" + acct + ":snapshot:awsbackup:job-1", nil, "snapshot:awsbackup:job-1"},
		{action.KeyDestruction, "kms:DisableKey", "arn:aws:kms:us-east-1:" + acct + ":key/1d9f", nil, "key/1d9f"},
		{action.KeyDestruction, "kms:ScheduleKeyDeletion", "arn:aws:kms:us-east-1:" + acct + ":key/1d9f", map[string]string{action.ParamPendingWindow: "30"}, "key/1d9f"},
	}
	seen := map[string]bool{}
	for _, c := range cases {
		tags, err := Tags(act(t, c.cat, c.op, c.arn, c.params))
		if err != nil {
			t.Errorf("%s %s: %v", c.op, c.arn, err)
			continue
		}
		if len(tags) != len(TagKeys) || tags[TagOperation] != c.op || tags[TagTarget] != c.target || tags[TagRegion] != "us-east-1" {
			t.Errorf("%s: tags %v", c.op, tags)
		}
		seen[c.op] = true
	}
	for _, op := range Operations() {
		if !seen[op] {
			t.Errorf("no case for %s", op)
		}
	}
	if len(Operations()) != 5 {
		t.Errorf("expected five requestable operations, have %d", len(Operations()))
	}
}

func TestTagsRefusals(t *testing.T) {
	user := "arn:aws:iam::" + acct + ":user/alice"
	pol := map[string]string{"PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
	bad := []struct {
		why    string
		cat    action.Category
		op     string
		arn    string
		params map[string]string
	}{
		{"attaching a policy, which is not gated", action.AdminRightsChange, "iam:AttachUserPolicy", user, pol},
		{"detaching a policy, which is not gated", action.AdminRightsChange, "iam:DetachRolePolicy", "arn:aws:iam::" + acct + ":role/r1", pol},
		{"an inline policy", action.AdminRightsChange, "iam:PutUserPolicy", user, nil},
		{"a selection deletion asked for on its own", action.BackupDeletion, "backup:DeleteBackupSelection", "arn:aws:backup:us-east-1:" + acct + ":backup-plan:p1", nil},
		{"an unknown operation", action.BackupDeletion, "backup:StartBackupJob", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:v1", nil},
		{"a vault given to a plan operation", action.BackupDeletion, "backup:DeleteBackupPlan", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:v1", nil},
		{"a user given to a key operation", action.KeyDestruction, "kms:DisableKey", user, nil},
		{"another service", action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:s3:us-east-1:" + acct + ":backup-vault:v1", nil},
		{"another region", action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:eu-west-1:" + acct + ":backup-vault:v1", nil},
		{"no region", action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup::" + acct + ":backup-vault:v1", nil},
		{"an empty name", action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:", nil},
		{"a target with a comma", action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:us-east-1:" + acct + ":backup-vault:a,b", nil},
		{"an account in a snapshot address", action.BackupDeletion, "backup:DeleteRecoveryPoint", "arn:aws:ec2:us-east-1:" + acct + ":snapshot/snap-1", nil},
	}
	for _, c := range bad {
		if tags, err := Tags(act(t, c.cat, c.op, c.arn, c.params)); err == nil {
			t.Errorf("%s: accepted, tags %v", c.why, tags)
		}
	}
	// An invalid action never gets labels.
	a := act(t, action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:us-east-1:"+acct+":backup-vault:v1", nil)
	a.ResourceARN = "arn:aws:backup:us-east-1:" + acct + ":backup-vault:v*"
	if _, err := Tags(a); err == nil {
		t.Error("a wildcard in the target was accepted")
	}
}

func TestClaims(t *testing.T) {
	a := act(t, action.BackupDeletion, "backup:DeleteBackupPlan", "arn:aws:backup:us-east-1:"+acct+":backup-plan:p1", nil)
	c, err := Claims(cfg, a, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	var got struct {
		Iss, Aud, Sub, Jti string
		Iat, Exp           int64
		Tags               struct {
			PrincipalTags     map[string][]string `json:"principal_tags"`
			TransitiveTagKeys []string            `json:"transitive_tag_keys"`
		} `json:"https://aws.amazon.com/tags"`
		Duration int64    `json:"https://aws.amazon.com/session_duration"`
		Roles    []string `json:"https://aws.amazon.com/roles"`
		Session  string   `json:"https://aws.amazon.com/role_session_name"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Iss != cfg.Issuer || got.Aud != cfg.Audience || got.Sub != cfg.Subject || got.Jti != a.ID {
		t.Errorf("standard claims wrong: %s", raw)
	}
	if got.Exp-got.Iat != 60 || got.Iat != now.Unix() {
		t.Errorf("lifetime is %d seconds", got.Exp-got.Iat)
	}
	if got.Duration != 900 || len(got.Roles) != 1 || got.Roles[0] != "arn:aws:iam::"+acct+":role/qg-privileged" || got.Session != a.ID {
		t.Errorf("AWS claims wrong: %s", raw)
	}
	if len(got.Tags.PrincipalTags) != 3 || got.Tags.PrincipalTags[TagTarget][0] != "backup-plan:p1" || len(got.Tags.TransitiveTagKeys) != 0 || got.Tags.TransitiveTagKeys == nil {
		t.Errorf("tags wrong: %s", raw)
	}

	other := a
	other.AccountID = "111111111111"
	other.ResourceARN = "arn:aws:backup:us-east-1:111111111111:backup-plan:p1"
	if _, err := Claims(cfg, other, now); err == nil {
		t.Error("an action for another account got a token")
	}
	short := a
	short.ID = "x"
	if _, err := Claims(cfg, short, now); err == nil {
		t.Error("an id too short to name a session got a token")
	}
	key := act(t, action.KeyDestruction, "kms:ScheduleKeyDeletion", "arn:aws:kms:us-east-1:"+acct+":key/1d9f", map[string]string{action.ParamPendingWindow: "7"})
	if _, err := Claims(cfg, key, now); err == nil {
		t.Error("a key deletion with another waiting period got a token")
	}
	for _, bad := range []Config{
		{AccountID: "12", Issuer: cfg.Issuer, Audience: "a", Subject: "s", RoleName: "r"},
		{AccountID: acct, Issuer: "http://keys.example.org", Audience: "a", Subject: "s", RoleName: "r"},
		{AccountID: acct, Issuer: "https://keys.example.org:8443", Audience: "a", Subject: "s", RoleName: "r"},
		{AccountID: acct, Issuer: "https://keys.example.org/", Audience: "a", Subject: "s", RoleName: "r"},
		{AccountID: acct, Issuer: cfg.Issuer, Audience: "a", Subject: "s", RoleName: "r/x"},
		{AccountID: acct, Issuer: cfg.Issuer, Audience: "a", Subject: "s", RoleName: "r", PendingWindowDays: 3},
	} {
		if _, err := Claims(bad, a, now); err == nil {
			t.Errorf("bad config accepted: %+v", bad)
		}
	}
}

func TestSignedTokenVerifiesAgainstThePublishedKey(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := act(t, action.BackupDeletion, "backup:DeleteBackupVault", "arn:aws:backup:us-east-1:"+acct+":backup-vault:v1", nil)
	claims, _ := Claims(cfg, a, now)
	tok, err := Sign(claims, key, "k1")
	if err != nil {
		t.Fatal(err)
	}
	published, err := PublicKeySet(&key.PublicKey, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(published), `"d"`) {
		t.Fatal("the published key file contains the private part")
	}
	var set jose.JSONWebKeySet
	if err := json.Unmarshal(published, &set); err != nil || len(set.Keys) != 1 {
		t.Fatal("published key file unreadable")
	}
	sig, err := jose.ParseSigned(tok, []jose.SignatureAlgorithm{jose.ES256})
	if err != nil {
		t.Fatal(err)
	}
	if sig.Signatures[0].Header.KeyID != "k1" {
		t.Error("the token does not name its key")
	}
	payload, err := sig.Verify(set.Keys[0])
	if err != nil {
		t.Fatalf("token does not verify: %v", err)
	}
	if !strings.Contains(string(payload), "backup-vault:v1") {
		t.Error("payload lacks the target")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if _, err := sig.Verify(&other.PublicKey); err == nil {
		t.Error("token verified against another key")
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if _, err := Sign(claims, p384, "k1"); err == nil {
		t.Error("a key on another curve was accepted")
	}
	d, err := Discovery(cfg.Issuer)
	if err != nil || !strings.Contains(string(d), cfg.Issuer+"/jwks.json") {
		t.Errorf("discovery document wrong: %s %v", d, err)
	}
}

func TestPermissionPolicy(t *testing.T) {
	raw, err := PermissionPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > 10240 {
		t.Errorf("policy is %d characters; AWS allows 10,240 on a role", len(raw))
	}
	var doc struct {
		Statement []struct {
			Effect    string
			Action    any
			Resource  any
			Condition map[string]map[string]string
		}
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Statement) != 5 {
		t.Fatalf("%d statements", len(doc.Statement))
	}
	allowed := map[string]bool{}
	for _, s := range doc.Statement {
		label := s.Condition["StringEquals"]["aws:PrincipalTag/"+TagOperation]
		var actions []string
		switch v := s.Action.(type) {
		case string:
			actions = []string{v}
		case []any:
			for _, x := range v {
				actions = append(actions, x.(string))
			}
		}
		for _, a := range actions {
			allowed[a] = true
		}
		if s.Effect != "Allow" || len(actions) == 0 || actions[0] != label {
			t.Errorf("%v: not tied to its own label %q", actions, label)
		}
		res, _ := json.Marshal(s.Resource)
		if !strings.Contains(string(res), "${aws:PrincipalTag/qg_target}") || strings.Contains(string(res), `"*"`) {
			t.Errorf("%s: resource not tied to the target label: %s", label, res)
		}
		for op := range s.Condition {
			if strings.Contains(op, "Not") || strings.Contains(op, "IfExists") || op == "Null" {
				t.Errorf("%s: comparison %s would match a missing label", label, op)
			}
		}
		if s.Condition["StringEquals"]["aws:RequestedRegion"] != "${aws:PrincipalTag/qg_region}" {
			t.Errorf("%s: region not pinned", label)
		}
		if (label == "kms:ScheduleKeyDeletion") != (s.Condition["NumericEquals"]["kms:ScheduleKeyDeletionPendingWindowInDays"] == "30") {
			t.Errorf("%s: waiting period pin wrong", label)
		}
		if (label == "backup:DeleteBackupPlan") != (len(actions) == 2) {
			t.Errorf("%s: actions %v", label, actions)
		}
	}
	want := []string{"backup:DeleteBackupVault", "backup:DeleteRecoveryPoint", "backup:DeleteBackupPlan", "backup:DeleteBackupSelection", "kms:DisableKey", "kms:ScheduleKeyDeletion"}
	if len(allowed) != len(want) {
		t.Errorf("the role may perform %v", allowed)
	}
	for _, w := range want {
		if !allowed[w] {
			t.Errorf("the role may not perform %s", w)
		}
	}
	for _, banned := range []string{"sts:", "iam:", "NotAction", "NotResource", `"Action": "*"`} {
		if strings.Contains(string(raw), banned) {
			t.Errorf("policy contains %s", banned)
		}
	}
}

func TestTrustPolicy(t *testing.T) {
	raw, err := TrustPolicy(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		`"arn:aws:iam::000000000000:oidc-provider/keys.example.org/qg"`,
		`"keys.example.org/qg:aud": "quorum-gate-role"`,
		`"keys.example.org/qg:sub": "quorum-gate-checker"`,
		`"sts:RoleAuthorizedByIdp": "true"`,
		`"sts:TagSession"`,
		`"ForAllValues:StringEquals"`,
		`"aws:RequestTag/qg_operation": "*"`, `"aws:RequestTag/qg_target": "*"`,
		`"aws:RequestTag/qg_region": "*"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("trust policy lacks %s", want)
		}
	}
	if strings.Contains(s, `"AWS"`) || strings.Contains(s, `"Principal": "*"`) {
		t.Error("trust policy admits someone other than the issuer")
	}
}
