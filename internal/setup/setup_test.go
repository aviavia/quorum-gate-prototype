package setup

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

const (
	head   = "111100001111"
	member = "222200002222"
)

func cfg() Config {
	return Config{HeadAccountID: head, MemberAccountID: member, Region: "us-east-1", AccessRole: "OrganizationAccountAccessRole",
		GateRole: "qg-gate", ServerRole: "qg-server", DeletionRole: "qg-key-retire",
		Issuer: "https://keys.example.org/qg", Audience: "quorum-gate", Subject: "quorum-gate-checker"}
}

type statement struct {
	Sid       string
	Effect    string
	Action    any
	Resource  any
	Condition map[string]any
	Principal any
}

func parse(t *testing.T, b []byte) []statement {
	t.Helper()
	var d struct{ Statement []statement }
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return d.Statement
}

func list(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, e.(string))
		}
		return out
	}
	return nil
}

func TestBadConfigurationIsRefused(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"the gate in the management account":     func(c *Config) { c.MemberAccountID = head },
		"a wildcard role name":                   func(c *Config) { c.GateRole = "qg-*" },
		"one role doing two jobs":                func(c *Config) { c.DeletionRole = c.ServerRole },
		"the access role as deletion role":       func(c *Config) { c.DeletionRole = c.AccessRole },
		"an http issuer":                         func(c *Config) { c.Issuer = "http://keys.example.org" },
		"a protected key that is not an address": func(c *Config) { c.ProtectedKeys = []string{"*"} },
		"no region":                              func(c *Config) { c.Region = "" },
	} {
		c := cfg()
		change(&c)
		if c.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := Steps(c); err == nil {
			t.Errorf("%s: steps were planned", name)
		}
	}
	if err := cfg().Check(); err != nil {
		t.Fatal(err)
	}
}

func TestRulesDenyForEveryoneAndFitAWSsLimit(t *testing.T) {
	rules, err := Rules(cfg())
	if err != nil {
		t.Fatal(err)
	}
	if len(rules) != 3 {
		t.Fatalf("%d rules", len(rules))
	}
	for name, b := range rules {
		if len(b) > MaxRuleBytes {
			t.Errorf("%s is %d bytes", name, len(b))
		}
		for _, s := range parse(t, b) {
			if s.Effect != "Deny" {
				t.Errorf("%s/%s is not a denial", name, s.Sid)
			}
			for _, a := range list(s.Action) {
				if strings.Contains(a, "*") {
					t.Errorf("%s/%s denies a wildcard action %s", name, s.Sid, a)
				}
			}
			// Only the gated-operations rule has an exception, and it is
			// the gate's role by its exact name.
			if name == RuleGated {
				like := s.Condition["ArnNotLike"].(map[string]any)["aws:PrincipalArn"]
				if like != "arn:aws:iam::*:role/qg-gate" {
					t.Errorf("exception is %v", like)
				}
			} else if s.Condition != nil {
				t.Errorf("%s/%s has an exception: %v", name, s.Sid, s.Condition)
			}
		}
	}
	gated := list(parse(t, rules[RuleGated])[0].Action)
	if strings.Join(gated, ",") != strings.Join(rolepin.GatedActions(), ",") {
		t.Errorf("gated rule covers %v", gated)
	}

	own := string(rules[RuleOwnSetup])
	for _, want := range []string{"arn:aws:iam::*:role/qg-gate", "arn:aws:iam::*:role/qg-server", "arn:aws:iam::*:role/qg-key-retire",
		"oidc-provider/keys.example.org/qg", "iam:UpdateAssumeRolePolicy", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:DeleteRole", "iam:CreateRole",
		"iam:PutRolePermissionsBoundary", "iam:TagRole", "iam:DeleteOpenIDConnectProvider", "iam:AddClientIDToOpenIDConnectProvider",
		"events:DisableRule", "events:RemoveTargets", "sns:DeleteTopic", "rule/qg-alarm-*", ":qg-alarms"} {
		if !strings.Contains(own, want) {
			t.Errorf("the own-setup rule does not mention %s", want)
		}
	}
	nb := string(rules[RuleNeighbours])
	for _, want := range []string{"backup:UpdateRecoveryPointLifecycle", "backup:DisassociateRecoveryPoint", "backup:UpdateBackupPlan", "backup:UpdateRegionSettings",
		"backup:UpdateGlobalSettings", "backup:PutBackupVaultAccessPolicy", "backup:DeleteBackupVaultAccessPolicy", "backup:DeleteBackupVaultLockConfiguration",
		"kms:PutKeyPolicy", "kms:DeleteImportedKeyMaterial"} {
		if !strings.Contains(nb, want) {
			t.Errorf("the neighbour rule does not block %s", want)
		}
	}
	// A gated action must not also sit in the neighbour rule, where it
	// would be denied to the gate itself.
	for _, a := range rolepin.GatedActions() {
		if strings.Contains(nb, `"`+a+`"`) || strings.Contains(own, `"`+a+`"`) {
			t.Errorf("%s is blocked for the gate too", a)
		}
	}
}

func TestProtectedListsNarrowOnlyTheRulesScopedByName(t *testing.T) {
	c := cfg()
	c.ProtectedKeys = []string{"arn:aws:kms:us-east-1:" + member + ":key/abc"}
	c.ProtectedVaults = []string{"arn:aws:backup:*:" + member + ":backup-vault:prod-*"}
	b, err := NeighbourRule(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range parse(t, b) {
		res := strings.Join(list(s.Resource), ",")
		switch s.Sid {
		case "KeyNeighbours":
			if res != c.ProtectedKeys[0] {
				t.Errorf("keys: %s", res)
			}
		case "VaultNeighbours":
			if res != c.ProtectedVaults[0] {
				t.Errorf("vaults: %s", res)
			}
		default:
			if res != "*" {
				t.Errorf("%s was narrowed to %s", s.Sid, res)
			}
		}
	}
}

func TestServerRoleCanOnlyRead(t *testing.T) {
	b, _ := ServerPolicy(cfg())
	for _, s := range parse(t, b) {
		for _, a := range list(s.Action) {
			verb := a[strings.IndexByte(a, ':')+1:]
			if !strings.HasPrefix(verb, "Describe") && !strings.HasPrefix(verb, "Get") && !strings.HasPrefix(verb, "List") {
				t.Errorf("the server role may %s", a)
			}
		}
	}
	demo := cfg()
	demo.DemoServer = true
	b, _ = ServerPolicy(demo)
	for _, s := range parse(t, b) {
		if s.Sid != "ReadATargetAndItsFacts" && (strings.Join(list(s.Resource), "") == "*" || !strings.Contains(strings.Join(list(s.Resource), ""), DemoPrefix)) {
			t.Errorf("a demo right is not held to the run's own things: %+v", s)
		}
	}
	steps, _ := Steps(demo)
	if do := steps[2].Do; !strings.Contains(strings.Join(do[len(do)-1], " "), "AmazonSSMManagedInstanceCore") || steps[2].Undo[0][1] != "detach-role-policy" {
		t.Error("the demo server is not managed, or is not unmanaged first on removal")
	}
	if !strings.Contains(string(ServerTrust()), "ec2.amazonaws.com") || strings.Contains(string(ServerTrust()), "AWS") {
		t.Error("the server role can be taken by something other than a server")
	}
	if got := string(DeletionTrust(cfg())); !strings.Contains(got, member+":role/OrganizationAccountAccessRole") || strings.Contains(got, ":root") {
		t.Errorf("deletion trust: %s", got)
	}
}

func TestAlarmsCoverWhatWasDecided(t *testing.T) {
	alarms, err := Alarms(cfg())
	if err != nil {
		t.Fatal(err)
	}
	all := ""
	headOnly := ""
	for _, a := range alarms {
		if !strings.HasPrefix(a.Name, RulePrefix) {
			t.Errorf("alarm %s is outside the protected name range", a.Name)
		}
		var p map[string]any
		if json.Unmarshal(a.Pattern, &p) != nil {
			t.Errorf("alarm %s has an unreadable pattern", a.Name)
		}
		all += string(a.Pattern)
		if a.Head {
			headOnly += string(a.Pattern)
		}
	}
	for _, want := range []string{"ScheduleKeyDeletion", "CancelKeyDeletion", "EnableKey", "UpdateAssumeRolePolicy", "qg-gate", "qg-key-retire",
		"DeleteOpenIDConnectProvider", "CreateAccountAssignment", "PutInlinePolicyToPermissionSet", "CreateGroupMembership"} {
		if !strings.Contains(all, want) {
			t.Errorf("no alarm on %s", want)
		}
	}
	for _, want := range []string{"UpdatePolicy", "DetachPolicy", "DeletePolicy", "MoveAccount", "CreateAccountAssignment"} {
		if !strings.Contains(headOnly, want) {
			t.Errorf("no management-account alarm on %s", want)
		}
	}
}

// fake records calls and plays AWS for the runner.
type fake struct {
	account  string
	calls    []string
	failOn   string
	policies map[string]string // name -> id
	attached map[string]bool
	noDelete bool
	// lateBy is how many times the probe is answered "no such key" before
	// AWS starts refusing: the rules attached but not yet in force.
	lateBy int
	probes int
}

func (f *fake) Run(_ context.Context, creds *stage1.Creds, args ...string) ([]byte, string, error) {
	who := "head"
	if creds != nil {
		who = creds.Token
	}
	call := who + ": " + args[0] + " " + args[1]
	f.calls = append(f.calls, call)
	ok := func(v any) ([]byte, string, error) { b, _ := json.Marshal(v); return b, "", nil }
	if f.failOn != "" && strings.Contains(call+" "+strings.Join(args, " "), f.failOn) {
		return nil, "AccessDenied: no", errors.New("exit 254")
	}
	get := func(name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	switch args[0] + " " + args[1] {
	case "sts get-caller-identity":
		return ok(map[string]string{"Account": f.account})
	case "sts assume-role":
		role := get("--role-arn")
		name := "member"
		if strings.HasSuffix(role, "/qg-key-retire") {
			if f.noDelete {
				return nil, "AccessDenied", errors.New("exit 254")
			}
			name = "deletion"
		}
		return ok(map[string]any{"Credentials": map[string]string{"AccessKeyId": "k", "SecretAccessKey": "s", "SessionToken": name}})
	case "kms disable-key":
		if who != "member" {
			return nil, "NotFoundException", errors.New("exit 254")
		}
		f.probes++
		if len(f.attached) < 3 || f.probes <= f.lateBy {
			return nil, "NotFoundException: no such key", errors.New("exit 254")
		}
		return nil, "AccessDeniedException: with an explicit deny in a service control policy", errors.New("exit 254")
	case "organizations list-policies":
		var ps []map[string]string
		for n, id := range f.policies {
			ps = append(ps, map[string]string{"Id": id, "Name": n})
		}
		ps = append(ps, map[string]string{"Id": "p-full", "Name": "FullAWSAccess"})
		return ok(map[string]any{"Policies": ps})
	case "organizations list-roots":
		return ok(map[string]any{"Roots": []map[string]any{{"Id": "r-1", "PolicyTypes": []map[string]string{}}}})
	case "organizations create-policy":
		id := "p-" + get("--name")
		f.policies[get("--name")] = id
		return ok(map[string]any{"Policy": map[string]any{"PolicySummary": map[string]string{"Id": id}}})
	case "organizations attach-policy":
		f.attached[get("--policy-id")] = true
	case "organizations detach-policy":
		delete(f.attached, get("--policy-id"))
	case "organizations delete-policy":
		for n, id := range f.policies {
			if id == get("--policy-id") {
				delete(f.policies, n)
			}
		}
	case "kms create-key":
		return ok(map[string]any{"KeyMetadata": map[string]string{"KeyId": "key-1"}})
	}
	return ok(nil)
}

func runner(f *fake) *Runner {
	f.account, f.policies, f.attached = head, map[string]string{}, map[string]bool{}
	return &Runner{AWS: f, Cfg: cfg(), Sleep: func(time.Duration) {}}
}

func index(calls []string, sub string) int {
	for i, c := range calls {
		if strings.Contains(c, sub) {
			return i
		}
	}
	return -1
}

func TestApplyAttachesTheRulesLastAndWorksInTheRightAccounts(t *testing.T) {
	f := &fake{}
	r := runner(f)
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.attached) != 3 {
		t.Fatalf("attached: %v", f.attached)
	}
	if e, c := index(f.calls, "enable-policy-type"), index(f.calls, "organizations create-policy"); e < 0 || e > c {
		t.Fatal("organisation-wide rules were not switched on before the rules were made")
	}
	firstRule := index(f.calls, "organizations create-policy")
	for i, c := range f.calls {
		if (strings.Contains(c, " iam ") || strings.Contains(c, " events ") || strings.Contains(c, " sns ")) && i > firstRule {
			t.Fatalf("%q ran after the rules began", c)
		}
		if strings.Contains(c, " iam ") && !strings.HasPrefix(c, "member:") {
			t.Fatalf("%q did not run in the member account", c)
		}
		if strings.Contains(c, "organizations") && !strings.HasPrefix(c, "head:") {
			t.Fatalf("%q did not run in the management account", c)
		}
	}
	if index(f.calls, "head: events put-rule") < 0 || index(f.calls, "member: events put-rule") < 0 {
		t.Fatal("alarms were not created in both accounts")
	}
	if err := r.Apply(context.Background()); err == nil {
		t.Fatal("a second setup ran over the first")
	}
}

func TestApplyStopsAtTheFirstFailureAndNothingIsAttached(t *testing.T) {
	f := &fake{}
	r := runner(f)
	f.failOn = "put-role-policy"
	err := r.Apply(context.Background())
	if err == nil || !strings.Contains(err.Error(), "Run destroy") || len(f.policies) != 0 {
		t.Fatalf("err %v, rules %v", err, f.policies)
	}
}

func TestWrongSignInChangesNothing(t *testing.T) {
	f := &fake{}
	r := runner(f)
	f.account = member
	if err := r.Apply(context.Background()); err == nil || len(f.calls) != 1 {
		t.Fatalf("err %v, calls %v", err, f.calls)
	}
	if _, err := r.Destroy(context.Background(), ""); err == nil {
		t.Fatal("destroy ran with the wrong sign-in")
	}
}

func TestDestroyDetachesFirstAndCanRunTwice(t *testing.T) {
	f := &fake{}
	r := runner(f)
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	left, err := r.Destroy(context.Background(), "")
	if err != nil || len(left) != 0 {
		t.Fatalf("left %v, err %v", left, err)
	}
	if len(f.policies) != 0 || len(f.attached) != 0 {
		t.Fatalf("rules left: %v %v", f.policies, f.attached)
	}
	if d, i := index(f.calls, "detach-policy"), index(f.calls, "iam delete-role"); d < 0 || i < 0 || d > i {
		t.Fatalf("the roles were removed before the rules were detached: %v", f.calls)
	}
	if left, err := r.Destroy(context.Background(), ""); err != nil || len(left) != 0 {
		t.Fatalf("second destroy: %v %v", left, err)
	}
}

func TestDestroyStopsWhileARuleIsStillAttached(t *testing.T) {
	f := &fake{}
	r := runner(f)
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls, f.failOn = nil, "detach-policy"
	left, _ := r.Destroy(context.Background(), "")
	if len(left) != 3 || index(f.calls, " iam ") >= 0 {
		t.Fatalf("left %v; calls %v", left, f.calls)
	}
}

func TestNoKeyUnlessItCanBeRetired(t *testing.T) {
	f := &fake{}
	r := runner(f)
	f.noDelete = true
	if _, err := r.CreateKey(context.Background(), strings.Repeat("ab", 48)); err == nil || index(f.calls, "kms create-key") >= 0 {
		t.Fatalf("a key was created that nobody could retire: %v", err)
	}
	f.noDelete = false
	if _, err := r.CreateKey(context.Background(), strings.Repeat("0", 96)); err == nil {
		t.Fatal("a key was locked to the measurement of debug mode")
	}
	id, err := r.CreateKey(context.Background(), strings.Repeat("ab", 48))
	if err != nil || id != "key-1" {
		t.Fatalf("%q %v", id, err)
	}
	f.calls = nil
	if err := r.RetireKey(context.Background(), id); err != nil || index(f.calls, "deletion: kms schedule-key-deletion") < 0 {
		t.Fatalf("retire: %v %v", err, f.calls)
	}
}

// TestDestroyRetiresTheKeyInTheOneWindow: the key is retired after the rules
// are detached (they refuse it to the deletion role) and before the roles
// are deleted (after that nobody could retire it). If retiring fails, the
// roles stay.
func TestDestroyRetiresTheKeyInTheOneWindow(t *testing.T) {
	f := &fake{}
	r := runner(f)
	if err := r.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.calls = nil
	left, err := r.Destroy(context.Background(), "key-1")
	if err != nil || len(left) != 0 {
		t.Fatalf("left %v, err %v", left, err)
	}
	d, k, i := index(f.calls, "detach-policy"), index(f.calls, "deletion: kms schedule-key-deletion"), index(f.calls, "iam delete-role")
	if d < 0 || k < 0 || i < 0 || !(d < k && k < i) {
		t.Fatalf("order detach %d, retire %d, delete role %d: %v", d, k, i, f.calls)
	}

	f2 := &fake{}
	r2 := runner(f2)
	if err := r2.Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	f2.calls, f2.failOn = nil, "schedule-key-deletion"
	left, _ = r2.Destroy(context.Background(), "key-1")
	if len(left) != 1 || index(f2.calls, "iam delete-role") >= 0 {
		t.Fatalf("roles removed although the key was not retired: %v %v", left, f2.calls)
	}
}

func TestSetupIsNotDoneUntilAWSRefusesAGatedOperation(t *testing.T) {
	// In force after a few tries: setup waits and then finishes.
	f := &fake{lateBy: 3}
	if err := runner(f).Apply(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.probes != 4 {
		t.Fatalf("%d probes", f.probes)
	}
	if last := f.calls[len(f.calls)-1]; last != "member: kms disable-key" {
		t.Fatalf("the last call was %q, not the probe as the member account's administrator", last)
	}
	// Never in force: setup does not say it is done.
	f = &fake{lateBy: 1000}
	if err := runner(f).Apply(context.Background()); err == nil || !strings.Contains(err.Error(), "Nothing is protected") {
		t.Fatalf("setup finished although AWS never refused the probe: %v", err)
	}
}

// Alarm A: a deletion that was carried out by anything but the gate's own
// sessions. Alarm B: a count, with the customer's number, default 100.
func TestTheTwoDeletionAlarms(t *testing.T) {
	c := cfg()
	alarms, _ := Alarms(c)
	byName := map[string]Alarm{}
	for _, a := range alarms {
		byName[a.Name] = a
	}
	out := string(byName[RulePrefix+"outside-the-gate"].Pattern)
	for _, want := range []string{"DeleteRecoveryPoint", "DeleteBackupVault", "DeleteBackupPlan", "DisableKey", "ScheduleKeyDeletion",
		`"anything-but":{"prefix":"arn:aws:sts::` + c.MemberAccountID + `:assumed-role/` + c.GateRole + `/"}`,
		`"errorCode":[{"exists":false}]`, `"arn":[{"exists":false}]`, "aws.backup", "aws.kms"} {
		if !strings.Contains(out, want) {
			t.Errorf("the alarm on deletions outside the gate lacks %s: %s", want, out)
		}
	}
	if byName[RulePrefix+"outside-the-gate"].Over != 0 {
		t.Error("one deletion outside the gate must be enough")
	}
	if n := byName[RulePrefix+"many-deletions"].Over; n != DefaultDailyDeletions {
		t.Errorf("default daily number = %d", n)
	}
	c.DailyDeletions = 40
	steps, err := Steps(c)
	if err != nil {
		t.Fatal(err)
	}
	var all, undo []string
	for _, s := range steps {
		for _, d := range s.Do {
			all = append(all, strings.Join(d, " "))
		}
		for _, u := range s.Undo {
			undo = append(undo, strings.Join(u, " "))
		}
	}
	do := strings.Join(all, "\n")
	for _, want := range []string{
		"cloudwatch put-metric-alarm --region " + c.Region + " --alarm-name " + RulePrefix + "many-deletions",
		"--metric-name MatchedEvents --dimensions Name=RuleName,Value=" + RulePrefix + "many-deletions",
		"--period 86400 --evaluation-periods 1 --threshold 40 --comparison-operator GreaterThanThreshold --treat-missing-data notBreaching",
		"events put-targets --region " + c.Region + " --rule " + RulePrefix + "outside-the-gate",
	} {
		if !strings.Contains(do, want) {
			t.Errorf("setup lacks: %s", want)
		}
	}
	if strings.Contains(do, "put-targets --region "+c.Region+" --rule "+RulePrefix+"many-deletions") {
		t.Error("the count must not send every deletion to the topic")
	}
	if !strings.Contains(strings.Join(undo, "\n"), "cloudwatch delete-alarms --region "+c.Region+" --alarm-names "+RulePrefix+"many-deletions") {
		t.Error("destroy leaves the counting alarm behind")
	}
	// Nobody may change the counting alarm, and only this account's own
	// alarms may publish to the topic.
	own, _ := OwnSetupRule(c)
	for _, want := range []string{"cloudwatch:DeleteAlarms", "cloudwatch:PutMetricAlarm", "cloudwatch:DisableAlarmActions", "cloudwatch:SetAlarmState", "alarm:" + RulePrefix + "*"} {
		if !strings.Contains(string(own), want) {
			t.Errorf("the rule on the gate's own setup lacks %s", want)
		}
	}
	topic := string(TopicPolicy(c.MemberAccountID, c.Region))
	if !strings.Contains(topic, "cloudwatch.amazonaws.com") || !strings.Contains(topic, "aws:SourceAccount") || !strings.Contains(topic, "alarm:"+RulePrefix+"*") {
		t.Errorf("topic policy: %s", topic)
	}
	c.DailyDeletions = -1
	if c.Check() == nil {
		t.Error("a negative daily number was accepted")
	}
}

func TestTheDailyNumberComesFromTheEnvironment(t *testing.T) {
	env := map[string]string{"QG_SETUP_HEAD_ACCOUNT_ID": "111100001111", "QG_SETUP_MEMBER_ACCOUNT_ID": "222200002222", "QG_SETUP_ISSUER": "https://keys.example.com"}
	get := func(k string) string { return env[k] }
	c, err := FromEnv(get)
	if err != nil || c.dailyDeletions() != DefaultDailyDeletions {
		t.Fatalf("%v %d", err, c.dailyDeletions())
	}
	env["QG_SETUP_DAILY_DELETIONS"] = "250"
	if c, err = FromEnv(get); err != nil || c.dailyDeletions() != 250 {
		t.Fatalf("%v %d", err, c.dailyDeletions())
	}
	for _, bad := range []string{"0", "-3", "many", "1.5"} {
		env["QG_SETUP_DAILY_DELETIONS"] = bad
		if _, err = FromEnv(get); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}
