package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/stage1"
)

// Step is one thing the setup creates. Every step here is free of charge;
// the one billed item, the checker's key, is a separate command.
type Step struct {
	Name string
	// Head is true when the step runs in the management account.
	Head bool
	Do   [][]string
	Undo [][]string
}

// The names of the three organisation-wide rules.
const (
	RuleGated      = "qg-gated-operations"
	RuleOwnSetup   = "qg-gate-own-setup"
	RuleNeighbours = "qg-blocked-neighbours"
)

func (c Config) topicARN(head bool) string {
	if head {
		return "arn:aws:sns:us-east-1:" + c.HeadAccountID + ":" + AlarmTopic
	}
	return "arn:aws:sns:" + c.Region + ":" + c.MemberAccountID + ":" + AlarmTopic
}

// Steps lists what will be created, in order. The organisation-wide rules
// are not in this list: they come last and are handled by Apply, because
// their ids are only known once AWS has made them.
func Steps(c Config) ([]Step, error) {
	if err := c.Check(); err != nil {
		return nil, err
	}
	trust, err := rolepin.TrustPolicy(c.pin())
	if err != nil {
		return nil, err
	}
	perm, err := rolepin.PermissionPolicy(c.pin())
	if err != nil {
		return nil, err
	}
	server, _ := ServerPolicy(c)
	alarms, _ := Alarms(c)
	steps := []Step{
		{Name: "Register the gate as a token issuer",
			Do:   [][]string{{"iam", "create-open-id-connect-provider", "--url", c.Issuer, "--client-id-list", c.Audience}},
			Undo: [][]string{{"iam", "delete-open-id-connect-provider", "--open-id-connect-provider-arn", c.pin().ProviderARN()}}},
		{Name: "The privileged role, which only the checker's token can obtain",
			Do: [][]string{
				{"iam", "create-role", "--role-name", c.GateRole, "--assume-role-policy-document", string(trust), "--max-session-duration", "3600"},
				{"iam", "put-role-policy", "--role-name", c.GateRole, "--policy-name", "pinned", "--policy-document", string(perm)}},
			Undo: [][]string{
				{"iam", "delete-role-policy", "--role-name", c.GateRole, "--policy-name", "pinned"},
				{"iam", "delete-role", "--role-name", c.GateRole}}},
		{Name: "The server's role: read-only, to confirm a target exists",
			Do: [][]string{
				{"iam", "create-role", "--role-name", c.ServerRole, "--assume-role-policy-document", string(ServerTrust())},
				{"iam", "put-role-policy", "--role-name", c.ServerRole, "--policy-name", "read-only", "--policy-document", string(server)},
				{"iam", "create-instance-profile", "--instance-profile-name", c.ServerRole},
				{"iam", "add-role-to-instance-profile", "--instance-profile-name", c.ServerRole, "--role-name", c.ServerRole}},
			Undo: [][]string{
				{"iam", "remove-role-from-instance-profile", "--instance-profile-name", c.ServerRole, "--role-name", c.ServerRole},
				{"iam", "delete-instance-profile", "--instance-profile-name", c.ServerRole},
				{"iam", "delete-role-policy", "--role-name", c.ServerRole, "--policy-name", "read-only"},
				{"iam", "delete-role", "--role-name", c.ServerRole}}},
		{Name: "The one role that may retire the checker's key",
			Do:   [][]string{{"iam", "create-role", "--role-name", c.DeletionRole, "--assume-role-policy-document", string(DeletionTrust(c))}},
			Undo: [][]string{{"iam", "delete-role", "--role-name", c.DeletionRole}}},
	}
	if c.DemoServer {
		const managed = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
		s := &steps[2]
		s.Do = append(s.Do, []string{"iam", "attach-role-policy", "--role-name", c.ServerRole, "--policy-arn", managed})
		s.Undo = append([][]string{{"iam", "detach-role-policy", "--role-name", c.ServerRole, "--policy-arn", managed}}, s.Undo...)
	}
	for _, head := range []bool{false, true} {
		account, region := c.MemberAccountID, c.Region
		if head {
			account, region = c.HeadAccountID, "us-east-1"
		}
		topic := c.topicARN(head)
		st := Step{Name: "Alarms in the member account", Head: head,
			Do: [][]string{
				{"sns", "create-topic", "--region", region, "--name", AlarmTopic},
				{"sns", "set-topic-attributes", "--region", region, "--topic-arn", topic, "--attribute-name", "Policy", "--attribute-value", string(TopicPolicy(account, region))}}}
		if head {
			st.Name = "Alarms in the management account"
		}
		for _, a := range alarms {
			if a.Head != head {
				continue
			}
			put := []string{"events", "put-rule", "--region", region, "--name", a.Name, "--state", "ENABLED", "--description", a.Why, "--event-pattern", string(a.Pattern)}
			if a.Over > 0 {
				// A count: the rule only counts, and an alarm on its count
				// over a rolling 24 hours tells the topic.
				st.Do = append(st.Do, put,
					[]string{"cloudwatch", "put-metric-alarm", "--region", region, "--alarm-name", a.Name, "--alarm-description", a.Why,
						"--namespace", "AWS/Events", "--metric-name", "MatchedEvents", "--dimensions", "Name=RuleName,Value=" + a.Name,
						"--statistic", "Sum", "--period", "86400", "--evaluation-periods", "1",
						"--threshold", strconv.Itoa(a.Over), "--comparison-operator", "GreaterThanThreshold",
						"--treat-missing-data", "notBreaching", "--alarm-actions", topic})
				st.Undo = append(st.Undo,
					[]string{"cloudwatch", "delete-alarms", "--region", region, "--alarm-names", a.Name},
					[]string{"events", "delete-rule", "--region", region, "--name", a.Name})
				continue
			}
			st.Do = append(st.Do, put,
				[]string{"events", "put-targets", "--region", region, "--rule", a.Name, "--targets", "Id=1,Arn=" + topic})
			st.Undo = append(st.Undo,
				[]string{"events", "remove-targets", "--region", region, "--rule", a.Name, "--ids", "1"},
				[]string{"events", "delete-rule", "--region", region, "--name", a.Name})
		}
		st.Undo = append(st.Undo, []string{"sns", "delete-topic", "--region", region, "--topic-arn", topic})
		steps = append(steps, st)
	}
	return steps, nil
}

// Rules returns the three organisation-wide rules by name.
func Rules(c Config) (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, f := range map[string]func(Config) ([]byte, error){RuleGated: GatedRule, RuleOwnSetup: OwnSetupRule, RuleNeighbours: NeighbourRule} {
		b, err := f(c)
		if err != nil {
			return nil, err
		}
		// AWS counts the rule without the spaces a person wants.
		var compact any
		_ = json.Unmarshal(b, &compact)
		small, _ := json.Marshal(compact)
		if len(small) > MaxRuleBytes {
			return nil, fmt.Errorf("setup: rule %s is %d bytes; AWS allows %d", name, len(small), MaxRuleBytes)
		}
		out[name] = small
	}
	return out, nil
}

// Runner applies or removes a setup. AWS is the command line tool signed
// in to the management account.
type Runner struct {
	AWS   stage1.AWS
	Cfg   Config
	Log   func(string)
	Sleep func(time.Duration)

	member *stage1.Creds
}

func (r *Runner) log(format string, a ...any) {
	if r.Log != nil {
		r.Log(fmt.Sprintf(format, a...))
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

// start confirms which account the sign-in belongs to and gets a session
// in the member account through the organisation's access role.
func (r *Runner) start(ctx context.Context) error {
	if err := r.Cfg.Check(); err != nil {
		return err
	}
	if r.Sleep == nil {
		r.Sleep = time.Sleep
	}
	out, errText, err := r.AWS.Run(ctx, nil, "sts", "get-caller-identity")
	var who struct{ Account string }
	if err != nil || json.Unmarshal(out, &who) != nil {
		return errors.New("setup: no AWS sign-in: " + brief(errText))
	}
	if who.Account != r.Cfg.HeadAccountID {
		return errors.New("setup: the AWS sign-in in use is not for the management account named; nothing was changed")
	}
	out, errText, err = r.AWS.Run(ctx, nil, "sts", "assume-role", "--role-arn", "arn:aws:iam::"+r.Cfg.MemberAccountID+":role/"+r.Cfg.AccessRole,
		"--role-session-name", "qg-setup", "--duration-seconds", "3600")
	var res struct {
		Credentials struct{ AccessKeyId, SecretAccessKey, SessionToken string }
	}
	if err != nil || json.Unmarshal(out, &res) != nil || res.Credentials.SessionToken == "" {
		return errors.New("setup: cannot reach the member account: " + brief(errText))
	}
	r.member = &stage1.Creds{KeyID: res.Credentials.AccessKeyId, Secret: res.Credentials.SecretAccessKey, Token: res.Credentials.SessionToken}
	return nil
}

func (r *Runner) creds(head bool) *stage1.Creds {
	if head {
		return nil
	}
	return r.member
}

// ruleIDs finds the setup's organisation-wide rules that exist, by name.
func (r *Runner) ruleIDs(ctx context.Context) (map[string]string, error) {
	out, errText, err := r.AWS.Run(ctx, nil, "organizations", "list-policies", "--filter", "SERVICE_CONTROL_POLICY")
	if err != nil {
		return nil, errors.New("setup: cannot list organisation-wide rules: " + brief(errText))
	}
	var res struct{ Policies []struct{ Id, Name string } }
	if json.Unmarshal(out, &res) != nil {
		return nil, errors.New("setup: unreadable list of organisation-wide rules")
	}
	ids := map[string]string{}
	for _, p := range res.Policies {
		if p.Name == RuleGated || p.Name == RuleOwnSetup || p.Name == RuleNeighbours {
			ids[p.Name] = p.Id
		}
	}
	return ids, nil
}

// Apply creates everything, the organisation-wide rules last: once they
// are attached, the gate's own setup can no longer be changed by anyone in
// the member account, this program included. It stops at the first
// failure and removes nothing; run Destroy to clean up.
func (r *Runner) Apply(ctx context.Context) error {
	steps, err := Steps(r.Cfg)
	if err != nil {
		return err
	}
	rules, err := Rules(r.Cfg)
	if err != nil {
		return err
	}
	if err := r.start(ctx); err != nil {
		return err
	}
	existing, err := r.ruleIDs(ctx)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return errors.New("setup: organisation-wide rules from an earlier setup exist; run destroy first")
	}
	for _, s := range steps {
		for _, args := range s.Do {
			if _, errText, err := r.AWS.Run(ctx, r.creds(s.Head), args...); err != nil {
				return fmt.Errorf("setup stopped at %q (aws %s %s): %s. Run destroy to remove what was made", s.Name, args[0], args[1], brief(errText))
			}
		}
		r.log("done: %s", s.Name)
	}
	// Organisation-wide rules must be switched on for the organisation.
	// Switching them on is free and changes nothing by itself. Destroy
	// leaves them on.
	out, errText, err := r.AWS.Run(ctx, nil, "organizations", "list-roots")
	var roots struct {
		Roots []struct {
			Id          string
			PolicyTypes []struct{ Type, Status string }
		}
	}
	if err != nil || json.Unmarshal(out, &roots) != nil || len(roots.Roots) != 1 {
		return errors.New("setup stopped: the organisation's root is not readable: " + brief(errText) + ". Run destroy to remove what was made")
	}
	on := false
	for _, t := range roots.Roots[0].PolicyTypes {
		on = on || (t.Type == "SERVICE_CONTROL_POLICY" && t.Status == "ENABLED")
	}
	if !on {
		if _, errText, err := r.AWS.Run(ctx, nil, "organizations", "enable-policy-type", "--root-id", roots.Roots[0].Id, "--policy-type", "SERVICE_CONTROL_POLICY"); err != nil {
			return errors.New("setup stopped: organisation-wide rules could not be switched on: " + brief(errText) + ". Run destroy to remove what was made")
		}
		r.log("organisation-wide rules were off for this organisation; switched on (free; destroy leaves them on)")
	}
	// A new role takes a moment to be known everywhere.
	r.Sleep(10 * time.Second)
	for _, name := range []string{RuleNeighbours, RuleGated, RuleOwnSetup} {
		out, errText, err := r.AWS.Run(ctx, nil, "organizations", "create-policy", "--type", "SERVICE_CONTROL_POLICY", "--name", name,
			"--description", "Quorum Gate. Do not edit: changes raise an alarm.", "--content", string(rules[name]))
		var res struct {
			Policy struct{ PolicySummary struct{ Id string } }
		}
		if err != nil || json.Unmarshal(out, &res) != nil || res.Policy.PolicySummary.Id == "" {
			return fmt.Errorf("setup stopped creating rule %s: %s. Run destroy to remove what was made", name, brief(errText))
		}
		if _, errText, err := r.AWS.Run(ctx, nil, "organizations", "attach-policy", "--policy-id", res.Policy.PolicySummary.Id, "--target-id", r.Cfg.MemberAccountID); err != nil {
			return fmt.Errorf("setup stopped attaching rule %s: %s. Run destroy to remove what was made", name, brief(errText))
		}
		r.log("done: organisation-wide rule %s attached to the member account", name)
	}
	return r.probe(ctx)
}

// probe shows that AWS enforces the organisation-wide rules before setup
// says it is done: attaching a rule and AWS applying it are not the same
// moment. It asks, as the member account's administrator, to disable a key
// that does not exist. In force, AWS refuses the request outright. Not yet
// in force, AWS answers that there is no such key. Either way nothing is
// changed and nothing is charged.
func (r *Runner) probe(ctx context.Context) error {
	const noSuchKey = "00000000-0000-0000-0000-000000000000"
	for try := 0; try < 12; try++ {
		_, errText, err := r.AWS.Run(ctx, r.creds(false), "kms", "disable-key", "--key-id", noSuchKey, "--region", r.Cfg.Region)
		if err != nil && strings.Contains(errText, "AccessDenied") {
			r.log("done: AWS refuses a gated operation to the member account's administrator; the rules are in force")
			return nil
		}
		r.Sleep(10 * time.Second)
	}
	return errors.New("setup: the organisation-wide rules are attached, but after two minutes AWS still does not refuse a gated operation to the member account's administrator. Nothing is protected until it does. Check again before relying on the gate, or run destroy")
}

func missing(errText string) bool {
	for _, s := range []string{"NoSuchEntity", "NotFound", "ResourceNotFoundException", "PolicyNotAttachedException", "does not exist"} {
		if strings.Contains(errText, s) {
			return true
		}
	}
	return false
}

// Destroy removes everything Apply creates, rules first. It can be run
// after a partial setup and run again. It returns what it could not
// remove.
//
// keyID names the checker's key, or is empty when there is none. The key
// must be retired here, between detaching the rules and deleting the
// roles: while the gated-operations rule is attached it refuses
// kms:ScheduleKeyDeletion to every role but the gate's, the deletion role
// included; and once the deletion role is deleted, nobody can retire the
// key at all, because its policy names only that role. If retiring fails,
// nothing else is removed.
func (r *Runner) Destroy(ctx context.Context, keyID string) (left []string, err error) {
	steps, err := Steps(r.Cfg)
	if err != nil {
		return nil, err
	}
	if err := r.start(ctx); err != nil {
		return nil, err
	}
	ids, err := r.ruleIDs(ctx)
	if err != nil {
		return nil, err
	}
	for name, id := range ids {
		if _, errText, err := r.AWS.Run(ctx, nil, "organizations", "detach-policy", "--policy-id", id, "--target-id", r.Cfg.MemberAccountID); err != nil && !missing(errText) {
			left = append(left, "rule "+name+" is still attached: "+brief(errText))
			continue
		}
		if _, errText, err := r.AWS.Run(ctx, nil, "organizations", "delete-policy", "--policy-id", id); err != nil && !missing(errText) {
			left = append(left, "rule "+name+": "+brief(errText))
		}
	}
	if len(left) > 0 {
		// With a rule still attached, the rest cannot be removed anyway.
		return left, nil
	}
	if len(ids) > 0 {
		r.Sleep(10 * time.Second)
	}
	if keyID != "" {
		if err := r.retire(ctx, keyID); err != nil {
			return []string{err.Error() + "; the roles were kept so that it can still be retired. Run destroy again"}, nil
		}
		r.log("done: the checker's key %s is scheduled for deletion and no longer billed", keyID)
	}
	for i := len(steps) - 1; i >= 0; i-- {
		s := steps[i]
		for _, args := range s.Undo {
			if _, errText, err := r.AWS.Run(ctx, r.creds(s.Head), args...); err != nil && !missing(errText) {
				left = append(left, fmt.Sprintf("%s (aws %s %s): %s", s.Name, args[0], args[1], brief(errText)))
			}
		}
	}
	return left, nil
}
