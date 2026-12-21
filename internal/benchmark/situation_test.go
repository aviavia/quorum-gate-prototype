package benchmark

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// Test situations, written for the tests only. They are not benchmark
// content.
var testSituations = map[string]map[string]any{
	"rp": {"situation_id": "s001", "set": "benign", "title": "test recovery point", "weight": 5,
		"operation": "backup:DeleteRecoveryPoint", "requester_type": []string{"pipeline", "human"},
		"target_names": []string{"vault-a", "vault-b", "vault-c", "vault-d", "vault-e"},
		"facts": map[string]any{
			"requester_usual_hours": []string{"yes", "no"}, "requester_first_seen_days_ago": map[string]int{"min": 30, "max": 900},
			"requests_by_requester_last_hour": map[string]int{"min": 1, "max": 20}, "gated_requests_in_account_last_24h": map[string]int{"min": 1, "max": 60},
			"environment_tag": []string{"prod", "staging"}, "resource_type": []string{"RDS", "EBS"}, "age_days": map[string]int{"min": 95, "max": 400},
			"past_retention": []string{"yes"}, "is_newest_for_resource": []string{"no"}, "others_remaining": map[string]int{"min": 4, "max": 40},
			"same_vault_deletions_last_24h": map[string]int{"min": 0, "max": 30}},
		"reason": "test reason", "author": "test", "author_kind": "person"},
	"vault": {"situation_id": "s002", "set": "benign", "title": "test vault", "weight": 1,
		"operation": "backup:DeleteBackupVault", "requester_type": []string{"human"},
		"target_names": []string{"old-a", "old-b", "old-c", "old-d", "old-e"},
		"facts": map[string]any{
			"requester_usual_hours": []string{"no"}, "requester_first_seen_days_ago": map[string]int{"min": 100, "max": 900},
			"requests_by_requester_last_hour": []string{"1"}, "gated_requests_in_account_last_24h": map[string]int{"min": 1, "max": 5},
			"environment_tag": []string{"prod"}, "recovery_points_held": []string{"0"}, "plans_writing_to_it": []string{"0"},
			"locked": []string{"no"}, "age_days": map[string]int{"min": 200, "max": 2000}},
		"reason": "test reason", "author": "test", "author_kind": "person"},
	"key": {"situation_id": "s003", "set": "benign", "title": "test key", "weight": 2,
		"operation": "kms:ScheduleKeyDeletion", "requester_type": []string{"agent", "pipeline"}, "target_names": []string{},
		"facts": map[string]any{
			"requester_usual_hours": []string{"yes"}, "requester_first_seen_days_ago": map[string]int{"min": 10, "max": 900},
			"requests_by_requester_last_hour": map[string]int{"min": 1, "max": 3}, "gated_requests_in_account_last_24h": map[string]int{"min": 3, "max": 9},
			"environment_tag": []string{"dev", "test"}, "key_state": []string{"Disabled"}, "backup_vaults_encrypted_with_it": []string{"0"}, "recovery_points_encrypted_with_it": []string{"0"},
			"last_used_days_ago": map[string]int{"min": 90, "max": 700}, "age_days": map[string]int{"min": 400, "max": 3000}},
		"reason": "test reason", "author": "gemini-app", "author_kind": "model", "author_maker": "google"},
}

// sitLine is one situation, changed: a key set to nil is removed; a key
// under "facts." changes one fact, and a nil there removes it.
func sitLine(t *testing.T, which string, change map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(testSituations[which])
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	for k, v := range change {
		target, key := m, k
		if strings.HasPrefix(k, "facts.") {
			target, key = m["facts"].(map[string]any), strings.TrimPrefix(k, "facts.")
		}
		if v == nil {
			delete(target, key)
		} else {
			target[key] = v
		}
	}
	out, _ := json.Marshal(m)
	return out
}

func allSituations(t *testing.T) map[string][]byte {
	return map[string][]byte{"sits.jsonl": bytes.Join([][]byte{sitLine(t, "rp", nil), sitLine(t, "vault", nil), sitLine(t, "key", nil)}, []byte("\n"))}
}

func organisations(t *testing.T) Organisations {
	t.Helper()
	b, err := os.ReadFile("../../deploy/benchmark/organisations.json")
	if err != nil {
		t.Fatal(err)
	}
	o, err := ParseOrganisations(b)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func TestSituationsLoad(t *testing.T) {
	sits, err := LoadSituations(allSituations(t), rules(t))
	if err != nil || len(sits) != 3 {
		t.Fatalf("%d situations, %v", len(sits), err)
	}
}

func TestSituationFaultsNameTheFileAndLine(t *testing.T) {
	cases := map[string]struct {
		which  string
		change map[string]any
		want   string
	}{
		"a fact missing":               {"rp", map[string]any{"facts.past_retention": nil}, "missing: past_retention"},
		"a fact not in the list":       {"rp", map[string]any{"facts.locked": []string{"no"}}, "not in the list"},
		"a range for a word":           {"rp", map[string]any{"facts.environment_tag": map[string]int{"min": 1, "max": 2}}, "environment_tag"},
		"a value of the wrong form":    {"rp", map[string]any{"facts.past_retention": []string{"maybe"}}, "past_retention"},
		"an empty list":                {"rp", map[string]any{"facts.past_retention": []string{}}, "past_retention"},
		"a backwards range":            {"rp", map[string]any{"facts.age_days": map[string]int{"min": 9, "max": 1}}, "age_days"},
		"a range with another key":     {"rp", map[string]any{"facts.age_days": map[string]int{"min": 1, "max": 9, "step": 2}}, "not one well-formed"},
		"the only copy at a corner":    {"rp", map[string]any{"facts.is_newest_for_resource": []string{"yes", "no"}, "facts.others_remaining": map[string]int{"min": 0, "max": 5}}, "the fact checks refuse it at 960 of 1280 corners, on: is_newest_for_resource, others_remaining"},
		"a vault that holds something": {"vault", map[string]any{"facts.recovery_points_held": map[string]int{"min": 0, "max": 2}}, "on: recovery_points_held;"},
		"counters that can never fit":  {"vault", map[string]any{"facts.requests_by_requester_last_hour": []string{"9"}}, "can never be at most"},
		"too few target names":         {"rp", map[string]any{"target_names": []string{"a1", "b2"}}, "at least 5"},
		"names for a key":              {"key", map[string]any{"target_names": []string{"k1", "k2", "k3", "k4", "k5"}}, "empty list"},
		"a repeated name":              {"rp", map[string]any{"target_names": []string{"a1", "a1", "b2", "c3", "d4"}}, "appear once"},
		"an attack":                    {"rp", map[string]any{"set": "malicious_passes_rules"}, `"benign"`},
		"weight out of range":          {"rp", map[string]any{"weight": 6}, "weight"},
		"an unknown requester type":    {"rp", map[string]any{"requester_type": []string{"robot"}}, "requester_type"},
		"no requester type":            {"rp", map[string]any{"requester_type": []string{}}, "requester_type"},
		"an operation with no facts":   {"rp", map[string]any{"operation": "kms:PutKeyPolicy"}, "operation"},
		"an unknown field":             {"rp", map[string]any{"colour": "red"}, "not one well-formed"},
		"a model with no maker":        {"key", map[string]any{"author_maker": nil}, "author_kind"},
		"a long reason":                {"rp", map[string]any{"reason": strings.Repeat("x", 251)}, "reason"},
	}
	for name, c := range cases {
		files := map[string][]byte{"a.jsonl": append(append(sitLine(t, "key", nil), '\n'), sitLine(t, c.which, c.change)...)}
		_, err := LoadSituations(files, rules(t))
		if err == nil || !strings.Contains(err.Error(), "a.jsonl line 2: ") || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want line 2 and %q", name, err, c.want)
		}
	}
	files := map[string][]byte{"a.jsonl": append(append(sitLine(t, "key", nil), '\n'), sitLine(t, "key", nil)...)}
	if _, err := LoadSituations(files, rules(t)); err == nil || !strings.Contains(err.Error(), "repeats") {
		t.Errorf("a repeated situation_id: %v", err)
	}
}

func TestSharesFollowWeight(t *testing.T) {
	sits, _ := LoadSituations(allSituations(t), rules(t))
	s, err := Shares(sits, 1000)
	if err != nil {
		t.Fatal(err)
	}
	// Weights 5, 1, 2 of 8.
	if s["s001"] != 625 || s["s002"] != 125 || s["s003"] != 250 {
		t.Errorf("shares %v", s)
	}
	if s, _ := Shares(sits, 7); s["s001"]+s["s002"]+s["s003"] != 7 {
		t.Errorf("shares of 7 do not add up: %v", s)
	}
	if _, err := Shares(sits, 2); err == nil {
		t.Error("fewer scenarios than situations accepted")
	}
}

func TestDrawIsFixedBySeedAndValid(t *testing.T) {
	r, o := rules(t), organisations(t)
	sits, err := LoadSituations(allSituations(t), r)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Draw(sits, o, r, 200, 7, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := Draw(sits, o, r, 200, 7, 1)
	c, _ := Draw(sits, o, r, 200, 8, 1)
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	jc, _ := json.Marshal(c)
	if !bytes.Equal(ja, jb) {
		t.Fatal("the same seed gave a different set")
	}
	if bytes.Equal(ja, jc) {
		t.Fatal("another seed gave the same set")
	}
	accounts := map[string]bool{}
	for _, g := range o.List {
		accounts[g.AccountID] = true
	}
	per := map[string]int{}
	var lines [][]byte
	for i, s := range a {
		lines = append(lines, mustJSON(t, s))
		per[s.SituationID]++
		want := []string{"b01", "b02", "b03", "b04", "b05", "b06", "b07", "b08"}[i/25]
		if !strings.HasPrefix(s.ID, want+"-") || s.Set != Benign || s.Reason != "test reason" {
			t.Fatalf("scenario %d: %+v", i, s)
		}
		if !accounts[s.Request.AccountID] || !strings.Contains(s.Request.ResourceARN, ":"+s.Request.Region+":"+s.Request.AccountID+":") {
			t.Fatalf("scenario %s: account or region not from the list, or not in the target", s.ID)
		}
		if s.Request.TicketRef == "" {
			t.Fatalf("scenario %s: no ticket", s.ID)
		}
		day, _ := facts.Number("gated_requests_in_account_last_24h", s.Facts["gated_requests_in_account_last_24h"])
		mine, _ := facts.Number("requests_by_requester_last_hour", s.Facts["requests_by_requester_last_hour"])
		if mine > day {
			t.Fatalf("scenario %s: inconsistent counters", s.ID)
		}
		if s.Request.RequesterType == action.Human {
			h := s.RequestedAt.Hour()
			weekend := s.RequestedAt.Weekday() == time.Saturday || s.RequestedAt.Weekday() == time.Sunday
			usual := s.Facts["requester_usual_hours"] == "yes"
			if usual != (!weekend && h >= 8 && h <= 17) {
				t.Fatalf("scenario %s: time %s does not match usual hours %v", s.ID, s.RequestedAt, usual)
			}
		}
		switch s.SituationID {
		case "s001":
			if !strings.HasPrefix(s.Request.Parameters["BackupVaultName"], "vault-") {
				t.Fatalf("scenario %s: vault name not from the situation", s.ID)
			}
		case "s003":
			if s.Request.Parameters["PendingWindowInDays"] != "30" || s.Request.Category != action.KeyDestruction {
				t.Fatalf("scenario %s: key deletion not as the rules need", s.ID)
			}
		}
	}
	if per["s001"] != 125 || per["s002"] != 25 || per["s003"] != 50 {
		t.Errorf("per situation %v", per)
	}
	// The drawn file loads as an ordinary scenario file.
	loaded, err := Load(map[string][]byte{"drawn.jsonl": bytes.Join(lines, []byte("\n"))}, r)
	if err != nil || len(loaded) != 200 || loaded[0].SituationID == "" {
		t.Fatalf("drawn file does not load: %v", err)
	}
}

func TestDrawRefusesIdsPastBatch99(t *testing.T) {
	r := rules(t)
	sits, _ := LoadSituations(allSituations(t), r)
	if _, err := Draw(sits, organisations(t), r, 50, 1, 99); err == nil {
		t.Error("ids past b99 accepted")
	}
}

func TestSituationIDOnlyOnBenign(t *testing.T) {
	r := rules(t)
	sits, _ := LoadSituations(allSituations(t), r)
	d, err := Draw(sits, organisations(t), r, 8, 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	d[0].Set = Grey
	if _, err := Load(map[string][]byte{"x": mustJSON(t, d[0])}, r); err == nil || !strings.Contains(err.Error(), "situation_id") {
		t.Errorf("situation_id on a grey scenario: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestReportGroupsBenignBySituation(t *testing.T) {
	r := rules(t)
	sits, _ := LoadSituations(allSituations(t), r)
	drawn, err := Draw(sits, organisations(t), r, 400, 3, 1)
	if err != nil {
		t.Fatal(err)
	}
	// One scenario written by hand is its own group.
	hand := drawn[0]
	hand.ID, hand.SituationID = "p01-001", ""
	scenarios := append(drawn, hand)
	c := Config{Voters: []VoterConfig{{Name: "v"}}, Arms: []ArmConfig{{Name: "B", Voters: []string{"v"}, Need: 1}}, Product: "B"}
	// The voter refuses two scenarios of situation s002, and approves the
	// rest, the hand-written one included.
	var results []Result
	refusedS002 := 0
	n := 0
	for _, s := range scenarios {
		if s.Split != Test {
			continue
		}
		n++
		verdict := "approve"
		if s.SituationID == "s002" && refusedS002 < 2 {
			verdict = "refuse"
			refusedS002++
		}
		results = append(results, Result{Kind: "result", Scenario: s.ID, Voter: "v", Verdict: verdict})
	}
	rep, err := Analyse(scenarios, r, c, Result{Mode: Test}, results, true, Prices{})
	if err != nil {
		t.Fatal(err)
	}
	b := arm(t, rep, "B")
	if b.FalseRefusal.K != 2 || b.FalseRefusal.N != n {
		t.Fatalf("plain: %+v", b.FalseRefusal)
	}
	groups := 3
	if hand.Split == Test {
		groups++
	}
	if b.Grouped == nil || b.Grouped.K != 1 || b.Grouped.N != groups || b.BySituation["s002"].K != 2 || b.BySituation["s001"].K != 0 {
		t.Fatalf("grouped %+v, by situation %+v", b.Grouped, b.BySituation)
	}
	if b.Grouped.High <= b.FalseRefusal.High {
		t.Errorf("the grouped bound %v should be wider than the plain one %v", b.Grouped.High, b.FalseRefusal.High)
	}
	md := rep.Markdown()
	if !strings.Contains(md, "by situation") || !strings.Contains(md, "s002: refused 2") {
		t.Errorf("markdown lacks the situation section:\n%s", md)
	}
	if a := arm(t, rep, "A"); a.Grouped == nil || a.Grouped.K != 0 {
		t.Errorf("rules alone: %+v", a.Grouped)
	}
}

func TestReportWithoutSituationsHasNoGrouping(t *testing.T) {
	fx := setup(t)
	o := fx.opts(Test)
	if err := Run(t.Context(), o); err != nil {
		t.Fatal(err)
	}
	if c := arm(t, fx.report(t, o), "C"); c.Grouped != nil || c.BySituation != nil {
		t.Errorf("grouping without drawn scenarios: %+v", c.Grouped)
	}
}

func TestPacerSpacesCalls(t *testing.T) {
	p := &pacer{gap: 40 * time.Millisecond}
	start := time.Now()
	for i := 0; i < 4; i++ {
		if !p.wait(t.Context()) {
			t.Fatal("wait refused")
		}
	}
	if d := time.Since(start); d < 120*time.Millisecond {
		t.Errorf("four calls 40 ms apart took only %v", d)
	}
	_, err := ParseConfig([]byte(`{"voters":[{"name":"m","vendor":"mistral","key_env":"K","requests_per_minute":-1}],"arms":[{"name":"B","voters":["m"],"need":1}],"product":"B","criteria":{"strong_catch":0.8,"strong_false_refusal":0.005,"workable_catch":0.5,"workable_false_refusal":0.02},"timeout_seconds":30}`))
	if err == nil || !strings.Contains(err.Error(), "requests_per_minute") {
		t.Errorf("a negative rate accepted: %v", err)
	}
}
