package record

import (
	"crypto/ed25519"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

var t0 = time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

var n int

func act(requester, vault string) action.RawAction {
	n++
	return action.RawAction{ID: fmt.Sprintf("req-%d", n), RequesterID: requester, RequesterType: action.Pipeline, Category: action.BackupDeletion,
		Operation: "backup:DeleteRecoveryPoint", AccountID: "111122223333", Region: "us-east-1",
		ResourceARN: "arn:aws:backup:us-east-1:111122223333:recovery-point:" + fmt.Sprint(n), Parameters: map[string]string{"BackupVaultName": vault},
		TicketRef: "SECRET-TICKET-TEXT", RequestedAt: t0}
}

func open(t *testing.T, dir string, k ed25519.PrivateKey, now time.Time) (*Store, string) {
	t.Helper()
	s, status, err := Open(dir, k, now)
	if err != nil {
		t.Fatal(err)
	}
	return s, status
}

func factsAt(s *Store, a action.RawAction, now time.Time) facts.Facts {
	f := facts.Facts{}
	s.AddFacts(f, a, now)
	return f
}

func TestANewRecordGivesNothingUntilItCoversThePeriod(t *testing.T) {
	dir, k := t.TempDir(), key(t)
	s, status := open(t, dir, k, t0)
	if !strings.Contains(status, "none found") {
		t.Errorf("status: %s", status)
	}
	a := act("ci", "v")
	if f := factsAt(s, a, t0); len(f) != 0 {
		t.Fatalf("a record a moment old gave %v", f)
	}
	s.Record(a, true, t0)
	if f := factsAt(s, act("ci", "v"), t0.Add(2*time.Hour)); len(f) != 1 || f["requests_by_requester_last_hour"] != "1" {
		t.Errorf("after two hours: %v", f)
	}
	f := factsAt(s, act("ci", "v"), t0.Add(25*time.Hour))
	if _, there := f["requester_first_seen_days_ago"]; there || f["gated_requests_in_account_last_24h"] != "1" {
		t.Errorf("after a day: %v", f)
	}
	f = factsAt(s, act("stranger", "v"), t0.Add(31*24*time.Hour))
	if f["requester_first_seen_days_ago"] != "0" {
		t.Errorf("a requester never seen, after a month of record: %v", f)
	}
	if _, there := f["requester_usual_hours"]; there {
		t.Error("usual hours given for a requester with no history")
	}
}

func TestTheRecordSurvivesARestart(t *testing.T) {
	dir, k := t.TempDir(), key(t)
	s, _ := open(t, dir, k, t0)
	// Forty days of a pipeline working at ten in the morning.
	for d := 0; d < 40; d++ {
		if err := s.Record(act("ci", "daily"), true, t0.Add(time.Duration(d)*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	now := t0.Add(40 * 24 * time.Hour)
	for i := 0; i < 3; i++ {
		s.Record(act("ci", "daily"), true, now.Add(-time.Duration(i+1)*10*time.Minute))
	}
	seq, hash := s.Head()

	s2, status := open(t, dir, k, now) // the restart
	if seq2, hash2 := s2.Head(); seq2 != seq || hash2 != hash || !strings.Contains(status, "43 requests") {
		t.Fatalf("after the restart: %d %s, %s", seq2, hash2, status)
	}
	f := factsAt(s2, act("ci", "daily"), now)
	want := facts.Facts{"requests_by_requester_last_hour": "4", "gated_requests_in_account_last_24h": "5", "same_vault_deletions_last_24h": "4",
		"requester_first_seen_days_ago": "40", "requester_usual_hours": "yes"}
	for k, v := range want {
		if f[k] != v {
			t.Errorf("%s = %q, want %q", k, f[k], v)
		}
	}
	if err := f.Validate(); err != nil {
		t.Error(err)
	}
	// The same requester at three in the morning.
	night := time.Date(2026, 7, 11, 3, 0, 0, 0, time.UTC)
	if f := factsAt(s2, act("ci", "daily"), night); f["requester_usual_hours"] != "no" {
		t.Errorf("at night: %v", f)
	}
	// A request asked about twice is counted once.
	again := act("ci", "daily")
	s2.Record(again, true, now)
	s2.Record(again, true, now)
	if seq3, _ := s2.Head(); seq3 != seq+1 {
		t.Errorf("one request was recorded twice")
	}
	if f := factsAt(s2, again, now); f["requests_by_requester_last_hour"] != "4" {
		t.Errorf("a request counted itself twice: %v", f)
	}
}

func TestNothingARequesterWroteIsStored(t *testing.T) {
	dir, k := t.TempDir(), key(t)
	s, _ := open(t, dir, k, t0)
	s.Record(act("ci", "v"), false, t0)
	b, _ := os.ReadFile(filepath.Join(dir, linesFile))
	if strings.Contains(string(b), "SECRET-TICKET-TEXT") || strings.Contains(string(b), "recovery-point") {
		t.Fatalf("the record holds request text: %s", b)
	}
	if !strings.Contains(string(b), `"approved":false`) {
		t.Error("the decision is not recorded")
	}
	if info, _ := os.Stat(filepath.Join(dir, linesFile)); info.Mode().Perm() != 0o600 {
		t.Errorf("the record is readable by others: %v", info.Mode())
	}
}

// filled makes a record of n requests an hour apart and returns its files.
func filled(t *testing.T, dir string, k ed25519.PrivateKey, n int) (lines, hd string) {
	t.Helper()
	s, _ := open(t, dir, k, t0)
	for i := 0; i < n; i++ {
		s.Record(act("ci", "v"), true, t0.Add(time.Duration(i)*time.Hour))
	}
	return filepath.Join(dir, linesFile), filepath.Join(dir, headFile)
}

func TestATamperedRecordIsSetAsideNotBelieved(t *testing.T) {
	later := t0.Add(48 * time.Hour)
	cases := map[string]func(t *testing.T, lines, hd string, k ed25519.PrivateKey){
		"a line edited to make a requester look established": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) {
			b, _ := os.ReadFile(lines)
			os.WriteFile(lines, []byte(strings.Replace(string(b), "2026-06-01T12", "2025-06-01T12", 1)), 0o600)
		},
		"the newest lines removed to hide a burst": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) {
			b, _ := os.ReadFile(lines)
			all := strings.SplitAfter(string(b), "\n")
			os.WriteFile(lines, []byte(strings.Join(all[:5], "")), 0o600)
		},
		"the oldest lines removed": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) {
			b, _ := os.ReadFile(lines)
			all := strings.SplitAfter(string(b), "\n")
			os.WriteFile(lines, []byte(strings.Join(all[5:], "")), 0o600)
		},
		"a line taken out of the middle": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) {
			b, _ := os.ReadFile(lines)
			all := strings.SplitAfter(string(b), "\n")
			os.WriteFile(lines, []byte(strings.Join(append(all[:3], all[4:]...), "")), 0o600)
		},
		"the head removed":  func(t *testing.T, lines, hd string, k ed25519.PrivateKey) { os.Remove(hd) },
		"the lines removed": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) { os.Remove(lines) },
		"the head signed by another key": func(t *testing.T, lines, hd string, k ed25519.PrivateKey) {
			other := t.TempDir()
			l2, h2 := filled(t, other, key(t), 10)
			b, _ := os.ReadFile(l2)
			os.WriteFile(lines, b, 0o600)
			b, _ = os.ReadFile(h2)
			os.WriteFile(hd, b, 0o600)
		},
	}
	for name, tamper := range cases {
		dir, k := t.TempDir(), key(t)
		lines, hd := filled(t, dir, k, 10)
		tamper(t, lines, hd, k)
		s, status := open(t, dir, k, later)
		if !strings.Contains(status, "DID NOT VERIFY") {
			t.Errorf("%s: believed. %s", name, status)
			continue
		}
		if seq, _ := s.Head(); seq != 0 {
			t.Errorf("%s: the new record is not empty", name)
		}
		if f := factsAt(s, act("ci", "v"), later); len(f) != 0 {
			t.Errorf("%s: an emptied record gave facts: %v", name, f)
		}
		if aside, _ := filepath.Glob(filepath.Join(dir, "set-aside-*")); len(aside) != 1 {
			t.Errorf("%s: the old record was not kept aside", name)
		}
	}
}

func TestLinesWrittenAfterTheSignedHeadAreIgnored(t *testing.T) {
	dir, k := t.TempDir(), key(t)
	lines, _ := filled(t, dir, k, 10)
	b, _ := os.ReadFile(lines)
	// Someone without the key appends lines that make a new requester look
	// a year old.
	forged := Line{Seq: 11, At: t0.Add(-300 * 24 * time.Hour), ActionID: "forged", Requester: "attacker", Account: "111122223333", Operation: "kms:DisableKey", Approved: true, Prev: "x"}
	forged.Hash = forged.hash()
	os.WriteFile(lines, append(b, []byte(fmt.Sprintf(`{"seq":11,"at":"2025-08-05T10:00:00Z","action_id":"forged","requester":"attacker","account":"111122223333","operation":"kms:DisableKey","approved":true,"prev":"x","hash":%q}`+"\n", forged.Hash))...), 0o600)
	s, status := open(t, dir, k, t0.Add(40*24*time.Hour))
	if strings.Contains(status, "DID NOT VERIFY") {
		t.Fatalf("a crash between a line and its head would lose the record: %s", status)
	}
	if seq, _ := s.Head(); seq != 10 {
		t.Fatalf("head %d", seq)
	}
	if f := factsAt(s, act("attacker", "v"), t0.Add(40*24*time.Hour)); f["requester_first_seen_days_ago"] != "0" {
		t.Errorf("a forged line was believed: %v", f)
	}
}

func TestOldLinesAreDroppedAndTheRecordStillVerifies(t *testing.T) {
	dir, k := t.TempDir(), key(t)
	s, _ := open(t, dir, k, t0)
	s.Record(act("old", "v"), true, t0)
	s.Record(act("ci", "v"), true, t0.Add(100*24*time.Hour))
	now := t0.Add(450 * 24 * time.Hour)
	s, status := open(t, dir, k, now)
	if !strings.Contains(status, "2 requests") {
		t.Fatalf("%s", status)
	}
	f := factsAt(s, act("old", "v"), now)
	if f["requester_first_seen_days_ago"] != "0" {
		t.Errorf("a requester last seen 450 days ago: %v", f)
	}
	// And again: the shortened record is itself a valid record.
	s, status = open(t, dir, k, now)
	if strings.Contains(status, "DID NOT VERIFY") || !strings.Contains(status, "1 requests") {
		t.Fatalf("after dropping old lines: %s", status)
	}
	s.Record(act("ci", "v"), true, now)
	if _, status = open(t, dir, k, now); strings.Contains(status, "DID NOT VERIFY") {
		t.Fatalf("after adding to a shortened record: %s", status)
	}
}
