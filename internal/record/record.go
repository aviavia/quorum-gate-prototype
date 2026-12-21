// Package record is a verifier's own record of the requests it has judged,
// kept on disk so that it survives a restart (accepted
// 2026-12-19). From it the verifier gives the facts about a
// requester and about recent requests.
//
// Each verifier has its own record. No verifier reads another's, and none
// takes it from the gate.
//
// What it holds, per request: the time, the action's id, the requester's
// id, the account, the operation, the kind of target, the vault for a
// recovery point, and this verifier's decision. Never request text, a
// ticket reference, a proof or a fact value: nothing a requester wrote is
// ever read back from here and shown to a model.
//
// How it is protected: each line is chained to the one before it, and the
// verifier signs the head of the chain, the number of its first line and
// the time the record began, with its own key. A record whose chain or
// signature does not hold is set aside and treated as no record. Lines
// written after the last signed head are ignored.
//
// What it does not do: it cannot tell that the whole record was put back to
// an older, validly signed copy. The verifier prints the head at start and
// as it goes, so that a copy kept elsewhere can show that.
//
// Signatures are Ed25519 from the Go standard library.
package record

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// Line is one judged request.
type Line struct {
	Seq       int64     `json:"seq"`
	At        time.Time `json:"at"`
	ActionID  string    `json:"action_id"`
	Requester string    `json:"requester"`
	Account   string    `json:"account"`
	Operation string    `json:"operation"`
	Kind      string    `json:"kind,omitempty"`
	Vault     string    `json:"vault,omitempty"`
	Approved  bool      `json:"approved"`
	Prev      string    `json:"prev"`
	Hash      string    `json:"hash"`
}

// head is what the verifier signs: where the chain ends, where it starts,
// and since when the record has been kept.
type head struct {
	Seq       int64     `json:"seq"`
	Hash      string    `json:"hash"`
	FirstSeq  int64     `json:"first_seq"`
	Since     time.Time `json:"since"`
	Signature string    `json:"signature"`
}

const (
	lineDomain = "quorum-gate/verifier-record/line/v1\n"
	headDomain = "quorum-gate/verifier-record/head/v1\n"
	genesis    = "0000000000000000000000000000000000000000000000000000000000000000"

	// Keep is how far back the record goes.
	Keep = 400 * 24 * time.Hour
	// A requester's history is spoken of only when the record has been
	// kept at least this long.
	historyMin = 30 * 24 * time.Hour
	// A requester has "usual hours" only after this many earlier requests.
	usualMin = 10

	linesFile = "record.jsonl"
	headFile  = "head.json"
)

func (l Line) hash() string {
	l.Hash = ""
	b, _ := json.Marshal(l)
	sum := sha256.Sum256(append([]byte(lineDomain), b...))
	return hex.EncodeToString(sum[:])
}

func (h head) message() []byte {
	return []byte(headDomain + strconv.FormatInt(h.Seq, 10) + "\n" + h.Hash + "\n" + strconv.FormatInt(h.FirstSeq, 10) + "\n" + h.Since.UTC().Format(time.RFC3339Nano) + "\n")
}

// Store is one verifier's record.
type Store struct {
	dir string
	key ed25519.PrivateKey

	mu    sync.Mutex
	lines []Line
	head  head
	ids   map[string]bool
}

// Open loads the record in dir, or starts one. status says, in one line
// fit for a log, what it found. A record that does not verify is moved
// aside, never deleted, and a new one is started: that line is worth an
// alarm.
func Open(dir string, key ed25519.PrivateKey, now time.Time) (s *Store, status string, err error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, "", errors.New("record: no signing key")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, "", fmt.Errorf("record: %w", err)
	}
	s = &Store{dir: dir, key: key, ids: map[string]bool{}}
	lines, h, problem := s.load()
	switch {
	case problem == "new":
		status = "record: none found; a new record starts now, and gives no fact until it covers the period the fact looks back on"
	case problem != "":
		aside := filepath.Join(dir, "set-aside-"+now.UTC().Format("20060102T150405"))
		if err := os.MkdirAll(aside, 0o700); err != nil {
			return nil, "", fmt.Errorf("record: %w", err)
		}
		for _, f := range []string{linesFile, headFile} {
			if err := os.Rename(filepath.Join(dir, f), filepath.Join(aside, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, "", fmt.Errorf("record: %w", err)
			}
		}
		status = "record: THE STORED RECORD DID NOT VERIFY (" + problem + "). It was moved to " + aside + " and a new, empty record starts now"
	default:
		s.lines, s.head = lines, h
		status = fmt.Sprintf("record: %d requests since %s; head %d %s", len(lines), h.Since.UTC().Format("2006-01-02"), h.Seq, h.Hash)
	}
	if problem != "" {
		s.head = head{Hash: genesis, FirstSeq: 1, Since: now.UTC()}
	}
	// Lines older than the record keeps are dropped, and the start moves
	// up with them.
	cut := 0
	for cut < len(s.lines) && now.Sub(s.lines[cut].At) > Keep {
		cut++
	}
	if cut > 0 {
		s.lines = s.lines[cut:]
		s.head.FirstSeq = s.head.Seq + 1
		if len(s.lines) > 0 {
			s.head.FirstSeq = s.lines[0].Seq
		}
		if floor := now.Add(-Keep).UTC(); s.head.Since.Before(floor) {
			s.head.Since = floor
		}
	}
	for _, l := range s.lines {
		s.ids[l.ActionID] = true
	}
	if err := s.rewrite(); err != nil {
		return nil, "", err
	}
	return s, status, nil
}

// load reads and verifies what is on disk. problem is "" when it holds,
// "new" when nothing is there, and otherwise why it does not hold.
func (s *Store) load() (lines []Line, h head, problem string) {
	hb, herr := os.ReadFile(filepath.Join(s.dir, headFile))
	lb, lerr := os.ReadFile(filepath.Join(s.dir, linesFile))
	if errors.Is(herr, os.ErrNotExist) && errors.Is(lerr, os.ErrNotExist) {
		return nil, head{}, "new"
	}
	if herr != nil {
		return nil, head{}, "the signed head is missing"
	}
	if json.Unmarshal(hb, &h) != nil {
		return nil, head{}, "the signed head is unreadable"
	}
	sig, err := hex.DecodeString(h.Signature)
	if err != nil || !ed25519.Verify(s.key.Public().(ed25519.PublicKey), h.message(), sig) {
		return nil, head{}, "the head is not signed by this verifier's key"
	}
	sc := bufio.NewScanner(bytes.NewReader(lb))
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	prev := ""
	for sc.Scan() {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var l Line
		dec := json.NewDecoder(bytes.NewReader(sc.Bytes()))
		dec.DisallowUnknownFields()
		if dec.Decode(&l) != nil {
			return nil, head{}, "a line is unreadable"
		}
		// Anything after the signed head was not vouched for.
		if l.Seq > h.Seq {
			break
		}
		if l.Hash != l.hash() || (prev != "" && l.Prev != prev) || (len(lines) > 0 && l.Seq != lines[len(lines)-1].Seq+1) {
			return nil, head{}, "the chain is broken at line " + strconv.FormatInt(l.Seq, 10)
		}
		prev = l.Hash
		lines = append(lines, l)
	}
	switch {
	case len(lines) == 0 && h.Seq >= h.FirstSeq:
		return nil, head{}, "lines the head vouches for are missing"
	case len(lines) > 0 && (lines[0].Seq != h.FirstSeq || lines[len(lines)-1].Seq != h.Seq || lines[len(lines)-1].Hash != h.Hash):
		return nil, head{}, "the lines do not match the signed head"
	}
	return lines, h, ""
}

func (s *Store) sign() {
	s.head.Signature = hex.EncodeToString(ed25519.Sign(s.key, s.head.message()))
}

func (s *Store) writeHead() error {
	s.sign()
	b, _ := json.Marshal(s.head)
	tmp := filepath.Join(s.dir, headFile+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return os.Rename(tmp, filepath.Join(s.dir, headFile))
}

// rewrite writes the whole record anew: lines first, then the head.
func (s *Store) rewrite() error {
	var buf bytes.Buffer
	for _, l := range s.lines {
		b, _ := json.Marshal(l)
		buf.Write(b)
		buf.WriteByte('\n')
	}
	tmp := filepath.Join(s.dir, linesFile+".tmp")
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, linesFile)); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	return s.writeHead()
}

// Head returns where the chain ends. Printed to the verifier's log, it
// lets a copy kept elsewhere show that a record was put back to an older
// state.
func (s *Store) Head() (seq int64, hash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.head.Seq, s.head.Hash
}

func vaultOf(a action.RawAction) string {
	if a.Operation == "backup:DeleteRecoveryPoint" {
		return a.Parameters["BackupVaultName"]
	}
	return ""
}

// Record adds one judged request. The same action is recorded once.
func (s *Store) Record(a action.RawAction, approved bool, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ids[a.ID] {
		return nil
	}
	kind, _ := facts.KindOf(a.ResourceARN)
	l := Line{Seq: s.head.Seq + 1, At: now.UTC(), ActionID: a.ID, Requester: a.RequesterID, Account: a.AccountID, Operation: a.Operation,
		Kind: string(kind), Vault: vaultOf(a), Approved: approved, Prev: s.head.Hash}
	l.Hash = l.hash()
	b, _ := json.Marshal(l)
	f, err := os.OpenFile(filepath.Join(s.dir, linesFile), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("record: %w", err)
	}
	_, werr := f.Write(append(b, '\n'))
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		return fmt.Errorf("record: %w", err)
	}
	s.lines = append(s.lines, l)
	s.ids[a.ID] = true
	s.head.Seq, s.head.Hash = l.Seq, l.Hash
	return s.writeHead()
}

// AddFacts puts into f what the record knows about this request's
// requester and about recent requests, counting this request. A fact is
// given only when the record has been kept for as long as the fact looks
// back. A new or emptied record gives none: it never reports "first seen
// today" as if it knew.
func (s *Store) AddFacts(f facts.Facts, a action.RawAction, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	covered := now.Sub(s.head.Since)
	vault := vaultOf(a)
	var lastHour, lastDay, sameVault, earlier, nearHour int
	var first time.Time
	hour := now.UTC().Hour()
	for _, l := range s.lines {
		if l.ActionID == a.ID {
			continue // this request, asked about again
		}
		age := now.Sub(l.At)
		if l.Requester == a.RequesterID {
			earlier++
			if first.IsZero() {
				first = l.At
			}
			if age <= time.Hour {
				lastHour++
			}
			if d := (l.At.UTC().Hour() - hour + 24) % 24; d <= 1 || d >= 23 {
				nearHour++
			}
		}
		if l.Account == a.AccountID && age <= 24*time.Hour {
			lastDay++
			if vault != "" && l.Vault == vault {
				sameVault++
			}
		}
	}
	if covered >= time.Hour {
		f["requests_by_requester_last_hour"] = strconv.Itoa(lastHour + 1)
	}
	if covered >= 24*time.Hour {
		f["gated_requests_in_account_last_24h"] = strconv.Itoa(lastDay + 1)
		if vault != "" {
			f["same_vault_deletions_last_24h"] = strconv.Itoa(sameVault)
		}
	}
	if covered >= historyMin {
		seen := 0
		if !first.IsZero() {
			seen = int(now.Sub(first).Hours() / 24)
		}
		f["requester_first_seen_days_ago"] = strconv.Itoa(seen)
		// "Usual hours" means something only for a requester with a
		// history. Within an hour either side of at least a tenth of its
		// earlier requests counts as usual.
		if earlier >= usualMin {
			usual := "no"
			if nearHour*10 >= earlier {
				usual = "yes"
			}
			f["requester_usual_hours"] = usual
		}
	}
}
