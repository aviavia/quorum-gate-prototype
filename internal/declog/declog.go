// Package declog is the append-only decision log.
//
// Each entry is chained to the one before it by a SHA-256 hash, so removing
// or editing an earlier entry is detectable. The log stores the action's
// fingerprint and a few non-sensitive fields, not the resource or parameters.
package declog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
)

// Outcome values.
const (
	Allowed         = "allowed"
	Refused         = "refused"
	WouldAllow      = "would_allow"  // observe-only mode
	WouldRefuse     = "would_refuse" // observe-only mode
	Executed        = "executed"
	ExecutionFailed = "execution_failed"
)

// Record is what the gate writes for one event. Reason is always one of the
// gate's own fixed codes, never text taken from a request.
type Record struct {
	At          time.Time         `json:"at"`
	ActionID    string            `json:"action_id"`
	RequestHash string            `json:"request_hash"` // SHA-256 of the request body as received
	Fingerprint string            `json:"fingerprint"`  // empty if the request never parsed
	RequesterID string            `json:"requester_id"`
	Category    string            `json:"category"`
	Operation   string            `json:"operation"`
	AccountID   string            `json:"account_id"`
	Outcome     string            `json:"outcome"`
	Stage       string            `json:"stage"`
	Reason      string            `json:"reason"`
	Rules       []string          `json:"rules"`
	RuleSet     string            `json:"rule_set"` // the gate's own rule set; verdicts carry theirs
	Verdicts    []verdict.Verdict `json:"verdicts"`
	Unreachable []string          `json:"unreachable"` // verifiers that errored or timed out
}

// Entry is a stored record with its place in the chain. Body is the exact
// text that was hashed.
type Entry struct {
	Seq      int64
	PrevHash string
	Hash     string
	Body     string
}

// Record decodes the entry's body.
func (e Entry) Record() (Record, error) {
	var r Record
	err := json.Unmarshal([]byte(e.Body), &r)
	return r, err
}

// Store is an append-only log.
type Store interface {
	Append(ctx context.Context, r Record) (Entry, error)
	Entries(ctx context.Context) ([]Entry, error)
}

const (
	hashDomain = "quorum-gate/decision-log/v1\n"
	// GenesisHash is the previous-hash of the first entry.
	GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"
)

func encode(r Record) (string, error) {
	r.At = r.At.UTC().Truncate(time.Microsecond)
	b, err := json.Marshal(r)
	return string(b), err
}

func chainHash(seq int64, prev, body string) string {
	h := sha256.New()
	h.Write([]byte(hashDomain))
	h.Write([]byte(strconv.FormatInt(seq, 10) + "\n" + prev + "\n"))
	h.Write([]byte(body))
	return hex.EncodeToString(h.Sum(nil))
}

// next builds the entry that follows prev (nil for the first entry).
func next(prev *Entry, r Record) (Entry, error) {
	body, err := encode(r)
	if err != nil {
		return Entry{}, err
	}
	e := Entry{Seq: 1, PrevHash: GenesisHash, Body: body}
	if prev != nil {
		e.Seq, e.PrevHash = prev.Seq+1, prev.Hash
	}
	e.Hash = chainHash(e.Seq, e.PrevHash, e.Body)
	return e, nil
}

// VerifyChain checks that entries form an unbroken chain from the start.
func VerifyChain(entries []Entry) error {
	prev := GenesisHash
	for i, e := range entries {
		if e.Seq != int64(i+1) {
			return fmt.Errorf("entry %d: sequence gap (found %d)", i+1, e.Seq)
		}
		if e.PrevHash != prev {
			return fmt.Errorf("entry %d: does not follow the previous entry", e.Seq)
		}
		if e.Hash != chainHash(e.Seq, e.PrevHash, e.Body) {
			return fmt.Errorf("entry %d: content does not match its hash", e.Seq)
		}
		prev = e.Hash
	}
	return nil
}

// Memory is an in-process Store for tests and the simulator. It is not
// durable and must not be used for a real deployment.
type Memory struct {
	mu      sync.Mutex
	entries []Entry
	// FailAppend, if set, makes Append fail. For tests.
	FailAppend bool
}

func (m *Memory) Append(_ context.Context, r Record) (Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.FailAppend {
		return Entry{}, errors.New("log unavailable")
	}
	var prev *Entry
	if n := len(m.entries); n > 0 {
		prev = &m.entries[n-1]
	}
	e, err := next(prev, r)
	if err != nil {
		return Entry{}, err
	}
	m.entries = append(m.entries, e)
	return e, nil
}

func (m *Memory) Entries(context.Context) ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Entry(nil), m.entries...), nil
}
