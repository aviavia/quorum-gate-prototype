package factread

import (
	"strconv"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
)

// memory is the reader's own record of the requests it has been asked
// about. It is kept in the process only, so it starts empty at every
// start. A count is given only once the reader has been running for as
// long as the count looks back; until then that fact is absent, which is
// the honest answer. It never reports zero for "I do not know".
//
// The facts about a requester's usual hours and when it was first seen
// need a record that outlives a restart. That is not built, so those two
// are not given.
type memory struct {
	mu      sync.Mutex
	started time.Time
	seen    []seen
}

type seen struct {
	at        time.Time
	requester string
	account   string
	vault     string // for a recovery point deletion
}

const keep = 24 * time.Hour

func (m *memory) add(f facts.Facts, a action.RawAction, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.started.IsZero() {
		m.started = now
	}
	cut := 0
	for cut < len(m.seen) && now.Sub(m.seen[cut].at) > keep {
		cut++
	}
	m.seen = m.seen[cut:]
	s := seen{at: now, requester: a.RequesterID, account: a.AccountID}
	if a.Operation == "backup:DeleteRecoveryPoint" {
		s.vault = a.Parameters["BackupVaultName"]
	}
	m.seen = append(m.seen, s)

	var byRequester, inAccount, inVault int
	for _, o := range m.seen {
		if o.requester == s.requester && now.Sub(o.at) <= time.Hour {
			byRequester++
		}
		if o.account == s.account {
			inAccount++
		}
		// The count of earlier deletions in the same vault, not this one.
		if s.vault != "" && o.vault == s.vault && o.account == s.account && o != s {
			inVault++
		}
	}
	up := now.Sub(m.started)
	if up >= time.Hour {
		f["requests_by_requester_last_hour"] = strconv.Itoa(byRequester)
	}
	if up >= keep {
		f["gated_requests_in_account_last_24h"] = strconv.Itoa(inAccount)
		if s.vault != "" {
			f["same_vault_deletions_last_24h"] = strconv.Itoa(inVault)
		}
	}
}
