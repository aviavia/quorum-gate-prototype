package factread

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// One deletion per resource at a time (question 38, decided 2026-12-20).
//
// "Not the only copy" is checked per request, so several requests, each for
// a different copy of one resource, could each pass and together leave
// none. A reader therefore holds a resource while it has approved the
// deletion of one of its copies and has not yet seen that copy gone, and
// refuses any other copy of that resource meanwhile. Backup plans are held
// the same way, one plan deletion at a time in an account and region.
//
// Each verifier's reader does this itself. It does not rely on the gate or
// on another verifier: a taken-over gate could ask about every copy at
// once, or one after another without performing any.
//
// The holds are kept in memory only, and on purpose not in the stored
// record: a record can be emptied or put back to an older copy, and no
// refusal may depend on it. What makes that safe is the quiet period: for
// HoldFor after it starts, a reader holds everything. By then any approval
// given before the restart can no longer be used.

// HoldFor is how long a hold lasts when the copy is never seen gone, and
// how long a reader refuses after it starts. An approval can be used for at
// most about 18 minutes: 2 of clock allowance, 1 for the token and 15 for
// the session. It is fixed here and is not a setting.
const HoldFor = 30 * time.Minute

// ErrGone is what an API returns for a recovery point that no longer
// exists.
var ErrGone = errors.New("factread: the target no longer exists")

// Why a hold was not given. Fixed words, fit for a log.
var (
	ErrJustStarted = errors.New("this verifier started less than 30 minutes ago")
	ErrHeld        = errors.New("another deletion for the same resource was approved and is not yet seen gone")
	ErrBeingJudged = errors.New("another deletion for the same resource is being judged")
	ErrHoldUnread  = errors.New("what the target belongs to could not be read")
)

type held struct {
	group   string // what is held: one resource's copies, or the plans of an account and region
	target  string // the address of the copy or plan
	region  string
	vault   string
	at      time.Time
	pending bool // being judged; not yet approved
	gone    bool // seen gone: no longer holds, but is still counted as gone
}

func (r *Reader) clock() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func lastPart(arn string) string { return arn[strings.LastIndex(arn, ":")+1:] }

// Hold takes the hold a deletion needs before it may be judged, or says
// why it cannot be given. An action that needs none gets one that does
// nothing. The caller must call release exactly once, with whether it
// approved: a refusal drops the hold, an approval keeps it until the
// target is seen gone or HoldFor has passed.
//
// It implements facts.Holder.
func (r *Reader) Hold(ctx context.Context, a action.RawAction) (release func(approved bool), err error) {
	none := func(bool) {}
	if r == nil || r.API == nil {
		return none, ErrHoldUnread
	}
	h := &held{target: a.ResourceARN, region: a.Region, pending: true}
	switch a.Operation {
	case "backup:DeleteRecoveryPoint":
		h.vault = a.Parameters["BackupVaultName"]
		p, err := r.API.Point(ctx, a.Region, h.vault, a.ResourceARN)
		if err != nil || p.ResourceARN == "" {
			return none, ErrHoldUnread
		}
		h.group = "copy|" + a.AccountID + "|" + p.ResourceARN
	case "backup:DeleteBackupPlan":
		h.group = "plan|" + a.AccountID + "|" + a.Region
	default:
		return none, nil
	}

	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	now := r.clock()
	if r.Started.IsZero() {
		// Nobody said when this reader started, so it started now.
		r.Started = now
	}
	if now.Sub(r.Started) < HoldFor {
		return none, ErrJustStarted
	}
	r.prune(now)
	for _, o := range r.holds {
		if o.group != h.group || o.target == h.target || o.gone {
			// A second request for the same copy deletes nothing more.
			continue
		}
		if o.pending {
			return none, ErrBeingJudged
		}
		if !r.seenGone(ctx, o) {
			return none, ErrHeld
		}
		o.gone = true
	}
	r.holds = append(r.holds, h)
	return func(approved bool) {
		r.holdMu.Lock()
		defer r.holdMu.Unlock()
		if approved {
			h.pending, h.at = false, r.clock()
			return
		}
		for i, o := range r.holds {
			if o == h {
				r.holds = append(r.holds[:i], r.holds[i+1:]...)
				return
			}
		}
	}, nil
}

// prune forgets approvals older than HoldFor. The caller holds the lock.
func (r *Reader) prune(now time.Time) {
	kept := r.holds[:0]
	for _, o := range r.holds {
		if o.pending || now.Sub(o.at) < HoldFor {
			kept = append(kept, o)
		}
	}
	r.holds = kept
}

// seenGone asks AWS whether a held target is gone. Anything but a clear
// "it does not exist" means it is not.
func (r *Reader) seenGone(ctx context.Context, o *held) bool {
	if strings.HasPrefix(o.group, "plan|") {
		plans, err := r.API.Plans(ctx, o.region)
		if err != nil {
			return false
		}
		for _, p := range plans {
			if p.ID == lastPart(o.target) {
				return false
			}
		}
		return true
	}
	_, err := r.API.Point(ctx, o.region, o.vault, o.target)
	return errors.Is(err, ErrGone)
}

// countedGone says whether this reader has, within HoldFor, approved or is
// judging the deletion of the copy or plan with this address or id. Such a
// target is counted as gone even while AWS still lists it: AWS deletes in
// the background and its lists can lag.
func (r *Reader) countedGone(id, except string) bool {
	r.holdMu.Lock()
	defer r.holdMu.Unlock()
	r.prune(r.clock())
	for _, o := range r.holds {
		if o.target != except && (o.target == id || lastPart(o.target) == id) {
			return true
		}
	}
	return false
}

// Gone says whether the target of a performed deletion is seen gone. The
// gate uses it to send the next deletion for the same resource only when
// the verifiers will see the last one done. An action that is not held is
// always "gone".
func (r *Reader) Gone(ctx context.Context, a action.RawAction) bool {
	if r == nil || r.API == nil {
		return false
	}
	switch a.Operation {
	case "backup:DeleteRecoveryPoint":
		return r.seenGone(ctx, &held{group: "copy|", target: a.ResourceARN, region: a.Region, vault: a.Parameters["BackupVaultName"]})
	case "backup:DeleteBackupPlan":
		return r.seenGone(ctx, &held{group: "plan|", target: a.ResourceARN, region: a.Region})
	}
	return true
}
