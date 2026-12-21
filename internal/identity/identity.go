// Package identity is how the gate and every verifier learn who is asking.
//
// The requester's name never comes from the request. It comes from a proof
// the requester attaches, which a Mechanism checks. The mechanism is behind
// one small interface so it can be swapped; the gate and the verifiers do
// not know which one is in use.
//
// Three properties are required of every proof and are enforced here, not
// left to the mechanism's good behaviour:
//
//   - it is bound to one request, through the request digest;
//   - it identifies an individual, not a shared role, when the requester
//     says it is a person;
//   - it is accepted once. A proof this process has already seen is refused,
//     judged by the proof's signed name and not by its bytes.
package identity

import (
	"context"
	"crypto/sha256"
	"errors"
	"regexp"
	"sync"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// Header carries the requester's identity proof on a request to the gate.
const Header = "X-Quorum-Identity-Proof"

// MaxProofBytes bounds a proof. Larger ones are refused unread.
const MaxProofBytes = 8 << 10

// MaxLifetime is the longest a proof may remain valid from now. The
// requester asks for the shortest lifetime the mechanism offers (one
// minute); the margin covers clock differences.
const MaxLifetime = 2 * time.Minute

// Identity is who a valid proof says is asking.
type Identity struct {
	// ID names the requester. For a person it must name that individual.
	ID string
	// Person is true only when the proof identifies an individual human,
	// not a role that several people or programs can use.
	Person bool
	// Expires is when the proof stops being valid.
	Expires time.Time
	// ProofID is the proof's own unique name, taken from content the
	// signature covers. Two proofs with the same ProofID are the same
	// proof, whatever their bytes. The memory of proofs already seen is
	// keyed on it, because the bytes of a signed proof can be altered
	// without invalidating the signature.
	ProofID string
}

// maxProofIDBytes bounds a proof's name.
const maxProofIDBytes = 512

// Mechanism checks one kind of proof. It must return an error unless the
// proof is genuine, unexpired, addressed to this deployment and bound to
// exactly this request digest.
type Mechanism interface {
	Verify(ctx context.Context, proof string, requestDigest string) (Identity, error)
}

var (
	// The same pattern the action package applies to a requester id.
	idRe     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@:/+=-]{0,255}$`)
	digestRe = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Checker wraps a Mechanism with the checks that hold for every mechanism.
// Each gate and each verifier has its own Checker and its own memory of
// proofs already seen.
type Checker struct {
	mech Mechanism
	now  func() time.Time

	mu   sync.Mutex
	seen map[[sha256.Size]byte]time.Time // hash of proof id -> when it expires
}

// NewChecker needs a mechanism. Without one nothing can be identified, so
// nothing starts.
func NewChecker(m Mechanism, now func() time.Time) (*Checker, error) {
	if m == nil {
		return nil, errors.New("identity: no mechanism")
	}
	if now == nil {
		now = time.Now
	}
	return &Checker{mech: m, now: now, seen: map[[sha256.Size]byte]time.Time{}}, nil
}

// Verify returns who is asking for this request, or an error. Any error
// means refuse. A proof is consumed by a successful check: a second use,
// for the same request or another, is refused.
func (c *Checker) Verify(ctx context.Context, proof string, r action.Request) (id Identity, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			id, err = Identity{}, errors.New("identity: internal error")
		}
	}()
	if c == nil {
		return Identity{}, errors.New("identity: no checker")
	}
	if proof == "" {
		return Identity{}, errors.New("identity: no proof")
	}
	if len(proof) > MaxProofBytes {
		return Identity{}, errors.New("identity: proof too large")
	}
	digest, err := r.Digest()
	if err != nil || !digestRe.MatchString(digest) {
		return Identity{}, errors.New("identity: cannot compute request digest")
	}
	now := c.now()
	id, err = c.mech.Verify(ctx, proof, digest)
	if err != nil {
		return Identity{}, errors.New("identity: proof refused")
	}
	if id.ProofID == "" || len(id.ProofID) > maxProofIDBytes {
		return Identity{}, errors.New("identity: proof has no usable name")
	}
	key := sha256.Sum256([]byte(id.ProofID))
	if !idRe.MatchString(id.ID) {
		return Identity{}, errors.New("identity: proof names no usable requester")
	}
	if !id.Expires.After(now) {
		return Identity{}, errors.New("identity: proof expired")
	}
	if id.Expires.Sub(now) > MaxLifetime {
		return Identity{}, errors.New("identity: proof lives too long")
	}
	// A request that claims a person needs a proof that names a person, and
	// a person's proof cannot stand behind a request that claims otherwise.
	if (r.RequesterType == action.Human) != id.Person {
		return Identity{}, errors.New("identity: proof does not match requester type")
	}
	if !c.remember(key, id.Expires, now) {
		return Identity{}, errors.New("identity: proof already used")
	}
	return id, nil
}

// remember records the proof until it expires and reports false if another
// request got there first. Expired entries are dropped on the way.
func (c *Checker) remember(key [sha256.Size]byte, expires, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.seen[key]; ok && exp.After(now) {
		return false
	}
	for k, exp := range c.seen {
		if !exp.After(now) {
			delete(c.seen, k)
		}
	}
	c.seen[key] = expires
	return true
}
