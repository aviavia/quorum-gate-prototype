package facts

import (
	"context"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

// Source reads the facts about one action's target. The gate has one and
// every verifier has its own: no verifier takes its facts from the gate.
//
// A source returns only what it could actually read. It never fills a gap
// with a default. An error means it could read nothing; the caller then
// has no facts, and every rule that needs one refuses.
type Source interface {
	Read(ctx context.Context, a action.RawAction) (Facts, error)
}

// Recorder is a Source that keeps its own record of the requests it was
// asked about. A verifier tells it each decision, once the requester's
// identity has been confirmed.
type Recorder interface {
	Record(ctx context.Context, a action.RawAction, approved bool)
}

// Holder is a Source that allows one deletion per resource at a time
// (question 38). A verifier takes the hold before it reads the facts and
// tells the holder its decision when it has one. An error means the hold
// was not given and the request must be refused; release must still not be
// called then.
type Holder interface {
	Hold(ctx context.Context, a action.RawAction) (release func(approved bool), err error)
}

// GoneChecker is a Source that can say whether the target of a performed
// deletion is seen gone.
type GoneChecker interface {
	Gone(ctx context.Context, a action.RawAction) bool
}

// SourceFunc makes a Source from a function.
type SourceFunc func(ctx context.Context, a action.RawAction) (Facts, error)

func (f SourceFunc) Read(ctx context.Context, a action.RawAction) (Facts, error) { return f(ctx, a) }
