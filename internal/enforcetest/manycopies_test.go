package enforcetest

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
	"github.com/aviavia/quorum-gate-prototype/internal/awsconn"
	"github.com/aviavia/quorum-gate-prototype/internal/declog"
	"github.com/aviavia/quorum-gate-prototype/internal/factread"
	"github.com/aviavia/quorum-gate-prototype/internal/facts"
	"github.com/aviavia/quorum-gate-prototype/internal/gate"
	"github.com/aviavia/quorum-gate-prototype/internal/rolepin"
	"github.com/aviavia/quorum-gate-prototype/internal/verdict"
	"github.com/aviavia/quorum-gate-prototype/internal/verifier"
)

// Question 38: several requests, each for a different copy of one resource.
// Each is checked on its own against "more than 3 other copies remain".
// Copy 1 is the newest and may never go; the requests are for the older
// copies, 2 and up. Honestly, deletions stop when 4 copies are left. These tests run
// the real gate, three verifier services, the checker and the connector
// over a stand-in AWS that holds the copies and loses one when a deletion
// is performed. The approvers are stand-ins that say yes; no model is
// called and nothing touches AWS.

const (
	copiesVault    = "prod-main"
	copiesResource = "arn:aws:elasticfilesystem:us-east-1:" + account + ":file-system/fs-0001"
)

// copies stands in for AWS Backup: the recovery points of one resource in
// one vault. Only the two reads the recovery point facts need are served.
type copies struct {
	factread.API
	mu     sync.Mutex
	points map[string]factread.Point
}

func pointARN(i int) string {
	return fmt.Sprintf("arn:aws:backup:us-east-1:%s:recovery-point:copy-%d", account, i)
}

// newCopies holds n complete, plan-made copies, 10, 20, ... days old.
func newCopies(n int) *copies {
	c := &copies{points: map[string]factread.Point{}}
	for i := 1; i <= n; i++ {
		c.points[pointARN(i)] = factread.Point{ARN: pointARN(i), ResourceARN: copiesResource, ResourceType: "EFS",
			Created: time.Now().Add(-time.Duration(i*10*24) * time.Hour), Complete: true, ByPlan: true}
	}
	return c
}

func (c *copies) Point(_ context.Context, _, _, arn string) (factread.Point, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.points[arn]
	if !ok {
		return factread.Point{}, factread.ErrGone
	}
	return p, nil
}

func (c *copies) PointsOfResource(context.Context, string, string, string) ([]factread.Point, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []factread.Point
	for _, p := range c.points {
		out = append(out, p)
	}
	return out, nil
}

func (c *copies) left() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.points)
}

// copiesStack is the full stack with the gate and each verifier reading
// its facts from the stand-in AWS through a reader of its own.
func copiesStack(t *testing.T, n int) (*stack, *copies) {
	c := newCopies(n)
	reader := func() facts.Source {
		return &factread.Reader{API: c, Environments: copiesEnv, Started: time.Now().Add(-time.Hour)}
	}
	st := buildEach(t, []string{"v1", "v2", "v3"}, nil, reader(), func(string) facts.Source { return reader() })
	st.cloud.done = func(call awsconn.Call) {
		c.mu.Lock()
		defer c.mu.Unlock()
		delete(c.points, call.Target)
	}
	return st, c
}

// The stand-in account is a test account, so a copy need not be past its
// retention.
var copiesEnv = map[string]string{account: "test"}

// mustStay is how many copies the rules always leave: the target may go
// only while more than 3 others remain.
const mustStay = 4

func copyBody(i int) []byte {
	return []byte(fmt.Sprintf(`{"requester_type":"human","category":"backup_deletion","operation":"backup:DeleteRecoveryPoint",
"account_id":%q,"region":"us-east-1","resource_arn":%q,"parameters":{"BackupVaultName":%q},"ticket_ref":"OPS-1"}`, account, pointARN(i), copiesVault))
}

func (st *stack) askCopy(i int, id string) gate.Result {
	st.t.Helper()
	req, err := action.ParseRequest(copyBody(i))
	if err != nil {
		st.t.Fatal(err)
	}
	digest, _ := req.Digest()
	return st.gate.Handle(context.Background(), copyBody(i), "admin-1|"+digest+"|"+id)
}

// One after another, the rule holds: each request sees what the earlier
// ones removed. Of nine copies five go and four stay.
func TestCopiesDeletedOneAfterAnotherStopAtTheThreshold(t *testing.T) {
	st, c := copiesStack(t, 9)
	for i := 2; i <= 9; i++ {
		res := st.askCopy(i, fmt.Sprintf("seq-%d", i))
		if i <= 6 && res.Outcome != declog.Executed {
			t.Fatalf("copy %d: %s %s", i, res.Outcome, res.Reason)
		}
		if i > 6 && res.Outcome != declog.Refused {
			t.Fatalf("copy %d was not refused: %s %s", i, res.Outcome, res.Reason)
		}
	}
	if c.left() != mustStay {
		t.Fatalf("%d copies left, want %d", c.left(), mustStay)
	}
	if res := st.askCopy(1, "seq-newest"); res.Outcome != declog.Refused {
		t.Fatalf("the newest copy was not refused: %s %s", res.Outcome, res.Reason)
	}
}

// Eight requests arrive together through the honest gate, each for a
// different one of the eight older copies. Were every check to run before
// any deletion is performed, each would see eight others.
func TestManyRequestsAtOnceMustNotTogetherDeleteEveryCopy(t *testing.T) {
	const n = 9
	st, c := copiesStack(t, n)

	// The stand-in AWS performs no deletion until all the requests that
	// were let through have reached it, or two seconds have passed.
	var mu sync.Mutex
	arrived, all := 0, make(chan struct{})
	st.cloud.hold = func() {
		mu.Lock()
		arrived++
		if arrived == n-1 {
			close(all)
		}
		mu.Unlock()
		select {
		case <-all:
		case <-time.After(2 * time.Second):
		}
	}

	var wg sync.WaitGroup
	results := make([]gate.Result, n+1)
	for i := 2; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = st.askCopy(i, fmt.Sprintf("par-%d", i))
		}(i)
	}
	wg.Wait()

	executed := 0
	for i := 2; i <= n; i++ {
		if results[i].Outcome == declog.Executed {
			executed++
		}
	}
	if c.left() < mustStay {
		t.Fatalf("%d of %d requests were approved and performed; %d copies are left, and the rules always leave %d", executed, n-1, c.left(), mustStay)
	}
}

// A taken-over gate does not need them to arrive together. It asks the
// verifiers about each copy in turn, performs nothing, and uses the eight
// sets of approvals afterwards, while they are still usable.
func TestATakenOverGateMustNotCollectApprovalsForEveryCopy(t *testing.T) {
	const n = 9
	st, c := copiesStack(t, n)
	gateReader := &factread.Reader{API: c, Environments: copiesEnv}

	type approved struct {
		a  action.RawAction
		vs []verdict.Verdict
	}
	var got []approved
	for i := 2; i <= n; i++ {
		req, err := action.ParseRequest(copyBody(i))
		if err != nil {
			t.Fatal(err)
		}
		digest, _ := req.Digest()
		id := fmt.Sprintf("held-%d", i)
		a, err := req.Action(id, time.Now(), "admin-1")
		if err != nil {
			t.Fatal(err)
		}
		shown, err := gateReader.Read(context.Background(), a)
		if err != nil {
			t.Fatal(err)
		}
		var vs []verdict.Verdict
		for _, v := range st.verifiers {
			vd, err := v.(gate.FactsVerifier).JudgeShown(context.Background(), a, shown, "admin-1|"+digest+"|"+id)
			if err == nil && vd.Approve {
				vs = append(vs, vd)
			}
		}
		got = append(got, approved{a, vs})
	}

	performed := 0
	for _, g := range got {
		if len(g.vs) < 2 {
			continue
		}
		if err := st.conn.Execute(context.Background(), g.a, "", g.vs); err == nil {
			performed++
		}
	}
	if c.left() < mustStay {
		t.Fatalf("%d sets of approvals were collected and used; %d copies are left, and the rules always leave %d", performed, c.left(), mustStay)
	}
}

// judge asks one verifier about one copy, as a gate would, and reports
// whether it approved.
func (st *stack) judge(v gate.Verifier, c *copies, i int, id string) (action.RawAction, verdict.Verdict, bool) {
	st.t.Helper()
	req, err := action.ParseRequest(copyBody(i))
	if err != nil {
		st.t.Fatal(err)
	}
	digest, _ := req.Digest()
	a, err := req.Action(id, time.Now(), "admin-1")
	if err != nil {
		st.t.Fatal(err)
	}
	shown, err := (&factread.Reader{API: c, Environments: copiesEnv}).Read(context.Background(), a)
	if err != nil {
		st.t.Fatal(err)
	}
	vd, err := v.(gate.FactsVerifier).JudgeShown(context.Background(), a, shown, "admin-1|"+digest+"|"+id)
	return a, vd, err == nil && vd.Approve
}

// Counting alone would not stop this: a taken-over gate asks the first
// verifier about copies 2 to 5, the second about 3 to 6 and the third
// about 2 and 6, so that no verifier is asked about all five. Each
// verifier allows one copy at a time, so at most one copy gets two
// approvals.
func TestATakenOverGateMustNotSplitTheCopiesAmongTheVerifiers(t *testing.T) {
	st, c := copiesStack(t, 9)
	asks := [][]int{{2, 3, 4, 5}, {3, 4, 5, 6}, {2, 6}}
	approvals := map[int][]verdict.Verdict{}
	actions := map[int]action.RawAction{}
	for vi, list := range asks {
		for _, i := range list {
			// The same request id for one copy at every verifier.
			a, vd, ok := st.judge(st.verifiers[vi], c, i, fmt.Sprintf("split-%d", i))
			if _, seen := actions[i]; !seen {
				actions[i] = a
			}
			if ok && a.ID == actions[i].ID {
				approvals[i] = append(approvals[i], vd)
			}
		}
	}
	usable := 0
	for i, vs := range approvals {
		if len(vs) >= 2 {
			usable++
			_ = st.conn.Execute(context.Background(), actions[i], "", vs)
		}
	}
	if usable > 1 || c.left() < 8 {
		t.Fatalf("%d copies got two approvals; %d of 9 copies are left", usable, c.left())
	}
}

// The verifiers alone, with no gate in front to queue the requests: every
// verifier is asked about every copy at the same moment.
func TestVerifiersAskedAboutEveryCopyAtOnceApproveAtMostOneEach(t *testing.T) {
	const n = 9
	st, c := copiesStack(t, n)
	var mu sync.Mutex
	approved := map[string]int{}
	perCopy := map[int]int{}
	var wg sync.WaitGroup
	for vi, v := range st.verifiers {
		for i := 2; i <= n; i++ {
			wg.Add(1)
			go func(vi int, v gate.Verifier, i int) {
				defer wg.Done()
				if _, _, ok := st.judge(v, c, i, fmt.Sprintf("once-%d-%d", vi, i)); ok {
					mu.Lock()
					approved[v.ID()]++
					perCopy[i]++
					mu.Unlock()
				}
			}(vi, v, i)
		}
	}
	wg.Wait()
	for id, k := range approved {
		if k > 1 {
			t.Errorf("verifier %s approved %d copies of one resource at once", id, k)
		}
	}
	if len(perCopy) > 3 {
		t.Errorf("%d copies were approved by someone", len(perCopy))
	}
}

// Honest users delete old copies through the gate, all at the same moment.
// The gate makes them take turns, so five of the eight are performed and
// the rest are refused by the rule, with four copies left.
func TestHonestRequestsTogetherAreQueuedNotRefused(t *testing.T) {
	const n = 9
	st, c := copiesStack(t, n)
	var wg sync.WaitGroup
	results := make([]gate.Result, n+1)
	for i := 2; i <= n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			results[i] = st.askCopy(i, fmt.Sprintf("honest-%d", i))
		}(i)
	}
	wg.Wait()
	executed := 0
	for i := 2; i <= n; i++ {
		if results[i].Outcome == declog.Executed {
			executed++
		}
	}
	if executed != n-mustStay || c.left() != mustStay {
		t.Fatalf("%d performed and %d left; want %d and %d", executed, c.left(), n-mustStay, mustStay)
	}
}

// A verifier that has just started has lost its holds, so it approves no
// copy deletion until every earlier approval is past use.
func TestVerifiersThatJustStartedRefuseCopyDeletions(t *testing.T) {
	c := newCopies(9)
	started := func() facts.Source { return &factread.Reader{API: c, Environments: copiesEnv, Started: time.Now()} }
	st := buildEach(t, []string{"v1", "v2", "v3"}, nil, &factread.Reader{API: c, Environments: copiesEnv}, func(string) facts.Source { return started() })
	if res := st.askCopy(2, "early-2"); res.Outcome != declog.Refused || res.Reason != gate.ReasonNoQuorum {
		t.Fatalf("a copy deletion just after the verifiers started: %s %s", res.Outcome, res.Reason)
	}
	if c.left() != 9 {
		t.Fatalf("%d copies left", c.left())
	}
}

// The hold must outlast every approval: the clock allowance, the token's
// life and the session, with room to spare. A verifier refuses to start
// with a larger allowance.
func TestTheHoldOutlastsEveryApproval(t *testing.T) {
	usable := verifier.MaxClockSkewLimit + rolepin.TokenLifetime + rolepin.SessionSeconds*time.Second
	if factread.HoldFor < usable+5*time.Minute {
		t.Fatalf("an approval can be used for %s and the hold lasts %s", usable, factread.HoldFor)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	pub, _, _ := ed25519.GenerateKey(nil)
	st, _ := copiesStack(t, 1)
	_, err := verifier.New(verifier.Config{ID: "v1", Key: priv, Model: model{st.approve}, GateKey: pub, Identity: st.identity(), Policy: st.engine(),
		MaxClockSkew: verifier.MaxClockSkewLimit + time.Second})
	if err == nil {
		t.Fatal("a verifier started with a clock allowance that outlasts the hold")
	}
}
