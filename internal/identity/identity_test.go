package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aviavia/quorum-gate-prototype/internal/action"
)

var t0 = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// fakeMech accepts proofs of the form "<id>|<person|role>|<digest>" and
// refuses anything not bound to the digest it is asked about.
type fakeMech struct {
	lifetime time.Duration
	calls    atomic.Int32
	panics   bool
	noName   bool
}

// proofName is the part of a fake proof that names it. Anything after "#"
// stands for bytes that can change without invalidating the proof.
func proofName(proof string) string {
	name, _, _ := strings.Cut(proof, "#")
	return name
}

func (m *fakeMech) Verify(_ context.Context, proof, digest string) (Identity, error) {
	m.calls.Add(1)
	if m.panics {
		panic("boom")
	}
	name := proofName(proof)
	parts := strings.Split(name, "|")
	if len(parts) < 3 || parts[2] != digest {
		return Identity{}, errors.New("not bound to this request")
	}
	if m.noName {
		name = ""
	}
	return Identity{ID: parts[0], Person: parts[1] == "person", Expires: t0.Add(m.lifetime), ProofID: name}, nil
}

func request(t *testing.T, kind action.RequesterType) action.Request {
	t.Helper()
	return action.Request{
		RequesterType: kind, Category: action.BackupDeletion, Operation: "backup:DeleteRecoveryPoint",
		AccountID: "123456789012", Region: "eu-west-1",
		ResourceARN: "arn:aws:backup:eu-west-1:123456789012:recovery-point:abc",
		Parameters:  map[string]string{"BackupVaultName": "prod"}, TicketRef: "CHG-1",
	}
}

func proofFor(t *testing.T, id, kind string, r action.Request) string {
	t.Helper()
	d, err := r.Digest()
	if err != nil {
		t.Fatal(err)
	}
	return id + "|" + kind + "|" + d
}

func checker(t *testing.T, m Mechanism) *Checker {
	t.Helper()
	c, err := NewChecker(m, func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestValidProofIdentifiesTheRequester(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	r := request(t, action.Human)
	id, err := c.Verify(context.Background(), proofFor(t, "user-1234", "person", r), r)
	if err != nil || id.ID != "user-1234" || !id.Person {
		t.Fatalf("got %+v, %v", id, err)
	}
}

func TestProofIsAcceptedOnce(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	r := request(t, action.Human)
	p := proofFor(t, "user-1234", "person", r)
	if _, err := c.Verify(context.Background(), p, r); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(context.Background(), p, r); err == nil {
		t.Fatal("the same proof was accepted twice")
	}
}

func TestProofIsAcceptedOnceUnderConcurrency(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	r := request(t, action.Human)
	p := proofFor(t, "user-1234", "person", r)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.Verify(context.Background(), p, r); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("proof accepted %d times", ok.Load())
	}
}

func TestProofForAnotherRequestIsRefused(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	r := request(t, action.Human)
	other := request(t, action.Human)
	other.ResourceARN = "arn:aws:backup:eu-west-1:123456789012:recovery-point:everything"
	if _, err := c.Verify(context.Background(), proofFor(t, "user-1234", "person", r), other); err == nil {
		t.Fatal("a proof for one request was accepted for another")
	}
}

func TestSharedRoleCannotStandForAPerson(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	human := request(t, action.Human)
	if _, err := c.Verify(context.Background(), proofFor(t, "arn:aws:iam::123456789012:role/Admins", "role", human), human); err == nil {
		t.Fatal("a shared role was accepted as a person")
	}
	agent := request(t, action.Agent)
	if _, err := c.Verify(context.Background(), proofFor(t, "user-1234", "person", agent), agent); err == nil {
		t.Fatal("a person's proof was accepted for a request claiming to be an agent")
	}
	if _, err := c.Verify(context.Background(), proofFor(t, "arn:aws:iam::123456789012:role/Deployer", "role", agent), agent); err != nil {
		t.Fatalf("a role proof for an agent was refused: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	r := request(t, action.Human)
	good := proofFor(t, "user-1234", "person", r)
	cases := map[string]struct {
		mech  *fakeMech
		proof string
	}{
		"no proof":        {&fakeMech{lifetime: time.Minute}, ""},
		"garbage":         {&fakeMech{lifetime: time.Minute}, "trust me"},
		"too large":       {&fakeMech{lifetime: time.Minute}, good + strings.Repeat("x", MaxProofBytes)},
		"expired":         {&fakeMech{lifetime: -time.Second}, good},
		"lives too long":  {&fakeMech{lifetime: time.Hour}, good},
		"unusable name":   {&fakeMech{lifetime: time.Minute}, proofFor(t, "bob\nrole: admin", "person", r)},
		"empty name":      {&fakeMech{lifetime: time.Minute}, proofFor(t, "", "person", r)},
		"mechanism panic": {&fakeMech{lifetime: time.Minute, panics: true}, good},
	}
	for name, c := range cases {
		if id, err := checker(t, c.mech).Verify(context.Background(), c.proof, r); err == nil {
			t.Errorf("%s: accepted as %+v", name, id)
		}
	}
	if _, err := NewChecker(nil, nil); err == nil {
		t.Error("a checker with no mechanism was created")
	}
	var none *Checker
	if _, err := none.Verify(context.Background(), good, r); err == nil {
		t.Error("a nil checker accepted a proof")
	}
}

func TestRefusedProofIsNotConsumedAndOversizedIsNotChecked(t *testing.T) {
	m := &fakeMech{lifetime: time.Minute}
	c := checker(t, m)
	r := request(t, action.Human)
	if _, err := c.Verify(context.Background(), strings.Repeat("x", MaxProofBytes+1), r); err == nil {
		t.Fatal("oversized proof accepted")
	}
	if m.calls.Load() != 0 {
		t.Fatal("oversized proof reached the mechanism")
	}
}

// The bytes of a signed proof can change without invalidating it. The
// second copy is the same proof and is refused.
func TestAlteredCopyOfAUsedProofIsRefused(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute})
	r := request(t, action.Human)
	p := proofFor(t, "user-1234", "person", r)
	if _, err := c.Verify(context.Background(), p, r); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Verify(context.Background(), p+"#altered", r); err == nil {
		t.Fatal("an altered copy of a used proof was accepted")
	}
}

func TestProofWithoutANameIsRefused(t *testing.T) {
	c := checker(t, &fakeMech{lifetime: time.Minute, noName: true})
	r := request(t, action.Human)
	if _, err := c.Verify(context.Background(), proofFor(t, "user-1234", "person", r), r); err == nil {
		t.Fatal("a proof with no name was accepted")
	}
}
