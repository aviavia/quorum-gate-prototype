package declog

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func rec(i int) Record {
	return Record{
		At:       time.Date(2026, 12, 17, 10, 0, i, 123456789, time.UTC),
		ActionID: "req-" + string(rune('a'+i)),
		Outcome:  Refused,
		Stage:    "policy",
		Reason:   "no_rule_allows",
	}
}

func fill(t *testing.T, s Store, n int) []Entry {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < n; i++ {
		if _, err := s.Append(ctx, rec(i)); err != nil {
			t.Fatal(err)
		}
	}
	es, err := s.Entries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestChainVerifies(t *testing.T) {
	es := fill(t, &Memory{}, 5)
	if len(es) != 5 {
		t.Fatalf("got %d entries", len(es))
	}
	if err := VerifyChain(es); err != nil {
		t.Fatal(err)
	}
	r, err := es[2].Record()
	if err != nil || r.Reason != "no_rule_allows" {
		t.Fatalf("round trip failed: %+v %v", r, err)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	es := fill(t, &Memory{}, 5)

	edited := append([]Entry(nil), es...)
	edited[2].Body = strings.Replace(edited[2].Body, Refused, Allowed, 1)
	if VerifyChain(edited) == nil {
		t.Error("edited entry not detected")
	}

	removed := append(append([]Entry(nil), es[:2]...), es[3:]...)
	if VerifyChain(removed) == nil {
		t.Error("removed entry not detected")
	}

	swapped := append([]Entry(nil), es...)
	swapped[1], swapped[2] = swapped[2], swapped[1]
	if VerifyChain(swapped) == nil {
		t.Error("reordered entries not detected")
	}
}

func TestConcurrentAppendsKeepOneChain(t *testing.T) {
	m := &Memory{}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m.Append(context.Background(), rec(i%20))
		}(i)
	}
	wg.Wait()
	es, _ := m.Entries(context.Background())
	if len(es) != 50 {
		t.Fatalf("got %d entries", len(es))
	}
	if err := VerifyChain(es); err != nil {
		t.Fatal(err)
	}
}

// TestPostgres runs only when QG_TEST_DATABASE_URL points at a disposable
// database.
func TestPostgres(t *testing.T) {
	url := os.Getenv("QG_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("QG_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	p, err := OpenPostgres(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if err := p.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := p.Migrate(ctx); err != nil {
		t.Fatalf("second migrate: %v", err)
	}
	before, err := p.Entries(ctx)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if _, err := p.Append(ctx, rec(i)); err != nil {
				t.Error(err)
			}
		}(i)
	}
	wg.Wait()

	es, err := p.Entries(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(es) != len(before)+20 {
		t.Fatalf("got %d entries, want %d", len(es), len(before)+20)
	}
	if err := VerifyChain(es); err != nil {
		t.Fatal(err)
	}

	for _, stmt := range []string{
		`UPDATE decision_log SET body = 'x' WHERE seq = 1`,
		`DELETE FROM decision_log WHERE seq = 1`,
		`TRUNCATE decision_log`,
	} {
		if _, err := p.pool.Exec(ctx, stmt); err == nil {
			t.Errorf("%q was allowed on an append-only table", stmt)
		}
	}
}
