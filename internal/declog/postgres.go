package declog

import (
	"context"
	_ "embed"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed schema.sql
var schema string

// Postgres is the durable Store.
type Postgres struct {
	pool *pgxpool.Pool
}

// OpenPostgres connects to the database. It does not create the schema; run
// Migrate once with an owner role, then run the gate with a role that has
// only INSERT and SELECT on the table.
func OpenPostgres(ctx context.Context, url string) (*Postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	return &Postgres{pool: pool}, nil
}

// Close releases the connections.
func (p *Postgres) Close() { p.pool.Close() }

// Migrate creates the table and the trigger that rejects changes to stored
// entries. It is safe to run again.
func (p *Postgres) Migrate(ctx context.Context) error {
	_, err := p.pool.Exec(ctx, schema)
	return err
}

func (p *Postgres) Append(ctx context.Context, r Record) (Entry, error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return Entry{}, err
	}
	defer tx.Rollback(ctx)

	// One writer at a time, so two entries can never claim the same place.
	if _, err := tx.Exec(ctx, `LOCK TABLE decision_log IN EXCLUSIVE MODE`); err != nil {
		return Entry{}, err
	}
	var prev *Entry
	var last Entry
	err = tx.QueryRow(ctx,
		`SELECT seq, prev_hash, hash, body FROM decision_log ORDER BY seq DESC LIMIT 1`).
		Scan(&last.Seq, &last.PrevHash, &last.Hash, &last.Body)
	switch {
	case err == nil:
		prev = &last
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return Entry{}, err
	}
	e, err := next(prev, r)
	if err != nil {
		return Entry{}, err
	}
	if _, err := tx.Exec(ctx,
		`INSERT INTO decision_log (seq, prev_hash, hash, body) VALUES ($1, $2, $3, $4)`,
		e.Seq, e.PrevHash, e.Hash, e.Body); err != nil {
		return Entry{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return Entry{}, err
	}
	return e, nil
}

func (p *Postgres) Entries(ctx context.Context) ([]Entry, error) {
	rows, err := p.pool.Query(ctx,
		`SELECT seq, prev_hash, hash, body FROM decision_log ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Seq, &e.PrevHash, &e.Hash, &e.Body); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
