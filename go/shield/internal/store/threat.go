package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/hat/genaishield/shield/internal/threat"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Threat reads, writes and clears the threat-state table. The score and quarantine are by caller
// and are global, not per tenant, exactly like the Java sentinel.
type Threat struct {
	pool *pgxpool.Pool
}

// NewThreat builds the store.
func NewThreat(pool *pgxpool.Pool) *Threat {
	return &Threat{pool: pool}
}

// All returns every caller that still holds a state, most recent first, capped like the Java store.
func (t *Threat) All(ctx context.Context) ([]threat.CallerState, error) {
	rows, err := t.pool.Query(ctx,
		"SELECT caller, score, scored_at, quarantined_until, quarantines, signals FROM gs_threat_state ORDER BY scored_at DESC LIMIT 5000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []threat.CallerState
	for rows.Next() {
		var caller, signals string
		var s threat.State
		if err := rows.Scan(&caller, &s.Score, &s.ScoredAt, &s.QuarantinedUntil, &s.Quarantines, &signals); err != nil {
			return nil, err
		}
		s.Signals = parseSignals(signals)
		out = append(out, threat.CallerState{Caller: caller, State: s})
	}
	return out, rows.Err()
}

// Find returns a caller's state, nil when it has none.
func (t *Threat) Find(ctx context.Context, caller string) (*threat.State, error) {
	var s threat.State
	var signals string
	err := t.pool.QueryRow(ctx,
		"SELECT score, scored_at, quarantined_until, quarantines, signals FROM gs_threat_state WHERE caller = $1",
		caller).Scan(&s.Score, &s.ScoredAt, &s.QuarantinedUntil, &s.Quarantines, &signals)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.Signals = parseSignals(signals)
	return &s, nil
}

// Remove clears a caller's state. It reports whether there was a row to remove.
func (t *Threat) Remove(ctx context.Context, caller string) (bool, error) {
	tag, err := t.pool.Exec(ctx, "DELETE FROM gs_threat_state WHERE caller = $1", caller)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// RecordSignal adds a signal to a caller and returns the new state. It mirrors the Java
// JdbcThreatStateStore.update called from ThreatMonitor.record: a per-caller advisory lock inside
// the transaction, read the current state, apply the signal, upsert. The read-change-write does
// not interleave with another instance's for the same caller.
func (t *Threat) RecordSignal(ctx context.Context, caller, signal string, s threat.Settings, now time.Time) (threat.State, error) {
	var out threat.State
	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "threat:"+caller); err != nil {
		return out, err
	}
	var current *threat.State
	var cur threat.State
	var signals string
	err = tx.QueryRow(ctx,
		"SELECT score, scored_at, quarantined_until, quarantines, signals FROM gs_threat_state WHERE caller = $1",
		caller).Scan(&cur.Score, &cur.ScoredAt, &cur.QuarantinedUntil, &cur.Quarantines, &signals)
	if err == nil {
		cur.Signals = parseSignals(signals)
		current = &cur
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}

	next := s.Record(current, signal, now)
	if _, err := tx.Exec(ctx, `INSERT INTO gs_threat_state (caller, score, scored_at, quarantined_until, quarantines, signals)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (caller) DO UPDATE SET score = excluded.score, scored_at = excluded.scored_at,
			quarantined_until = excluded.quarantined_until, quarantines = excluded.quarantines,
			signals = excluded.signals`,
		caller, next.Score, next.ScoredAt, next.QuarantinedUntil, next.Quarantines, serializeSignals(next.Signals)); err != nil {
		return out, err
	}
	if err := tx.Commit(ctx); err != nil {
		return out, err
	}
	return next, nil
}

func parseSignals(text string) map[string]int {
	out := map[string]int{}
	var raw map[string]int
	if json.Unmarshal([]byte(text), &raw) == nil {
		for name, count := range raw {
			if threat.Known(name) {
				out[name] = count
			}
		}
	}
	return out
}

func serializeSignals(signals map[string]int) string {
	if len(signals) == 0 {
		return "{}"
	}
	b, err := json.Marshal(signals)
	if err != nil {
		return "{}"
	}
	return string(b)
}
