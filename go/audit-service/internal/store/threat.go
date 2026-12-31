package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// knownSignals are the ThreatSignal names this version understands. A signal written by a newer
// version is left out, like the Java store, so an unknown name never breaks the read.
var knownSignals = map[string]bool{
	"HONEYTOKEN_USED": true, "DECOY_OPENED": true, "PROMPT_LEAK": true, "PATH_SWEEP": true,
	"SCANNER_PATH": true, "FORGED_TOKEN": true, "FORGED_INPUT": true, "POISONED_DOCUMENT": true,
	"BLOCKED_PROMPT": true, "SCANNER_AGENT": true, "UNGROUNDED_ANSWER": true, "ISOLATION_MISMATCH": true,
}

// ThreatState is a caller's stored score and quarantine, shaped like the Java
// ThreatStateStore.ThreatState.
type ThreatState struct {
	Score            float64
	ScoredAt         time.Time
	QuarantinedUntil *time.Time
	Quarantines      int
	Signals          map[string]int
}

// CallerState pairs a caller with its state, keeping the read order (scored_at DESC).
type CallerState struct {
	Caller string
	State  ThreatState
}

// Threat reads and clears the threat-state table. The score and quarantine are by caller and are
// global, not per tenant, exactly like the Java sentinel.
type Threat struct {
	pool *pgxpool.Pool
}

// NewThreat builds the reader.
func NewThreat(pool *pgxpool.Pool) *Threat {
	return &Threat{pool: pool}
}

// All returns every caller that still holds a state, most recent first, capped like the Java store.
func (t *Threat) All(ctx context.Context) ([]CallerState, error) {
	rows, err := t.pool.Query(ctx,
		"SELECT caller, score, scored_at, quarantined_until, quarantines, signals FROM gs_threat_state ORDER BY scored_at DESC LIMIT 5000")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CallerState
	for rows.Next() {
		var caller, signals string
		var s ThreatState
		if err := rows.Scan(&caller, &s.Score, &s.ScoredAt, &s.QuarantinedUntil, &s.Quarantines, &signals); err != nil {
			return nil, err
		}
		s.Signals = parseSignals(signals)
		out = append(out, CallerState{Caller: caller, State: s})
	}
	return out, rows.Err()
}

// Remove clears a caller's state. It reports whether there was a row to remove.
func (t *Threat) Remove(ctx context.Context, caller string) (bool, error) {
	tag, err := t.pool.Exec(ctx, "DELETE FROM gs_threat_state WHERE caller = $1", caller)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

func parseSignals(text string) map[string]int {
	out := map[string]int{}
	var raw map[string]int
	if json.Unmarshal([]byte(text), &raw) == nil {
		for name, count := range raw {
			if knownSignals[name] {
				out[name] = count
			}
		}
	}
	return out
}
