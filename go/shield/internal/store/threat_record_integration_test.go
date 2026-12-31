package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/hat/genaishield/shield/internal/threat"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Needs a real Postgres (TEST_DATABASE_URL). Records four refusals for one caller and checks the
// state is accumulated, persisted, and quarantined, through the locked read-change-write.
func TestRecordSignalAgainstPostgres(t *testing.T) {
	url := os.Getenv("TEST_DATABASE_URL")
	if url == "" {
		t.Skip("set TEST_DATABASE_URL to run the Postgres integration test")
	}
	requireDisposable(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	defer pool.Close()

	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS gs_threat_state (caller text PRIMARY KEY,
		score double precision NOT NULL, scored_at timestamptz NOT NULL, quarantined_until timestamptz,
		quarantines integer NOT NULL, signals text NOT NULL)`); err != nil {
		t.Fatalf("ddl: %v", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM gs_threat_state WHERE caller = 'rec'"); err != nil {
		t.Fatalf("clean: %v", err)
	}

	ts := NewThreat(pool)
	s := threat.Defaults()
	now := time.Now().UTC()

	var last threat.State
	for i := 0; i < 4; i++ {
		last, err = ts.RecordSignal(ctx, "rec", "BLOCKED_PROMPT", s, now)
		if err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	// 15 + 15 + 15 + 15 at a fixed clock, no decay: 60, which crosses the quarantine threshold.
	if last.Score != 60 || last.QuarantinedUntil == nil || last.Quarantines != 1 || last.Signals["BLOCKED_PROMPT"] != 4 {
		t.Fatalf("accumulated state wrong: %+v", last)
	}

	// The same state is what a reader sees.
	all, err := ts.All(ctx)
	if err != nil {
		t.Fatalf("all: %v", err)
	}
	var found *threat.State
	for i := range all {
		if all[i].Caller == "rec" {
			found = &all[i].State
		}
	}
	if found == nil || found.Score != 60 || found.Signals["BLOCKED_PROMPT"] != 4 || found.QuarantinedUntil == nil {
		t.Fatalf("persisted state wrong: %+v", found)
	}
	if s.Assess("rec", *found, now).Level != "QUARANTINE" {
		t.Error("the caller should read as QUARANTINE")
	}
	_, _ = pool.Exec(ctx, "DELETE FROM gs_threat_state WHERE caller = 'rec'")
}
