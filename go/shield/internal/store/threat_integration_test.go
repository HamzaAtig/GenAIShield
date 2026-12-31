package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Needs a real Postgres (TEST_DATABASE_URL). Seeds two callers and checks the read order, the
// signal parsing, and remove.
func TestThreatStateAgainstPostgres(t *testing.T) {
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
	if _, err := pool.Exec(ctx, "TRUNCATE gs_threat_state"); err != nil {
		t.Fatalf("truncate: %v", err)
	}
	now := time.Now().UTC()
	// older caller
	if _, err := pool.Exec(ctx,
		"INSERT INTO gs_threat_state (caller, score, scored_at, quarantined_until, quarantines, signals) VALUES ($1,$2,$3,NULL,$4,$5)",
		"old", 20.0, now.Add(-time.Hour), 0, `{"BLOCKED_PROMPT":2,"NOT_A_SIGNAL":9}`); err != nil {
		t.Fatalf("seed old: %v", err)
	}
	// newer caller, quarantined
	until := now.Add(time.Hour)
	if _, err := pool.Exec(ctx,
		"INSERT INTO gs_threat_state (caller, score, scored_at, quarantined_until, quarantines, signals) VALUES ($1,$2,$3,$4,$5,$6)",
		"new", 60.0, now, until, 1, `{"HONEYTOKEN_USED":1}`); err != nil {
		t.Fatalf("seed new: %v", err)
	}

	threat := NewThreat(pool)
	all, err := threat.All(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("all: %v len=%d", err, len(all))
	}
	// newest first.
	if all[0].Caller != "new" || all[1].Caller != "old" {
		t.Fatalf("order wrong: %s %s", all[0].Caller, all[1].Caller)
	}
	// quarantine read back, and the unknown signal dropped.
	if all[0].State.QuarantinedUntil == nil {
		t.Error("expected quarantine on new")
	}
	if all[1].State.Signals["BLOCKED_PROMPT"] != 2 || len(all[1].State.Signals) != 1 {
		t.Errorf("signals parse wrong: %+v", all[1].State.Signals)
	}

	ok, err := threat.Remove(ctx, "old")
	if err != nil || !ok {
		t.Fatalf("remove existing: %v %v", ok, err)
	}
	ok, _ = threat.Remove(ctx, "old")
	if ok {
		t.Error("second remove should report false")
	}
	_, _ = pool.Exec(ctx, "TRUNCATE gs_threat_state")
}
