package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// This test needs a real Postgres. It runs only when TEST_DATABASE_URL is set, so the unit tests
// stay fast and offline. It creates the same table the Java schema creates, seeds it, and checks
// the reader returns the events newest first, scoped to one tenant.
func TestRecentAgainstPostgres(t *testing.T) {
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

	ddl := `CREATE TABLE IF NOT EXISTS gs_audit_event (
		id bigserial PRIMARY KEY, at timestamptz NOT NULL, tenant_id text NOT NULL,
		user_id text NOT NULL, roles text NOT NULL, event_type text NOT NULL, data text NOT NULL)`
	if _, err := pool.Exec(ctx, ddl); err != nil {
		t.Fatalf("ddl: %v", err)
	}
	if _, err := pool.Exec(ctx, "TRUNCATE gs_audit_event"); err != nil {
		t.Fatalf("truncate: %v", err)
	}

	base := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	seed := []struct {
		at                            time.Time
		tenant, user, roles, et, data string
	}{
		{base.Add(1 * time.Second), "t1", "alice", `["OPS"]`, "login", `{"ip":"127.0.0.1"}`},
		{base.Add(3 * time.Second), "t1", "bob", `["INGEST"]`, "ingest", `{"docs":2}`},
		{base.Add(2 * time.Second), "t1", "carol", `["OPS"]`, "login", `{}`},
		{base.Add(5 * time.Second), "t2", "dave", `["OPS"]`, "login", `{}`},
	}
	for _, s := range seed {
		if _, err := pool.Exec(ctx,
			"INSERT INTO gs_audit_event (at, tenant_id, user_id, roles, event_type, data) VALUES ($1,$2,$3,$4,$5,$6)",
			s.at, s.tenant, s.user, s.roles, s.et, s.data); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	audit := New(pool)

	// All of tenant t1, newest first. The t2 row is never returned.
	got, err := audit.Recent(ctx, Query{TenantID: "t1", Limit: 10})
	if err != nil {
		t.Fatalf("recent: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("want 3 rows for t1, got %d", len(got))
	}
	if got[0].UserID != "bob" || got[1].UserID != "carol" || got[2].UserID != "alice" {
		t.Errorf("not newest first: %s,%s,%s", got[0].UserID, got[1].UserID, got[2].UserID)
	}
	if len(got[0].Roles) != 1 || got[0].Roles[0] != "INGEST" || got[0].Data["docs"] != float64(2) {
		t.Errorf("roles/data not parsed: %+v", got[0])
	}
	if !got[0].At.Equal(base.Add(3 * time.Second)) {
		t.Errorf("timestamp wrong: %v", got[0].At)
	}

	// The eventType filter narrows to the logins.
	login := "login"
	logins, err := audit.Recent(ctx, Query{TenantID: "t1", EventType: &login, Limit: 10})
	if err != nil {
		t.Fatalf("recent login: %v", err)
	}
	if len(logins) != 2 || logins[0].UserID != "carol" || logins[1].UserID != "alice" {
		t.Errorf("eventType filter wrong: %+v", logins)
	}
}
