package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hat/genaishield/shield/internal/audit"
)

// An event written by the recorder is what the reader returns, and the purge removes it once it
// is past its retention.
func TestAuditWriteReadPurgeAgainstPostgres(t *testing.T) {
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
	if err := InstallSchema(ctx, pool); err != nil {
		t.Fatalf("schema: %v", err)
	}
	if _, err := pool.Exec(ctx, "DELETE FROM gs_audit_event WHERE tenant_id = 'system'"); err != nil {
		t.Fatalf("clean: %v", err)
	}
	events := New(pool)
	old := time.Now().Add(-100 * 24 * time.Hour)
	if err := events.Append(ctx, audit.Event{At: old, Actor: audit.Sentinel, EventType: "sentinel.signal",
		Data: map[string]any{"caller": "old"}}); err != nil {
		t.Fatalf("append: %v", err)
	}
	if err := events.Append(ctx, audit.Event{At: time.Now(), Actor: audit.Sentinel, EventType: "sentinel.signal",
		Data: map[string]any{"caller": "10.0.0.9", "score": 40, "detail": `quote " and <tag>`}}); err != nil {
		t.Fatalf("append: %v", err)
	}
	got, err := events.Recent(ctx, Query{TenantID: "system", Limit: 10})
	if err != nil || len(got) != 2 {
		t.Fatalf("read: %d %v", len(got), err)
	}
	newest := got[0]
	if newest.UserID != "sentinel" || len(newest.Roles) != 0 || newest.Data["caller"] != "10.0.0.9" ||
		newest.Data["score"] != float64(40) || newest.Data["detail"] != `quote " and <tag>` {
		t.Fatalf("event changed on the way: %+v", newest)
	}
	// An empty event type matches nothing, a nil one does not constrain.
	empty := ""
	if none, _ := events.Recent(ctx, Query{TenantID: "system", EventType: &empty, Limit: 10}); len(none) != 0 {
		t.Fatalf("empty event type matched %d", len(none))
	}

	removed, err := Purge(ctx, pool, time.Now(), 90*24*time.Hour)
	if err != nil || removed < 1 {
		t.Fatalf("purge: %d %v", removed, err)
	}
	left, _ := events.Recent(ctx, Query{TenantID: "system", Limit: 10})
	if len(left) != 1 || left[0].Data["caller"] != "10.0.0.9" {
		t.Fatalf("purge kept the wrong rows: %+v", left)
	}
	// Zero retention keeps every event.
	if _, err := Purge(ctx, pool, time.Now().Add(1000*24*time.Hour), 0); err != nil {
		t.Fatalf("purge: %v", err)
	}
	if left, _ := events.Recent(ctx, Query{TenantID: "system", Limit: 10}); len(left) != 1 {
		t.Fatal("zero retention removed events")
	}
	_, _ = pool.Exec(ctx, "DELETE FROM gs_audit_event WHERE tenant_id = 'system'")
}
