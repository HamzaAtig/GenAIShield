package store

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// requireDisposable stops a database test unless the database is declared throwaway. These tests
// empty the tables they use: pointed at a real database by mistake, they would erase its audit
// trail and its threat scores.
func requireDisposable(t *testing.T) {
	t.Helper()
	if os.Getenv("TEST_DATABASE_DISPOSABLE") != "yes" {
		t.Fatal("these tests empty tables: set TEST_DATABASE_DISPOSABLE=yes to confirm TEST_DATABASE_URL is a throwaway database")
	}
}

// The schema can be installed twice, and holds what the stores write to.
func TestInstallSchemaAgainstPostgres(t *testing.T) {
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
	for i := 0; i < 2; i++ {
		if err := InstallSchema(ctx, pool); err != nil {
			t.Fatalf("install %d: %v", i, err)
		}
	}
	var tables int
	err = pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name IN
		('gs_tenant_policy','gs_tenant_quota','gs_canary','gs_audit_event','gs_threat_state','gs_quota_window')`).Scan(&tables)
	if err != nil || tables != 6 {
		t.Fatalf("tables: %d %v", tables, err)
	}
	// The advisory lock is released: a second connection can take it at once.
	var got bool
	if err := pool.QueryRow(ctx, "SELECT pg_try_advisory_lock(hashtext($1))", schemaLock).Scan(&got); err != nil || !got {
		t.Fatalf("schema lock still held: %v %v", got, err)
	}
	_, _ = pool.Exec(ctx, "SELECT pg_advisory_unlock_all()")
}
