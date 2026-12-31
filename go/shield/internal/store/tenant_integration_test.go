package store

import (
	"context"
	"os"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Needs a real Postgres (TEST_DATABASE_URL). It seeds a policy and a quota override and checks the
// reader returns them, and returns nil for a tenant with no override.
func TestTenantOverridesAgainstPostgres(t *testing.T) {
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

	ddl := []string{
		`CREATE TABLE IF NOT EXISTS gs_tenant_policy (tenant_id text PRIMARY KEY,
			moderation_warn double precision NOT NULL, moderation_block double precision NOT NULL,
			reject_poisoned boolean NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS gs_tenant_quota (tenant_id text PRIMARY KEY,
			requests_per_minute integer NOT NULL, tokens_per_minute bigint NOT NULL,
			updated_at timestamptz NOT NULL DEFAULT now())`,
	}
	for _, s := range ddl {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatalf("ddl: %v", err)
		}
	}
	for _, s := range []string{"TRUNCATE gs_tenant_policy", "TRUNCATE gs_tenant_quota"} {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatalf("truncate: %v", err)
		}
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO gs_tenant_policy (tenant_id, moderation_warn, moderation_block, reject_poisoned) VALUES ('t1',1.5,3.0,false)"); err != nil {
		t.Fatalf("seed policy: %v", err)
	}
	if _, err := pool.Exec(ctx,
		"INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute) VALUES ('t1',30,5000)"); err != nil {
		t.Fatalf("seed quota: %v", err)
	}

	tenant := NewTenant(pool)

	p, err := tenant.PolicyOverride(ctx, "t1")
	if err != nil || p == nil {
		t.Fatalf("policy override: %v %+v", err, p)
	}
	if p.ModerationWarn != 1.5 || p.ModerationBlock != 3.0 || p.RejectPoisoned {
		t.Errorf("policy wrong: %+v", p)
	}
	q, err := tenant.QuotaOverride(ctx, "t1")
	if err != nil || q == nil {
		t.Fatalf("quota override: %v %+v", err, q)
	}
	if q.RequestsPerMinute != 30 || q.TokensPerMinute != 5000 {
		t.Errorf("quota wrong: %+v", q)
	}

	none, err := tenant.PolicyOverride(ctx, "absent")
	if err != nil || none != nil {
		t.Fatalf("expected nil for a tenant with no override, got %+v %v", none, err)
	}
}

// Exercises the write path against a real Postgres: upsert, clamp, and a partial second update.
func TestTenantWritesAgainstPostgres(t *testing.T) {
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

	ddl := []string{
		`CREATE TABLE IF NOT EXISTS gs_tenant_policy (tenant_id text PRIMARY KEY,
			moderation_warn double precision NOT NULL, moderation_block double precision NOT NULL,
			reject_poisoned boolean NOT NULL, updated_at timestamptz NOT NULL DEFAULT now())`,
		`CREATE TABLE IF NOT EXISTS gs_tenant_quota (tenant_id text PRIMARY KEY,
			requests_per_minute integer NOT NULL, tokens_per_minute bigint NOT NULL,
			updated_at timestamptz NOT NULL DEFAULT now())`,
		"DELETE FROM gs_tenant_policy WHERE tenant_id = 'tw'",
		"DELETE FROM gs_tenant_quota WHERE tenant_id = 'tw'",
	}
	for _, s := range ddl {
		if _, err := pool.Exec(ctx, s); err != nil {
			t.Fatalf("ddl: %v", err)
		}
	}
	tenant := NewTenant(pool)
	policyDefaults := TenantPolicy{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true}
	quotaDefaults := TenantQuota{RequestsPerMinute: 120, TokensPerMinute: 100000}

	// New tenant, warn above block: clamped to block, row created.
	p, err := tenant.UpdatePolicy(ctx, "tw", policyDefaults, PolicyPatch{ModerationWarn: f(5.0), ModerationBlock: f(4.0)})
	if err != nil || p.ModerationWarn != 4.0 || p.ModerationBlock != 4.0 {
		t.Fatalf("create+clamp wrong: %+v %v", p, err)
	}
	read, _ := tenant.PolicyOverride(ctx, "tw")
	if read == nil || read.ModerationWarn != 4.0 {
		t.Fatalf("not persisted: %+v", read)
	}

	// Partial second update: base is the stored override, only reject changes.
	p, err = tenant.UpdatePolicy(ctx, "tw", policyDefaults, PolicyPatch{RejectPoisoned: b(false)})
	if err != nil || p.ModerationWarn != 4.0 || p.ModerationBlock != 4.0 || p.RejectPoisoned {
		t.Fatalf("partial update wrong: %+v %v", p, err)
	}

	// Quota zero cuts the tenant off, token budget stays on the default.
	q, err := tenant.UpdateQuota(ctx, "tw", quotaDefaults, QuotaPatch{RequestsPerMinute: i(0)})
	if err != nil || q.RequestsPerMinute != 0 || q.TokensPerMinute != 100000 {
		t.Fatalf("quota write wrong: %+v %v", q, err)
	}

	_, _ = pool.Exec(ctx, "DELETE FROM gs_tenant_policy WHERE tenant_id = 'tw'")
	_, _ = pool.Exec(ctx, "DELETE FROM gs_tenant_quota WHERE tenant_id = 'tw'")
}
