package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// schema lists the tables that hold what the service decides and learns while it runs: tenant
// overrides, canaries, audit events, threat scores and quota counters. It is the same DDL, in the
// same order, as the Java RuntimeStateSchema, so either service can create the tables and both
// can share them during the migration.
var schema = []string{
	`CREATE TABLE IF NOT EXISTS gs_tenant_policy (
		tenant_id        text PRIMARY KEY,
		moderation_warn  double precision NOT NULL,
		moderation_block double precision NOT NULL,
		reject_poisoned  boolean NOT NULL,
		updated_at       timestamptz NOT NULL DEFAULT now())`,
	`CREATE TABLE IF NOT EXISTS gs_tenant_quota (
		tenant_id           text PRIMARY KEY,
		requests_per_minute integer NOT NULL,
		tokens_per_minute   bigint NOT NULL,
		updated_at          timestamptz NOT NULL DEFAULT now())`,
	`CREATE TABLE IF NOT EXISTS gs_canary (
		tenant_id   text PRIMARY KEY,
		document_id text NOT NULL,
		marker      text NOT NULL,
		created_at  timestamptz NOT NULL DEFAULT now())`,
	`CREATE TABLE IF NOT EXISTS gs_audit_event (
		id         bigserial PRIMARY KEY,
		at         timestamptz NOT NULL,
		tenant_id  text NOT NULL,
		user_id    text NOT NULL,
		roles      text NOT NULL,
		event_type text NOT NULL,
		data       text NOT NULL)`,
	`CREATE INDEX IF NOT EXISTS gs_audit_event_tenant_at ON gs_audit_event (tenant_id, at DESC)`,
	`CREATE INDEX IF NOT EXISTS gs_audit_event_at ON gs_audit_event (at)`,
	`CREATE TABLE IF NOT EXISTS gs_threat_state (
		caller            text PRIMARY KEY,
		score             double precision NOT NULL,
		scored_at         timestamptz NOT NULL,
		quarantined_until timestamptz,
		quarantines       integer NOT NULL,
		signals           text NOT NULL)`,
	`CREATE TABLE IF NOT EXISTS gs_quota_window (
		tenant_id text NOT NULL,
		minute    bigint NOT NULL,
		requests  bigint NOT NULL,
		tokens    bigint NOT NULL,
		PRIMARY KEY (tenant_id, minute))`,
}

// schemaLock is the advisory lock the Java service takes for the same work.
const schemaLock = "genaishield.runtime-state.schema"

// InstallSchema creates the tables. Safe to run at every start, and by several instances, Java
// or Go, at once: one at a time, since two concurrent CREATE TABLE IF NOT EXISTS can collide.
func InstallSchema(ctx context.Context, pool *pgxpool.Pool) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock(hashtext($1))", schemaLock); err != nil {
		return err
	}
	defer conn.Exec(context.WithoutCancel(ctx), "SELECT pg_advisory_unlock(hashtext($1))", schemaLock)
	for _, ddl := range schema {
		if _, err := conn.Exec(ctx, ddl); err != nil {
			return err
		}
	}
	return nil
}

// Purge removes what is no longer of use: audit events past their retention (zero keeps them
// all), the counters of past minutes, and the threat states that have fully decayed. It returns
// the number of rows removed. Same rules as the Java RuntimeStateSchema.purge.
func Purge(ctx context.Context, pool *pgxpool.Pool, now time.Time, auditRetention time.Duration) (int64, error) {
	var removed int64
	if auditRetention > 0 {
		tag, err := pool.Exec(ctx, "DELETE FROM gs_audit_event WHERE at < $1", now.Add(-auditRetention))
		if err != nil {
			return removed, err
		}
		removed += tag.RowsAffected()
	}
	tag, err := pool.Exec(ctx, "DELETE FROM gs_quota_window WHERE minute < $1", now.UnixMilli()/60_000-10)
	if err != nil {
		return removed, err
	}
	removed += tag.RowsAffected()
	// Thirty days without a signal: the score is zero for any half-life the service uses.
	tag, err = pool.Exec(ctx,
		"DELETE FROM gs_threat_state WHERE scored_at < $1 AND (quarantined_until IS NULL OR quarantined_until < $2)",
		now.Add(-30*24*time.Hour), now)
	if err != nil {
		return removed, err
	}
	return removed + tag.RowsAffected(), nil
}
