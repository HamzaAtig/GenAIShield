package org.hat.genaishield.infra.adapters.out.state;

import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.List;

/**
 * The tables that hold what the service decides and learns while it runs: tenant overrides,
 * canaries, audit events, threat scores and quota counters.
 *
 * <p>Kept in memory, all of it is lost at restart and differs from one instance to the next. In
 * the database it is one state for the whole deployment. The tables are created at start, like
 * the vector table, so a deployment needs no extra step.
 */
public final class RuntimeStateSchema {

    private static final List<String> DDL = List.of(
            """
            CREATE TABLE IF NOT EXISTS gs_tenant_policy (
                tenant_id        text PRIMARY KEY,
                moderation_warn  double precision NOT NULL,
                moderation_block double precision NOT NULL,
                reject_poisoned  boolean NOT NULL,
                updated_at       timestamptz NOT NULL DEFAULT now())""",
            """
            CREATE TABLE IF NOT EXISTS gs_tenant_quota (
                tenant_id           text PRIMARY KEY,
                requests_per_minute integer NOT NULL,
                tokens_per_minute   bigint NOT NULL,
                updated_at          timestamptz NOT NULL DEFAULT now())""",
            """
            CREATE TABLE IF NOT EXISTS gs_canary (
                tenant_id   text PRIMARY KEY,
                document_id text NOT NULL,
                marker      text NOT NULL,
                created_at  timestamptz NOT NULL DEFAULT now())""",
            """
            CREATE TABLE IF NOT EXISTS gs_audit_event (
                id         bigserial PRIMARY KEY,
                at         timestamptz NOT NULL,
                tenant_id  text NOT NULL,
                user_id    text NOT NULL,
                roles      text NOT NULL,
                event_type text NOT NULL,
                data       text NOT NULL)""",
            "CREATE INDEX IF NOT EXISTS gs_audit_event_tenant_at ON gs_audit_event (tenant_id, at DESC)",
            "CREATE INDEX IF NOT EXISTS gs_audit_event_at ON gs_audit_event (at)",
            """
            CREATE TABLE IF NOT EXISTS gs_threat_state (
                caller            text PRIMARY KEY,
                score             double precision NOT NULL,
                scored_at         timestamptz NOT NULL,
                quarantined_until timestamptz,
                quarantines       integer NOT NULL,
                signals           text NOT NULL)""",
            """
            CREATE TABLE IF NOT EXISTS gs_quota_window (
                tenant_id text NOT NULL,
                minute    bigint NOT NULL,
                requests  bigint NOT NULL,
                tokens    bigint NOT NULL,
                PRIMARY KEY (tenant_id, minute))""");

    private final JdbcTemplate jdbc;

    public RuntimeStateSchema(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    /** Safe to run at every start, and by several instances at once. */
    public void install() {
        // One instance at a time: two concurrent CREATE TABLE IF NOT EXISTS can still collide.
        jdbc.execute((java.sql.Connection c) -> {
            try (var st = c.createStatement()) {
                st.execute("SELECT pg_advisory_lock(hashtext('genaishield.runtime-state.schema'))");
                try {
                    for (String ddl : DDL) st.execute(ddl);
                } finally {
                    st.execute("SELECT pg_advisory_unlock(hashtext('genaishield.runtime-state.schema'))");
                }
            }
            return null;
        });
    }

    /**
     * Removes what is no longer of use: audit events past their retention, the counters of past
     * minutes, and the threat states that have fully decayed. Returns the number of rows removed.
     */
    public int purge(Instant now, Duration auditRetention) {
        int removed = 0;
        if (auditRetention != null && !auditRetention.isZero() && !auditRetention.isNegative()) {
            removed += jdbc.update("DELETE FROM gs_audit_event WHERE at < ?", at(now.minus(auditRetention)));
        }
        removed += jdbc.update("DELETE FROM gs_quota_window WHERE minute < ?", now.toEpochMilli() / 60_000L - 10);
        // Thirty days without a signal: the score is zero for any half-life the service uses.
        removed += jdbc.update(
                "DELETE FROM gs_threat_state WHERE scored_at < ? AND (quarantined_until IS NULL OR quarantined_until < ?)",
                at(now.minus(Duration.ofDays(30))), at(now));
        return removed;
    }

    static OffsetDateTime at(Instant instant) {
        return instant == null ? null : OffsetDateTime.ofInstant(instant, ZoneOffset.UTC);
    }
}
