package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.ports.out.TenantUsagePort;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;

/**
 * The quota counter of each tenant, in the database: one budget for every instance.
 *
 * <p>Check and count are one statement, so two instances can never both take the last slot.
 */
public final class JdbcTenantUsage implements TenantUsagePort {

    private final JdbcTemplate jdbc;

    public JdbcTenantUsage(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public Outcome tryConsume(String tenantId, long minute, long tokens, int maxRequests, long maxTokens) {
        // The first request of a minute inserts the row without meeting the WHERE below.
        if (maxRequests < 1) return Outcome.RATE_EXCEEDED;
        if (tokens > maxTokens) return Outcome.BUDGET_EXCEEDED;
        List<Long> counted = jdbc.queryForList("""
                        INSERT INTO gs_quota_window AS w (tenant_id, minute, requests, tokens) VALUES (?, ?, 1, ?)
                        ON CONFLICT (tenant_id, minute) DO UPDATE
                            SET requests = w.requests + 1, tokens = w.tokens + excluded.tokens
                            WHERE w.requests + 1 <= ? AND w.tokens + excluded.tokens <= ?
                        RETURNING requests""",
                Long.class, tenantId, minute, tokens, maxRequests, maxTokens);
        if (!counted.isEmpty()) return Outcome.OK;
        // Refused: say which limit was met.
        List<Long> requests = jdbc.queryForList(
                "SELECT requests FROM gs_quota_window WHERE tenant_id = ? AND minute = ?", Long.class, tenantId, minute);
        return !requests.isEmpty() && requests.get(0) + 1 > maxRequests ? Outcome.RATE_EXCEEDED : Outcome.BUDGET_EXCEEDED;
    }
}
