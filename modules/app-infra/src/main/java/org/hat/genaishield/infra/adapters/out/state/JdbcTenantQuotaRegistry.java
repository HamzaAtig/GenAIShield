package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Tenant quota overrides kept in the database: they outlive a restart and every instance reads the same. */
public final class JdbcTenantQuotaRegistry implements TenantQuotaRegistry {

    private final TenantQuota defaults;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Snapshot<Map<String, TenantQuota>> overrides;

    public JdbcTenantQuotaRegistry(TenantQuota defaults, JdbcTemplate jdbc, TransactionTemplate tx,
                                   Duration keepFor, Clock clock) {
        this.defaults = Objects.requireNonNull(defaults, "defaults");
        this.jdbc = jdbc;
        this.tx = tx;
        this.overrides = new Snapshot<>(this::load, keepFor, clock);
    }

    @Override
    public TenantQuota defaults() {
        return defaults;
    }

    @Override
    public TenantQuota effective(String tenantId) {
        return tenantId == null ? defaults : overrides.get().getOrDefault(tenantId, defaults);
    }

    @Override
    public TenantQuota update(String tenantId, Patch patch) {
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(patch, "patch");
        TenantQuota next = tx.execute(status -> {
            Locks.forKey(jdbc, "quota:" + tenantId);
            TenantQuota current = load().get(tenantId);
            TenantQuota changed = InMemoryTenantQuotaRegistry.patched(current != null ? current : defaults, patch);
            jdbc.update("""
                            INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute)
                            VALUES (?, ?, ?)
                            ON CONFLICT (tenant_id) DO UPDATE SET requests_per_minute = excluded.requests_per_minute,
                                tokens_per_minute = excluded.tokens_per_minute, updated_at = now()""",
                    tenantId, changed.requestsPerMinute(), changed.tokensPerMinute());
            return changed;
        });
        overrides.drop();
        return next;
    }

    @Override
    public Map<String, TenantQuota> overrides() {
        return Map.copyOf(overrides.get());
    }

    private Map<String, TenantQuota> load() {
        Map<String, TenantQuota> found = new LinkedHashMap<>();
        jdbc.query("SELECT tenant_id, requests_per_minute, tokens_per_minute FROM gs_tenant_quota",
                rs -> {
                    found.put(rs.getString(1), new TenantQuota(rs.getInt(2), rs.getLong(3)));
                });
        return found;
    }
}
