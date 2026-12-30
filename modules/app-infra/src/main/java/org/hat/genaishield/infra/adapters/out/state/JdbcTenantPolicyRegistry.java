package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantPolicyRegistry;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Clock;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/** Tenant policy overrides kept in the database: they outlive a restart and every instance reads the same. */
public final class JdbcTenantPolicyRegistry implements TenantPolicyRegistry {

    private final TenantPolicy defaults;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final Snapshot<Map<String, TenantPolicy>> overrides;

    public JdbcTenantPolicyRegistry(TenantPolicy defaults, JdbcTemplate jdbc, TransactionTemplate tx,
                                    Duration keepFor, Clock clock) {
        this.defaults = Objects.requireNonNull(defaults, "defaults");
        this.jdbc = jdbc;
        this.tx = tx;
        this.overrides = new Snapshot<>(this::load, keepFor, clock);
    }

    @Override
    public TenantPolicy defaults() {
        return defaults;
    }

    @Override
    public TenantPolicy effective(String tenantId) {
        return tenantId == null ? defaults : overrides.get().getOrDefault(tenantId, defaults);
    }

    @Override
    public TenantPolicy update(String tenantId, Patch patch) {
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(patch, "patch");
        TenantPolicy next = tx.execute(status -> {
            // Two partial changes of the same tenant, on any two instances, go one after the other.
            Locks.forKey(jdbc, "policy:" + tenantId);
            TenantPolicy current = load().get(tenantId);
            TenantPolicy changed = InMemoryTenantPolicyRegistry.patched(current != null ? current : defaults, patch);
            jdbc.update("""
                            INSERT INTO gs_tenant_policy (tenant_id, moderation_warn, moderation_block, reject_poisoned)
                            VALUES (?, ?, ?, ?)
                            ON CONFLICT (tenant_id) DO UPDATE SET moderation_warn = excluded.moderation_warn,
                                moderation_block = excluded.moderation_block,
                                reject_poisoned = excluded.reject_poisoned, updated_at = now()""",
                    tenantId, changed.moderationWarn(), changed.moderationBlock(), changed.rejectPoisonedDocuments());
            return changed;
        });
        overrides.drop();
        return next;
    }

    @Override
    public Map<String, TenantPolicy> overrides() {
        return Map.copyOf(overrides.get());
    }

    private Map<String, TenantPolicy> load() {
        Map<String, TenantPolicy> found = new LinkedHashMap<>();
        jdbc.query("SELECT tenant_id, moderation_warn, moderation_block, reject_poisoned FROM gs_tenant_policy",
                rs -> {
                    found.put(rs.getString(1), new TenantPolicy(rs.getDouble(2), rs.getDouble(3), rs.getBoolean(4)));
                });
        return found;
    }
}
