package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.ports.out.CanaryRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryCanaryRegistry;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Clock;
import java.time.Duration;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Canaries kept in the database, next to the documents they point to.
 *
 * <p>The decoy document outlives a restart, in the vector table. Its marker was in memory: after
 * a restart the service no longer knew it, so the old decoy could be read without any alarm, and
 * a new one was added at each start.
 */
public final class JdbcCanaryRegistry implements CanaryRegistry {

    private final JdbcTemplate jdbc;
    private final Snapshot<Map<String, Canary>> canaries;

    public JdbcCanaryRegistry(JdbcTemplate jdbc, Duration keepFor, Clock clock) {
        this.jdbc = jdbc;
        this.canaries = new Snapshot<>(this::load, keepFor, clock);
    }

    @Override
    public Optional<Canary> forTenant(String tenantId) {
        return Optional.ofNullable(canaries.get().get(tenantId));
    }

    @Override
    public Collection<Canary> all() {
        return List.copyOf(canaries.get().values());
    }

    @Override
    public Canary register(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId");
        Canary fresh = InMemoryCanaryRegistry.generate(tenantId);
        // Two instances starting together: the first insert wins, both read the same row.
        jdbc.update("INSERT INTO gs_canary (tenant_id, document_id, marker) VALUES (?, ?, ?) ON CONFLICT (tenant_id) DO NOTHING",
                fresh.tenantId(), fresh.documentId(), fresh.marker());
        canaries.drop();
        return canaries.get().get(tenantId);
    }

    @Override
    public boolean forget(String tenantId) {
        boolean removed = tenantId != null && jdbc.update("DELETE FROM gs_canary WHERE tenant_id = ?", tenantId) > 0;
        canaries.drop();
        return removed;
    }

    private Map<String, Canary> load() {
        Map<String, Canary> found = new LinkedHashMap<>();
        jdbc.query("SELECT tenant_id, document_id, marker FROM gs_canary", rs -> {
            found.put(rs.getString(1), new Canary(rs.getString(1), rs.getString(2), rs.getString(3)));
        });
        return found;
    }
}
