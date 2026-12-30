package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.CanaryRegistry;

import java.security.SecureRandom;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory canary store. One canary per tenant, created on demand, both ids safe to use as filters. */
public class InMemoryCanaryRegistry implements CanaryRegistry {

    private static final SecureRandom RANDOM = new SecureRandom();

    private final ConcurrentHashMap<String, Canary> byTenant = new ConcurrentHashMap<>();

    @Override
    public Optional<Canary> forTenant(String tenantId) {
        return Optional.ofNullable(byTenant.get(tenantId));
    }

    @Override
    public Collection<Canary> all() {
        return List.copyOf(byTenant.values());
    }

    @Override
    public Canary register(String tenantId) {
        Objects.requireNonNull(tenantId, "tenantId");
        return byTenant.computeIfAbsent(tenantId, InMemoryCanaryRegistry::generate);
    }

    @Override
    public boolean forget(String tenantId) {
        return tenantId != null && byTenant.remove(tenantId) != null;
    }

    /** A new canary for a tenant, not stored yet. Both ids are safe to use as filters. */
    public static Canary generate(String tenantId) {
        return new Canary(tenantId, "canary-" + hex(8), "GENAISHIELD-CANARY-" + hex(16));
    }

    private static String hex(int bytes) {
        byte[] buffer = new byte[bytes];
        RANDOM.nextBytes(buffer);
        return HexFormat.of().formatHex(buffer);
    }
}
