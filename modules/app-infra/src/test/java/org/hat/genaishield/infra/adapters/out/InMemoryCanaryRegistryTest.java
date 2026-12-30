package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.DocumentRef;
import org.hat.genaishield.core.domain.SafeIdentifier;
import org.hat.genaishield.core.ports.out.CanaryRegistry.Canary;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class InMemoryCanaryRegistryTest {

    private final InMemoryCanaryRegistry registry = new InMemoryCanaryRegistry();

    @Test
    void register_is_stable_per_tenant() {
        Canary first = registry.register("tenant-a");
        Canary again = registry.register("tenant-a");
        assertEquals(first, again);
        assertEquals(1, registry.all().size());
    }

    @Test
    void each_tenant_gets_a_distinct_marker() {
        Canary a = registry.register("tenant-a");
        Canary b = registry.register("tenant-b");
        assertNotEquals(a.marker(), b.marker());
        assertNotEquals(a.documentId(), b.documentId());
        assertEquals(2, registry.all().size());
    }

    @Test
    void for_tenant_returns_the_canary_or_empty() {
        assertTrue(registry.forTenant("tenant-a").isEmpty());
        registry.register("tenant-a");
        assertTrue(registry.forTenant("tenant-a").isPresent());
    }

    @Test
    void the_document_id_is_a_safe_identifier() {
        Canary canary = registry.register("tenant-a");
        assertTrue(SafeIdentifier.isSafe(canary.documentId()));
        assertDoesNotThrow(() -> new DocumentRef(canary.documentId()));
    }
}
