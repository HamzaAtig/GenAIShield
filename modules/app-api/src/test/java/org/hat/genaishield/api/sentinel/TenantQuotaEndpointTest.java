package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry.TenantQuota;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TenantQuotaEndpointTest {

    private final InMemoryTenantQuotaRegistry registry = new InMemoryTenantQuotaRegistry(120, 100_000);
    private final TenantQuotaEndpoint endpoint = new TenantQuotaEndpoint(registry);

    @Test
    void list_returns_defaults_and_overrides() {
        Map<String, Object> listed = endpoint.list();
        assertEquals(new TenantQuota(120, 100_000), listed.get("defaults"));
        assertTrue(((Map<?, ?>) listed.get("overrides")).isEmpty());
    }

    @Test
    void update_sets_an_override_and_reports_it() {
        Map<String, Object> result = endpoint.update("tenant-a", 10, 5_000L);
        assertEquals("tenant-a", result.get("tenantId"));
        assertEquals(new TenantQuota(10, 5_000), result.get("quota"));
        assertEquals(new TenantQuota(10, 5_000), registry.effective("tenant-a"));
    }

    @Test
    void update_is_partial() {
        endpoint.update("tenant-a", 10, 5_000L);
        Map<String, Object> result = endpoint.update("tenant-a", null, 9_000L);
        assertEquals(new TenantQuota(10, 9_000), result.get("quota"));
    }
}
