package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.core.ports.out.TenantQuotaRegistry.TenantQuota;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TenantQuotaEndpointTest {

    private final InMemoryTenantQuotaRegistry registry = new InMemoryTenantQuotaRegistry(120, 100_000);
    private final TenantQuotaEndpoint endpoint = new TenantQuotaEndpoint(registry);

    @AfterEach
    void clear() {
        JwtContext.clear();
    }

    @Test
    void list_returns_defaults_and_scoped_overrides() {
        JwtContext.as("tenant-a", "OPS");
        Map<String, Object> listed = endpoint.list();
        assertEquals(new TenantQuota(120, 100_000), listed.get("defaults"));
        assertTrue(((Map<?, ?>) listed.get("overrides")).isEmpty());
    }

    @Test
    void update_sets_an_override_for_the_own_tenant() {
        JwtContext.as("tenant-a", "OPS");
        WebEndpointResponse<Map<String, Object>> result = endpoint.update("tenant-a", 10, 5_000L);
        assertEquals(200, result.getStatus());
        assertEquals("tenant-a", result.getBody().get("tenantId"));
        assertEquals(new TenantQuota(10, 5_000), result.getBody().get("quota"));
        assertEquals(new TenantQuota(10, 5_000), registry.effective("tenant-a"));
    }

    @Test
    void update_is_rejected_for_another_tenant() {
        JwtContext.as("tenant-a", "OPS");
        WebEndpointResponse<Map<String, Object>> result = endpoint.update("tenant-b", 10, 5_000L);
        assertEquals(ActuatorTenant.FORBIDDEN, result.getStatus());
        assertEquals(registry.defaults(), registry.effective("tenant-b"));
    }

    @Test
    void update_is_partial() {
        JwtContext.as("tenant-a", "OPS");
        endpoint.update("tenant-a", 10, 5_000L);
        WebEndpointResponse<Map<String, Object>> result = endpoint.update("tenant-a", null, 9_000L);
        assertEquals(new TenantQuota(10, 9_000), result.getBody().get("quota"));
    }

    @Test
    void zero_cuts_the_tenant_off_and_a_negative_value_is_a_bad_request() {
        JwtContext.as("tenant-a", "OPS");
        WebEndpointResponse<Map<String, Object>> cut = endpoint.update("tenant-a", 0, null);
        assertEquals(200, cut.getStatus());
        assertEquals(0, registry.effective("tenant-a").requestsPerMinute());

        WebEndpointResponse<Map<String, Object>> bad = endpoint.update("tenant-a", -3, null);
        assertEquals(ActuatorTenant.BAD_REQUEST, bad.getStatus());
        assertEquals(0, registry.effective("tenant-a").requestsPerMinute());
    }
}
