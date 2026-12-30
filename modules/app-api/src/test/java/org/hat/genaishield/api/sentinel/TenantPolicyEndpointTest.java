package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantPolicyRegistry;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TenantPolicyEndpointTest {

    private final InMemoryTenantPolicyRegistry registry = new InMemoryTenantPolicyRegistry(2.0, 4.0, false);
    private final TenantPolicyEndpoint endpoint = new TenantPolicyEndpoint(registry);

    @AfterEach
    void clear() {
        JwtContext.clear();
    }

    @Test
    void an_operator_tightens_its_own_tenant() {
        JwtContext.as("tenant-a", "OPS");
        WebEndpointResponse<Map<String, Object>> result = endpoint.update("tenant-a", 1.0, 2.0, true);

        assertEquals(200, result.getStatus());
        assertEquals("tenant-a", result.getBody().get("tenantId"));
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 2.0, true), result.getBody().get("policy"));
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 2.0, true), registry.effective("tenant-a"));
    }

    @Test
    void an_operator_cannot_change_another_tenant() {
        JwtContext.as("tenant-a", "OPS");
        WebEndpointResponse<Map<String, Object>> result = endpoint.update("tenant-b", 1.0, 2.0, true);

        assertEquals(ActuatorTenant.FORBIDDEN, result.getStatus());
        assertEquals(registry.defaults(), registry.effective("tenant-b"));
    }

    @Test
    void the_listing_shows_only_the_caller_tenant_override() {
        registry.update("tenant-b", new TenantPolicyRegistry.Patch(1.0, 2.0, true));
        JwtContext.as("tenant-a", "OPS");
        endpoint.update("tenant-a", 1.0, 2.0, true);

        Map<String, Object> listing = endpoint.list();
        assertEquals(registry.defaults(), listing.get("defaults"));
        @SuppressWarnings("unchecked")
        Map<String, TenantPolicyRegistry.TenantPolicy> overrides =
                (Map<String, TenantPolicyRegistry.TenantPolicy>) listing.get("overrides");
        assertTrue(overrides.containsKey("tenant-a"));
        assertFalse(overrides.containsKey("tenant-b"));
    }

    @Test
    void a_partial_update_only_changes_the_named_field() {
        JwtContext.as("tenant-a", "OPS");
        endpoint.update("tenant-a", 1.0, 3.0, true);
        endpoint.update("tenant-a", null, null, false);
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 3.0, false), registry.effective("tenant-a"));
    }
}
