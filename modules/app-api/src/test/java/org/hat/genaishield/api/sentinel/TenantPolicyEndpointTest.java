package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantPolicyRegistry;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

class TenantPolicyEndpointTest {

    private final InMemoryTenantPolicyRegistry registry = new InMemoryTenantPolicyRegistry(2.0, 4.0, false);
    private final TenantPolicyEndpoint endpoint = new TenantPolicyEndpoint(registry);

    @Test
    void an_operator_tightens_a_tenant_at_runtime() {
        Map<String, Object> result = endpoint.update("tenant-a", 1.0, 2.0, true);
        assertEquals("tenant-a", result.get("tenantId"));
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 2.0, true), result.get("policy"));
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 2.0, true), registry.effective("tenant-a"));
    }

    @Test
    void the_listing_shows_defaults_and_overrides() {
        endpoint.update("tenant-a", 1.0, 2.0, true);
        Map<String, Object> listing = endpoint.list();
        assertEquals(registry.defaults(), listing.get("defaults"));
        @SuppressWarnings("unchecked")
        Map<String, TenantPolicyRegistry.TenantPolicy> overrides =
                (Map<String, TenantPolicyRegistry.TenantPolicy>) listing.get("overrides");
        assertTrue(overrides.containsKey("tenant-a"));
    }

    @Test
    void a_partial_update_only_changes_the_named_field() {
        endpoint.update("tenant-a", 1.0, 3.0, true);
        endpoint.update("tenant-a", null, null, false);
        assertEquals(new TenantPolicyRegistry.TenantPolicy(1.0, 3.0, false), registry.effective("tenant-a"));
    }
}
