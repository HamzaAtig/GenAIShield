package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry.Patch;
import org.hat.genaishield.core.ports.out.TenantQuotaRegistry.TenantQuota;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class InMemoryTenantQuotaRegistryTest {

    private final InMemoryTenantQuotaRegistry registry = new InMemoryTenantQuotaRegistry(120, 100_000);

    @Test
    void a_tenant_without_override_runs_on_the_defaults() {
        assertEquals(new TenantQuota(120, 100_000), registry.effective("tenant-a"));
        assertEquals(registry.defaults(), registry.effective("tenant-a"));
    }

    @Test
    void an_override_takes_effect_and_is_listed() {
        TenantQuota effective = registry.update("tenant-a", new Patch(10, 5_000L));
        assertEquals(new TenantQuota(10, 5_000), effective);
        assertEquals(effective, registry.effective("tenant-a"));
        assertEquals(1, registry.overrides().size());
        assertEquals(registry.defaults(), registry.effective("tenant-b"));
    }

    @Test
    void a_partial_patch_keeps_the_other_field() {
        registry.update("tenant-a", new Patch(10, 5_000L));
        TenantQuota after = registry.update("tenant-a", new Patch(null, 9_000L));
        assertEquals(new TenantQuota(10, 9_000), after);
    }

    @Test
    void a_zero_quota_falls_back_so_a_tenant_is_never_locked_out() {
        TenantQuota fallback = registry.update("tenant-a", new Patch(0, 0L));
        assertEquals(120, fallback.requestsPerMinute());
        assertEquals(100_000, fallback.tokensPerMinute());
    }

    @Test
    void overrides_are_an_immutable_snapshot() {
        registry.update("tenant-a", new Patch(10, 5_000L));
        assertThrows(UnsupportedOperationException.class, () -> registry.overrides().clear());
    }
}
