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
    void a_zero_quota_is_applied_as_written_and_cuts_the_tenant_off() {
        TenantQuota cut = registry.update("tenant-a", new Patch(0, 0L));
        assertEquals(new TenantQuota(0, 0), cut);
        assertEquals(new TenantQuota(0, 0), registry.effective("tenant-a"));
    }

    @Test
    void a_negative_quota_is_refused_not_replaced() {
        assertThrows(IllegalArgumentException.class, () -> registry.update("tenant-a", new Patch(-1, null)));
        assertEquals(registry.defaults(), registry.effective("tenant-a"));
    }

    @Test
    void a_non_positive_default_stops_the_start() {
        assertThrows(IllegalStateException.class, () -> new InMemoryTenantQuotaRegistry(0, 100_000));
        assertThrows(IllegalStateException.class, () -> new InMemoryTenantQuotaRegistry(120, -5));
    }

    @Test
    void overrides_are_an_immutable_snapshot() {
        registry.update("tenant-a", new Patch(10, 5_000L));
        assertThrows(UnsupportedOperationException.class, () -> registry.overrides().clear());
    }
}
