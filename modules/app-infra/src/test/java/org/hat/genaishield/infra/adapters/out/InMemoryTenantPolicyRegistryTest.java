package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry.Patch;
import org.hat.genaishield.core.ports.out.TenantPolicyRegistry.TenantPolicy;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class InMemoryTenantPolicyRegistryTest {

    private final InMemoryTenantPolicyRegistry registry = new InMemoryTenantPolicyRegistry(2.0, 4.0, false);

    @Test
    void a_tenant_without_override_runs_on_the_defaults() {
        assertEquals(new TenantPolicy(2.0, 4.0, false), registry.effective("tenant-a"));
        assertEquals(registry.defaults(), registry.effective("tenant-a"));
    }

    @Test
    void an_override_takes_effect_and_is_listed() {
        TenantPolicy effective = registry.update("tenant-a", new Patch(1.0, 2.0, true));
        assertEquals(new TenantPolicy(1.0, 2.0, true), effective);
        assertEquals(effective, registry.effective("tenant-a"));
        assertEquals(1, registry.overrides().size());
        assertEquals(registry.defaults(), registry.effective("tenant-b"));
    }

    @Test
    void a_partial_patch_keeps_the_other_fields() {
        registry.update("tenant-a", new Patch(1.0, 3.0, true));
        TenantPolicy after = registry.update("tenant-a", new Patch(null, null, false));
        assertEquals(new TenantPolicy(1.0, 3.0, false), after);
    }

    @Test
    void a_misconfigured_threshold_can_never_disable_blocking() {
        // warn above block gets clamped down to block.
        TenantPolicy clamped = registry.update("tenant-a", new Patch(9.0, 3.0, false));
        assertEquals(3.0, clamped.moderationWarn());
        assertEquals(3.0, clamped.moderationBlock());
    }

    @Test
    void a_non_positive_threshold_is_refused_not_replaced() {
        assertThrows(IllegalArgumentException.class, () -> registry.update("tenant-b", new Patch(-1.0, 0.0, false)));
        assertEquals(registry.defaults(), registry.effective("tenant-b"));
        assertThrows(IllegalStateException.class, () -> new InMemoryTenantPolicyRegistry(0.0, 4.0, false));
    }

    @Test
    void overrides_are_an_immutable_snapshot() {
        registry.update("tenant-a", new Patch(1.0, 2.0, false));
        assertThrows(UnsupportedOperationException.class, () -> registry.overrides().clear());
    }
}
