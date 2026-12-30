package org.hat.genaishield.core.ports.out;

import java.util.Map;

/**
 * Per-tenant security settings, read at request time and changeable at runtime.
 *
 * <p>Thresholds and toggles used to be global and fixed at startup. This registry lets each
 * tenant run tighter or looser than the default without a restart: a tenant under attack can
 * be tightened in place, a noisy tenant loosened, and the change takes effect on the next
 * request. A tenant with no override runs on the defaults.
 */
public interface TenantPolicyRegistry {

    /** Effective settings for a tenant. */
    record TenantPolicy(double moderationWarn, double moderationBlock, boolean rejectPoisonedDocuments) {
    }

    /** A partial change: a null field leaves that setting unchanged. */
    record Patch(Double moderationWarn, Double moderationBlock, Boolean rejectPoisonedDocuments) {
    }

    /** The baseline applied to any tenant without an override. */
    TenantPolicy defaults();

    /** Effective policy for a tenant: its override, or the defaults when it has none. */
    TenantPolicy effective(String tenantId);

    /** Apply a partial override for a tenant and return the new effective policy. Takes effect at once. */
    TenantPolicy update(String tenantId, Patch patch);

    /** The per-tenant overrides currently in force, for inspection. */
    Map<String, TenantPolicy> overrides();
}
