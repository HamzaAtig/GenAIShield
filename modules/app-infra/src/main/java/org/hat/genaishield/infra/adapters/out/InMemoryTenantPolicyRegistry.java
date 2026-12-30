package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.springframework.beans.factory.annotation.Value;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory tenant policy store. Defaults come from configuration; overrides live in a
 * concurrent map and are set through the admin endpoint. A later version could persist them,
 * which is why this sits behind a port.
 */
public class InMemoryTenantPolicyRegistry implements TenantPolicyRegistry {

    private final TenantPolicy defaults;
    private final ConcurrentHashMap<String, TenantPolicy> overrides = new ConcurrentHashMap<>();

    public InMemoryTenantPolicyRegistry(
            @Value("${genaishield.policy.moderation-warn:2.0}") double moderationWarn,
            @Value("${genaishield.policy.moderation-block:4.0}") double moderationBlock,
            @Value("${genaishield.ingest.reject-poisoned:true}") boolean rejectPoisoned) {
        this.defaults = checkedDefaults(moderationWarn, moderationBlock, rejectPoisoned);
    }

    /** The defaults of the configuration, or no start: a non-positive threshold is never guessed. */
    public static TenantPolicy checkedDefaults(double moderationWarn, double moderationBlock, boolean rejectPoisoned) {
        if (moderationWarn <= 0 || moderationBlock <= 0) {
            throw new IllegalStateException(
                    "genaishield.policy.moderation-warn and moderation-block must be positive, got "
                            + moderationWarn + " and " + moderationBlock);
        }
        return clamp(new TenantPolicy(moderationWarn, moderationBlock, rejectPoisoned));
    }

    /** The policy after a partial change. The same rules apply wherever the overrides are kept. */
    public static TenantPolicy patched(TenantPolicy base, Patch patch) {
        double warn = patch.moderationWarn() != null ? patch.moderationWarn() : base.moderationWarn();
        double block = patch.moderationBlock() != null ? patch.moderationBlock() : base.moderationBlock();
        boolean reject = patch.rejectPoisonedDocuments() != null
                ? patch.rejectPoisonedDocuments() : base.rejectPoisonedDocuments();
        if (warn <= 0 || block <= 0) {
            throw new IllegalArgumentException("A moderation threshold must be positive.");
        }
        return clamp(new TenantPolicy(warn, block, reject));
    }

    @Override
    public TenantPolicy defaults() {
        return defaults;
    }

    @Override
    public TenantPolicy effective(String tenantId) {
        return tenantId == null ? defaults : overrides.getOrDefault(tenantId, defaults);
    }

    @Override
    public TenantPolicy update(String tenantId, Patch patch) {
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(patch, "patch");
        return overrides.compute(tenantId, (k, current) -> patched(current != null ? current : defaults, patch));
    }

    @Override
    public Map<String, TenantPolicy> overrides() {
        return Map.copyOf(overrides);
    }

    /** Keep warn at or below block, so a misconfigured pair can never disable blocking. */
    private static TenantPolicy clamp(TenantPolicy p) {
        double warn = Math.min(p.moderationWarn(), p.moderationBlock());
        return new TenantPolicy(warn, p.moderationBlock(), p.rejectPoisonedDocuments());
    }
}
