package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory tenant policy store. Defaults come from configuration; overrides live in a
 * concurrent map and are set through the admin endpoint. A later version could persist them,
 * which is why this sits behind a port.
 */
@Component
public class InMemoryTenantPolicyRegistry implements TenantPolicyRegistry {

    private final TenantPolicy defaults;
    private final ConcurrentHashMap<String, TenantPolicy> overrides = new ConcurrentHashMap<>();

    public InMemoryTenantPolicyRegistry(
            @Value("${genaishield.policy.moderation-warn:2.0}") double moderationWarn,
            @Value("${genaishield.policy.moderation-block:4.0}") double moderationBlock,
            @Value("${genaishield.ingest.reject-poisoned:false}") boolean rejectPoisoned) {
        this.defaults = sane(new TenantPolicy(moderationWarn, moderationBlock, rejectPoisoned));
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
        return overrides.compute(tenantId, (k, current) -> {
            TenantPolicy base = current != null ? current : defaults;
            double warn = patch.moderationWarn() != null ? patch.moderationWarn() : base.moderationWarn();
            double block = patch.moderationBlock() != null ? patch.moderationBlock() : base.moderationBlock();
            boolean reject = patch.rejectPoisonedDocuments() != null
                    ? patch.rejectPoisonedDocuments() : base.rejectPoisonedDocuments();
            return sane(new TenantPolicy(warn, block, reject));
        });
    }

    @Override
    public Map<String, TenantPolicy> overrides() {
        return Map.copyOf(overrides);
    }

    /** Keep thresholds positive and keep warn at or below block, so a misconfigured value can never disable blocking. */
    private static TenantPolicy sane(TenantPolicy p) {
        double warn = p.moderationWarn() > 0 ? p.moderationWarn() : 2.0;
        double block = p.moderationBlock() > 0 ? p.moderationBlock() : 4.0;
        if (warn > block) {
            warn = block;
        }
        return new TenantPolicy(warn, block, p.rejectPoisonedDocuments());
    }
}
