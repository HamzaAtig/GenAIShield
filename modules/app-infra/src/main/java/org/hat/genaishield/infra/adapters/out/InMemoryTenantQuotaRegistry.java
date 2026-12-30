package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/** In-memory tenant quota store. Defaults from configuration, overrides set through the admin endpoint. */
@Component
public class InMemoryTenantQuotaRegistry implements TenantQuotaRegistry {

    private final TenantQuota defaults;
    private final ConcurrentHashMap<String, TenantQuota> overrides = new ConcurrentHashMap<>();

    public InMemoryTenantQuotaRegistry(
            @Value("${genaishield.quota.requests-per-minute:120}") int requestsPerMinute,
            @Value("${genaishield.quota.tokens-per-minute:100000}") long tokensPerMinute) {
        this.defaults = sane(new TenantQuota(requestsPerMinute, tokensPerMinute));
    }

    @Override
    public TenantQuota defaults() {
        return defaults;
    }

    @Override
    public TenantQuota effective(String tenantId) {
        return tenantId == null ? defaults : overrides.getOrDefault(tenantId, defaults);
    }

    @Override
    public TenantQuota update(String tenantId, Patch patch) {
        Objects.requireNonNull(tenantId, "tenantId");
        Objects.requireNonNull(patch, "patch");
        return overrides.compute(tenantId, (k, current) -> {
            TenantQuota base = current != null ? current : defaults;
            int requests = patch.requestsPerMinute() != null ? patch.requestsPerMinute() : base.requestsPerMinute();
            long tokens = patch.tokensPerMinute() != null ? patch.tokensPerMinute() : base.tokensPerMinute();
            return sane(new TenantQuota(requests, tokens));
        });
    }

    @Override
    public Map<String, TenantQuota> overrides() {
        return Map.copyOf(overrides);
    }

    /** Keep quotas positive, so a misconfigured zero can never lock a tenant out entirely. */
    private static TenantQuota sane(TenantQuota q) {
        int requests = q.requestsPerMinute() > 0 ? q.requestsPerMinute() : 120;
        long tokens = q.tokensPerMinute() > 0 ? q.tokensPerMinute() : 100_000;
        return new TenantQuota(requests, tokens);
    }
}
