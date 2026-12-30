package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory tenant quota store. Defaults from configuration, overrides set through the admin endpoint.
 *
 * <p>An override of zero is applied as written: it cuts the tenant off. A negative value is refused.
 * Nothing is silently replaced by a default.
 */
@Component
public class InMemoryTenantQuotaRegistry implements TenantQuotaRegistry {

    private final TenantQuota defaults;
    private final ConcurrentHashMap<String, TenantQuota> overrides = new ConcurrentHashMap<>();

    public InMemoryTenantQuotaRegistry(
            @Value("${genaishield.quota.requests-per-minute:120}") int requestsPerMinute,
            @Value("${genaishield.quota.tokens-per-minute:100000}") long tokensPerMinute) {
        // A default of zero would cut every tenant off: refuse to start rather than guess a value.
        if (requestsPerMinute <= 0 || tokensPerMinute <= 0) {
            throw new IllegalStateException(
                    "genaishield.quota.requests-per-minute and tokens-per-minute must be positive, got "
                            + requestsPerMinute + " and " + tokensPerMinute);
        }
        this.defaults = new TenantQuota(requestsPerMinute, tokensPerMinute);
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
            if (requests < 0 || tokens < 0) {
                throw new IllegalArgumentException("A quota cannot be negative. Zero cuts the tenant off.");
            }
            return new TenantQuota(requests, tokens);
        });
    }

    @Override
    public Map<String, TenantQuota> overrides() {
        return Map.copyOf(overrides);
    }
}
