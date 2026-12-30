package org.hat.genaishield.api.security;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;

import java.time.Clock;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Enforces a tenant's quota over a fixed one-minute window: a request count and an approximate
 * token budget. It reads the current limits from the registry on every check, so a quota changed
 * at runtime takes effect at the next request. The token budget is estimated from request size,
 * since the real token count is only known after generation; it is a cost guard, not an exact meter.
 */
public final class TenantQuotaLimiter {

    public enum Result {OK, RATE_EXCEEDED, BUDGET_EXCEEDED}

    static final int MAX_TRACKED_TENANTS = 10_000;

    private final TenantQuotaRegistry registry;
    private final Clock clock;
    // Per tenant: [windowMinute, requests, tokens].
    private final Map<String, long[]> windows = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, long[]> eldest) {
                    return size() > MAX_TRACKED_TENANTS;
                }
            });

    public TenantQuotaLimiter(TenantQuotaRegistry registry, Clock clock) {
        this.registry = registry;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    public synchronized Result check(String tenantId, long estimatedTokens) {
        long minute = clock.millis() / 60_000L;
        long[] window = windows.get(tenantId);
        if (window == null || window[0] != minute) {
            window = new long[]{minute, 0, 0};
            windows.put(tenantId, window);
        }
        TenantQuotaRegistry.TenantQuota quota = registry.effective(tenantId);
        long tokens = Math.max(0, estimatedTokens);
        if (window[1] + 1 > quota.requestsPerMinute()) {
            return Result.RATE_EXCEEDED;
        }
        if (window[2] + tokens > quota.tokensPerMinute()) {
            return Result.BUDGET_EXCEEDED;
        }
        window[1] += 1;
        window[2] += tokens;
        return Result.OK;
    }
}
