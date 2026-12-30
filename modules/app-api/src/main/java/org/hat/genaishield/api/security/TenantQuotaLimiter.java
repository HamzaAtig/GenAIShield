package org.hat.genaishield.api.security;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.core.ports.out.TenantUsagePort;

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
    private final TenantUsagePort usage;

    /** Counts in this instance only. */
    public TenantQuotaLimiter(TenantQuotaRegistry registry, Clock clock) {
        this(registry, clock, TenantUsagePort.inMemory(MAX_TRACKED_TENANTS));
    }

    /** Counts where the port counts: shared by every instance when it is the database. */
    public TenantQuotaLimiter(TenantQuotaRegistry registry, Clock clock, TenantUsagePort usage) {
        this.registry = registry;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.usage = usage;
    }

    public Result check(String tenantId, long estimatedTokens) {
        long minute = clock.millis() / 60_000L;
        TenantQuotaRegistry.TenantQuota quota = registry.effective(tenantId);
        long tokens = Math.max(0, estimatedTokens);
        return switch (usage.tryConsume(tenantId, minute, tokens, quota.requestsPerMinute(), quota.tokensPerMinute())) {
            case OK -> Result.OK;
            case RATE_EXCEEDED -> Result.RATE_EXCEEDED;
            case BUDGET_EXCEEDED -> Result.BUDGET_EXCEEDED;
        };
    }
}
