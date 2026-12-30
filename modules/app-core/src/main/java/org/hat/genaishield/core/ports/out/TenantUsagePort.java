package org.hat.genaishield.core.ports.out;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Counts what a tenant used in the current minute, and says whether one more request fits.
 *
 * <p>Counted in memory, each instance of the service gives the tenant its whole quota again, so
 * the real ceiling is the quota times the number of instances. A shared counter makes the quota
 * one budget for the whole deployment.
 */
public interface TenantUsagePort {

    enum Outcome {OK, RATE_EXCEEDED, BUDGET_EXCEEDED}

    /**
     * Counts one request and its tokens for the tenant in the given minute, unless that would pass
     * a limit. Check and count are one atomic step: two instances can never both take the last slot.
     */
    Outcome tryConsume(String tenantId, long minute, long tokens, int maxRequests, long maxTokens);

    /** Counters of one instance, lost at restart. Bounded: the least recently used tenant goes first. */
    static TenantUsagePort inMemory(int maxTrackedTenants) {
        // Per tenant: [minute, requests, tokens].
        Map<String, long[]> windows = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, long[]> eldest) {
                return size() > maxTrackedTenants;
            }
        };
        return (tenantId, minute, tokens, maxRequests, maxTokens) -> {
            synchronized (windows) {
                long[] window = windows.get(tenantId);
                if (window == null || window[0] != minute) {
                    window = new long[]{minute, 0, 0};
                    windows.put(tenantId, window);
                }
                if (window[1] + 1 > maxRequests) return Outcome.RATE_EXCEEDED;
                if (window[2] + tokens > maxTokens) return Outcome.BUDGET_EXCEEDED;
                window[1] += 1;
                window[2] += tokens;
                return Outcome.OK;
            }
        };
    }
}
