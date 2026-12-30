package org.hat.genaishield.core.ports.out;

import java.util.Map;

/**
 * Per-tenant resource quotas, read at request time and changeable at runtime.
 *
 * <p>The global rate limiter caps every caller the same way. This registry lets a tenant run with
 * its own ceiling: a request rate and an approximate token budget per minute. A busy tenant can be
 * raised, a runaway one lowered, without a restart. A tenant with no override runs on the defaults.
 */
public interface TenantQuotaRegistry {

    /** Effective quota for a tenant, per one-minute window. */
    record TenantQuota(int requestsPerMinute, long tokensPerMinute) {
    }

    /** A partial change: a null field leaves that setting unchanged. */
    record Patch(Integer requestsPerMinute, Long tokensPerMinute) {
    }

    TenantQuota defaults();

    TenantQuota effective(String tenantId);

    TenantQuota update(String tenantId, Patch patch);

    Map<String, TenantQuota> overrides();
}
