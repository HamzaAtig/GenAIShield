package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.ports.out.TenantUsagePort;

/**
 * Keeps the tenant quota in force when the database does not answer: the instance counts alone,
 * in memory. The ceiling is then the quota for each instance, not open.
 */
public final class FallbackTenantUsage implements TenantUsagePort {

    private final TenantUsagePort shared;
    private final TenantUsagePort local;
    private final Outage outage = new Outage("the tenant quota is counted by this instance alone, the database did not answer");

    public FallbackTenantUsage(TenantUsagePort shared, int maxTrackedTenants) {
        this.shared = shared;
        this.local = TenantUsagePort.inMemory(maxTrackedTenants);
    }

    @Override
    public Outcome tryConsume(String tenantId, long minute, long tokens, int maxRequests, long maxTokens) {
        try {
            return shared.tryConsume(tenantId, minute, tokens, maxRequests, maxTokens);
        } catch (RuntimeException e) {
            outage.report(e);
            return local.tryConsume(tenantId, minute, tokens, maxRequests, maxTokens);
        }
    }

    /** Calls the database refused since the start. Zero in normal operation. */
    public long failures() {
        return outage.count();
    }
}
