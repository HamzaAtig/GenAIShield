package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Read and change per-tenant quotas at runtime. Needs the OPS role, like the rest of actuator.
 *
 * <ul>
 *   <li>GET  /actuator/tenantquota          lists the defaults and every override.</li>
 *   <li>POST /actuator/tenantquota/{tenant} sets the request rate or the token budget.</li>
 * </ul>
 */
@Component
@Endpoint(id = "tenantquota")
public class TenantQuotaEndpoint {

    private final TenantQuotaRegistry registry;

    public TenantQuotaEndpoint(TenantQuotaRegistry registry) {
        this.registry = registry;
    }

    @ReadOperation
    public Map<String, Object> list() {
        return Map.of(
                "defaults", registry.defaults(),
                "overrides", registry.overrides()
        );
    }

    /** A null field leaves that setting unchanged, so this is a partial update. */
    @WriteOperation
    public Map<String, Object> update(@Selector String tenantId,
                                      @Nullable Integer requestsPerMinute,
                                      @Nullable Long tokensPerMinute) {
        TenantQuotaRegistry.TenantQuota effective = registry.update(
                tenantId,
                new TenantQuotaRegistry.Patch(requestsPerMinute, tokensPerMinute));
        return Map.of("tenantId", tenantId, "quota", effective);
    }
}
