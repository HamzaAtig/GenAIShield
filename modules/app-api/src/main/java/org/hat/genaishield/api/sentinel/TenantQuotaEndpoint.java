package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Read and change per-tenant quotas at runtime. Needs the OPS role, like the rest of actuator, and
 * is bounded to the caller's own tenant: an OPS reads and changes only its tenant.
 *
 * <ul>
 *   <li>GET  /actuator/tenantquota          lists the defaults and the caller tenant's override.</li>
 *   <li>POST /actuator/tenantquota/{tenant} sets the request rate or token budget, only for the caller's tenant.
 *       Zero cuts the tenant off. A negative value is refused with 400.</li>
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
        Optional<String> tenant = ActuatorTenant.current();
        Map<String, TenantQuotaRegistry.TenantQuota> scoped = new LinkedHashMap<>();
        tenant.ifPresent(t -> {
            TenantQuotaRegistry.TenantQuota override = registry.overrides().get(t);
            if (override != null) scoped.put(t, override);
        });
        return Map.of("defaults", registry.defaults(), "overrides", scoped);
    }

    /** A null field leaves that setting unchanged, so this is a partial update. */
    @WriteOperation
    public WebEndpointResponse<Map<String, Object>> update(@Selector String tenantId,
                                                           @Nullable Integer requestsPerMinute,
                                                           @Nullable Long tokensPerMinute) {
        Optional<String> caller = ActuatorTenant.current();
        if (caller.isEmpty() || !caller.get().equals(tenantId)) {
            return ActuatorTenant.denied("an OPS may only change its own tenant");
        }
        TenantQuotaRegistry.TenantQuota effective;
        try {
            effective = registry.update(tenantId, new TenantQuotaRegistry.Patch(requestsPerMinute, tokensPerMinute));
        } catch (IllegalArgumentException e) {
            return ActuatorTenant.rejected(e.getMessage());
        }
        return new WebEndpointResponse<>(Map.of("tenantId", tenantId, "quota", effective));
    }
}
