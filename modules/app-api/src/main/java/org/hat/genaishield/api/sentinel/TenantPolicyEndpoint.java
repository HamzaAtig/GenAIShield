package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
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
 * Read and change per-tenant security settings at runtime. Needs the OPS role, like the rest
 * of actuator, and is bounded to the caller's own tenant: an OPS reads and changes only its tenant.
 *
 * <ul>
 *   <li>GET  /actuator/tenantpolicy          lists the defaults and the caller tenant's override.</li>
 *   <li>POST /actuator/tenantpolicy/{tenant} sets one or more fields, only for the caller's tenant.</li>
 * </ul>
 * The change takes effect on the next request; no restart.
 */
@Component
@Endpoint(id = "tenantpolicy")
public class TenantPolicyEndpoint {

    private final TenantPolicyRegistry registry;

    public TenantPolicyEndpoint(TenantPolicyRegistry registry) {
        this.registry = registry;
    }

    @ReadOperation
    public Map<String, Object> list() {
        Optional<String> tenant = ActuatorTenant.current();
        Map<String, TenantPolicyRegistry.TenantPolicy> scoped = new LinkedHashMap<>();
        tenant.ifPresent(t -> {
            TenantPolicyRegistry.TenantPolicy override = registry.overrides().get(t);
            if (override != null) scoped.put(t, override);
        });
        return Map.of("defaults", registry.defaults(), "overrides", scoped);
    }

    /** A null field leaves that setting unchanged, so this is a partial update. */
    @WriteOperation
    public WebEndpointResponse<Map<String, Object>> update(@Selector String tenantId,
                                                           @Nullable Double moderationWarn,
                                                           @Nullable Double moderationBlock,
                                                           @Nullable Boolean rejectPoisoned) {
        Optional<String> caller = ActuatorTenant.current();
        if (caller.isEmpty() || !caller.get().equals(tenantId)) {
            return ActuatorTenant.denied("an OPS may only change its own tenant");
        }
        TenantPolicyRegistry.TenantPolicy effective;
        try {
            effective = registry.update(tenantId,
                    new TenantPolicyRegistry.Patch(moderationWarn, moderationBlock, rejectPoisoned));
        } catch (IllegalArgumentException e) {
            return ActuatorTenant.rejected(e.getMessage());
        }
        return new WebEndpointResponse<>(Map.of("tenantId", tenantId, "policy", effective));
    }
}
