package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.TenantPolicyRegistry;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.util.Map;

/**
 * Read and change per-tenant security settings at runtime. Needs the OPS role, like the rest
 * of actuator: a tenant's thresholds are operational data and a lever an attacker would want.
 *
 * <ul>
 *   <li>GET  /actuator/tenantpolicy          lists the defaults and every override.</li>
 *   <li>POST /actuator/tenantpolicy/{tenant} sets one or more fields for that tenant.</li>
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
        return Map.of(
                "defaults", registry.defaults(),
                "overrides", registry.overrides()
        );
    }

    /** A null field leaves that setting unchanged, so this is a partial update. */
    @WriteOperation
    public Map<String, Object> update(@Selector String tenantId,
                                      @Nullable Double moderationWarn,
                                      @Nullable Double moderationBlock,
                                      @Nullable Boolean rejectPoisoned) {
        TenantPolicyRegistry.TenantPolicy effective = registry.update(
                tenantId,
                new TenantPolicyRegistry.Patch(moderationWarn, moderationBlock, rejectPoisoned));
        return Map.of("tenantId", tenantId, "policy", effective);
    }
}
