package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.api.security.TokenActor;
import org.springframework.boot.actuate.endpoint.web.WebEndpointResponse;

import java.util.Map;
import java.util.Optional;

/**
 * Bounds an actuator operation to the tenant of the OPS caller. Audit, policy and quota are
 * per-tenant data; the actuator role check alone does not bound them, so an OPS of one tenant
 * could otherwise read or change another tenant. An OPS acts only on its own tenant.
 */
final class ActuatorTenant {

    static final int FORBIDDEN = 403;
    static final int BAD_REQUEST = 400;

    private ActuatorTenant() {
    }

    /** Tenant of the authenticated OPS caller, empty when the request carries no valid token. */
    static Optional<String> current() {
        return TokenActor.currentTenant();
    }

    static WebEndpointResponse<Map<String, Object>> denied(String reason) {
        return new WebEndpointResponse<>(Map.of("error", reason), FORBIDDEN);
    }

    /** A value the registry refuses is reported to the operator, never replaced by a default. */
    static WebEndpointResponse<Map<String, Object>> rejected(String reason) {
        return new WebEndpointResponse<>(Map.of("error", reason), BAD_REQUEST);
    }
}
