package org.hat.genaishield.api.sentinel;

import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.List;

/** Puts a verified token into the security context, so an endpoint can read the caller's tenant. */
final class JwtContext {

    private JwtContext() {
    }

    static void as(String tenant, String... roles) {
        Jwt jwt = Jwt.withTokenValue("token")
                .header("alg", "none")
                .subject("user")
                .claim("tenant_id", tenant)
                .claim("roles", List.of(roles))
                .build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
    }

    static void clear() {
        SecurityContextHolder.clearContext();
    }
}
