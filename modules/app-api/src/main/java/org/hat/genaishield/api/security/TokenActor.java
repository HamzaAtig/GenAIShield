package org.hat.genaishield.api.security;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.domain.SafeIdentifier;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Optional;
import java.util.Set;

/** Identity taken from the verified token, and from nothing else. */
public final class TokenActor {

    public static final String TENANT_CLAIM = "tenant_id";
    public static final String ROLES_CLAIM = "roles";

    private TokenActor() {
    }

    public static ActorContext from(Jwt token) {
        return new ActorContext(new Identity(token.getSubject(), token.getClaimAsString(TENANT_CLAIM)), roles(token));
    }

    /** A role with an unexpected form is ignored: the caller gets fewer rights, never more. */
    public static Set<String> roles(Jwt token) {
        Set<String> roles = new LinkedHashSet<>();
        if (token.getClaims().get(ROLES_CLAIM) instanceof Collection<?> values) {
            for (Object v : values) {
                if (v instanceof String role && SafeIdentifier.isSafe(role)) roles.add(role);
            }
        }
        return roles;
    }

    /** Stable key of the authenticated account, empty when the request carries no valid token. */
    public static Optional<String> currentAccount() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a instanceof JwtAuthenticationToken t
                ? Optional.of("account:" + t.getToken().getClaimAsString(TENANT_CLAIM) + "/" + t.getToken().getSubject())
                : Optional.empty();
    }

    /** Tenant of the authenticated caller, empty when the request carries no valid token. */
    public static Optional<String> currentTenant() {
        Authentication a = SecurityContextHolder.getContext().getAuthentication();
        return a instanceof JwtAuthenticationToken t
                ? Optional.ofNullable(t.getToken().getClaimAsString(TENANT_CLAIM))
                : Optional.empty();
    }
}
