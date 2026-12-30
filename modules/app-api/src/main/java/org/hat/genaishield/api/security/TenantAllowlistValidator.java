package org.hat.genaishield.api.security;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Refuses a well-signed token for a tenant this deployment does not serve.
 *
 * <p>Without a list, every tenant the issuer signs is accepted, and the tenant boundary rests on
 * the identity provider alone. With a list, a token for any other tenant is refused here, whatever
 * the identity provider issued.
 */
public final class TenantAllowlistValidator implements OAuth2TokenValidator<Jwt> {

    private final Set<String> allowed;

    public TenantAllowlistValidator(Collection<String> allowedTenants) {
        Set<String> set = new LinkedHashSet<>();
        if (allowedTenants != null) {
            for (String t : allowedTenants) {
                if (t != null && !t.isBlank()) set.add(t.trim());
            }
        }
        this.allowed = Set.copyOf(set);
    }

    public boolean open() {
        return allowed.isEmpty();
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        if (allowed.isEmpty() || allowed.contains(token.getClaimAsString(TokenActor.TENANT_CLAIM))) {
            return OAuth2TokenValidatorResult.success();
        }
        return OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Tenant is not served by this deployment", null));
    }
}
