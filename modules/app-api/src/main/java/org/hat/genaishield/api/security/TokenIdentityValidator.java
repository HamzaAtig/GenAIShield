package org.hat.genaishield.api.security;

import org.hat.genaishield.core.domain.SafeIdentifier;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

/** Refuses a token that is well signed but does not say who acts, and for which tenant. */
@Component
public class TokenIdentityValidator implements OAuth2TokenValidator<Jwt> {

    @Override
    public OAuth2TokenValidatorResult validate(Jwt token) {
        if (token.getSubject() == null || token.getSubject().isBlank()) return refuse("sub");
        if (token.getExpiresAt() == null) return refuse("exp");
        if (!(token.getClaims().get(TokenActor.TENANT_CLAIM) instanceof String tenant) || !SafeIdentifier.isSafe(tenant)) {
            return refuse(TokenActor.TENANT_CLAIM);
        }
        return OAuth2TokenValidatorResult.success();
    }

    private static OAuth2TokenValidatorResult refuse(String claim) {
        return OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Missing or invalid claim: " + claim, null));
    }
}
