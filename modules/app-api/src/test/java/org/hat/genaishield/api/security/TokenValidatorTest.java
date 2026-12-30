package org.hat.genaishield.api.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.List;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

/** The decoder's checks are listed in one place, so each one is proven here, not assumed. */
class TokenValidatorTest {

    private static final String ISSUER = "https://issuer.test/realms/x";

    private static OAuth2TokenValidator<Jwt> validator(String... allowedTenants) {
        return SecurityConfig.tokenValidator(ISSUER, List.of("genaishield-api"),
                new TokenIdentityValidator(), new TenantAllowlistValidator(List.of(allowedTenants)));
    }

    private static Jwt token(Consumer<Jwt.Builder> change) {
        Jwt.Builder b = Jwt.withTokenValue("t").header("alg", "RS256")
                .issuer(ISSUER).audience(List.of("genaishield-api")).subject("alice")
                .claim(TokenActor.TENANT_CLAIM, "tenant-a")
                .issuedAt(Instant.now().minusSeconds(10)).expiresAt(Instant.now().plusSeconds(300));
        change.accept(b);
        return b.build();
    }

    @Test
    void a_complete_token_passes() {
        assertFalse(validator().validate(token(b -> { })).hasErrors());
    }

    @Test
    void the_identity_check_is_part_of_the_decoder() {
        assertTrue(validator().validate(token(b -> b.claims(c -> c.remove(TokenActor.TENANT_CLAIM)))).hasErrors());
        assertTrue(validator().validate(token(b -> b.claim(TokenActor.TENANT_CLAIM, "a b; drop"))).hasErrors());
    }

    @Test
    void another_issuer_audience_or_an_expired_token_is_refused() {
        assertTrue(validator().validate(token(b -> b.issuer("https://evil.test"))).hasErrors());
        assertTrue(validator().validate(token(b -> b.audience(List.of("other-api")))).hasErrors());
        assertTrue(validator().validate(token(b -> b.claims(c -> c.remove("aud")))).hasErrors());
        assertTrue(validator().validate(token(b -> b
                .issuedAt(Instant.now().minusSeconds(900)).expiresAt(Instant.now().minusSeconds(600)))).hasErrors());
    }

    @Test
    void a_tenant_outside_the_allowlist_is_refused() {
        OAuth2TokenValidator<Jwt> restricted = validator("tenant-a", "tenant-b");
        assertFalse(restricted.validate(token(b -> { })).hasErrors());
        assertTrue(restricted.validate(token(b -> b.claim(TokenActor.TENANT_CLAIM, "tenant-z"))).hasErrors());
    }

    @Test
    void a_missing_issuer_or_audience_stops_the_start() {
        var identity = new TokenIdentityValidator();
        var open = new TenantAllowlistValidator(List.of());
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.tokenValidator(" ", List.of("a"), identity, open));
        assertThrows(IllegalStateException.class,
                () -> SecurityConfig.tokenValidator(ISSUER, List.of(), identity, open));
    }
}
