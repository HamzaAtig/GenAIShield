package org.hat.genaishield.api.security;

import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.DispatcherType;
import org.hat.genaishield.api.sentinel.CallerKey;
import org.hat.genaishield.api.sentinel.Honeytokens;
import org.hat.genaishield.api.sentinel.SentinelFilter;
import org.hat.genaishield.api.sentinel.SentinelProperties;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.security.oauth2.resource.OAuth2ResourceServerProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimNames;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.SupplierJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.HeaderWriterFilter;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.Collection;
import java.util.List;
import java.util.Optional;

/**
 * Every request needs a token signed by the configured issuer, except the health probe.
 *
 * <p>The token decoder is declared here, with every check listed in {@link #tokenValidator}, so no
 * check depends on a bean being picked up by auto-configuration: signature and dates, issuer,
 * audience, subject and tenant claim, and the tenant allowlist when one is set.
 */
@Configuration
public class SecurityConfig implements WebMvcConfigurer {

    private static final Logger LOG = LoggerFactory.getLogger(SecurityConfig.class);

    /** The signing keys are read from the issuer at the first request, so the issuer may start later. */
    @Bean
    JwtDecoder jwtDecoder(OAuth2ResourceServerProperties properties,
                          TokenIdentityValidator identity,
                          @Value("${genaishield.tenants.allowed:}") List<String> allowedTenants) {
        String issuer = properties.getJwt().getIssuerUri();
        TenantAllowlistValidator allowlist = new TenantAllowlistValidator(allowedTenants);
        if (allowlist.open()) {
            LOG.warn("No tenant allowlist: every tenant the issuer signs is accepted. "
                    + "Set genaishield.tenants.allowed outside a development machine.");
        }
        OAuth2TokenValidator<Jwt> validator =
                tokenValidator(issuer, properties.getJwt().getAudiences(), identity, allowlist);
        return new SupplierJwtDecoder(() -> {
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withIssuerLocation(issuer).build();
            decoder.setJwtValidator(validator);
            return decoder;
        });
    }

    /** Every check a token must pass. A missing issuer or audience stops the start. */
    static OAuth2TokenValidator<Jwt> tokenValidator(String issuer,
                                                    Collection<String> audiences,
                                                    OAuth2TokenValidator<Jwt> identity,
                                                    OAuth2TokenValidator<Jwt> tenantAllowlist) {
        if (issuer == null || issuer.isBlank()) {
            throw new IllegalStateException("spring.security.oauth2.resourceserver.jwt.issuer-uri is not set");
        }
        if (audiences == null || audiences.isEmpty()) {
            throw new IllegalStateException("spring.security.oauth2.resourceserver.jwt.audiences is not set");
        }
        List<String> expected = List.copyOf(audiences);
        return new DelegatingOAuth2TokenValidator<>(List.of(
                JwtValidators.createDefaultWithIssuer(issuer),
                new JwtClaimValidator<List<String>>(JwtClaimNames.AUD,
                        aud -> aud != null && aud.stream().anyMatch(expected::contains)),
                identity,
                tenantAllowlist));
    }

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http, RateLimitProperties limits, SentinelProperties sentinelProps,
                                    ThreatMonitor monitor, Honeytokens honeytokens, AuditLogPort audit,
                                    MeterRegistry metrics,
                                    org.hat.genaishield.core.ports.out.TenantQuotaRegistry quotaRegistry,
                                    org.hat.genaishield.core.ports.out.TenantUsagePort tenantUsage) throws Exception {
        // Not declared as beans: Spring Boot would also run them outside of this chain.
        SentinelFilter sentinel = new SentinelFilter(sentinelProps, monitor, honeytokens, audit, metrics);
        RateLimitingFilter perAddress = new RateLimitingFilter("rateLimitPerAddress",
                limits.getAddressCapacityPerMinute(), r -> Optional.of(CallerKey.of(r.getRemoteAddr())));
        RateLimitingFilter perAccount = new RateLimitingFilter("rateLimitPerAccount",
                limits.getCapacityPerMinute(), r -> TokenActor.currentAccount());
        TenantQuotaFilter tenantQuota = new TenantQuotaFilter("tenantQuota",
                new TenantQuotaLimiter(quotaRegistry, java.time.Clock.systemUTC(), tenantUsage));

        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(token -> TokenActor.roles(token).stream()
                .<GrantedAuthority>map(r -> new SimpleGrantedAuthority("ROLE_" + r)).toList());

        ApiAuthenticationEntryPoint unauthorized = new ApiAuthenticationEntryPoint();
        return http
                // No cookie carries the identity, so there is nothing for CSRF to abuse.
                .csrf(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .requestCache(AbstractHttpConfigurer::disable)
                .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(a -> a
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers("/actuator/health").permitAll()
                        .requestMatchers("/actuator/**").hasRole("OPS")
                        // Ingestion is a privileged act, not a right of every authenticated caller.
                        .requestMatchers(HttpMethod.POST, "/api/v1/ingest").hasRole("INGEST")
                        .anyRequest().authenticated())
                .oauth2ResourceServer(o -> o
                        .authenticationEntryPoint(unauthorized)
                        .jwt(j -> j.jwtAuthenticationConverter(converter)))
                .exceptionHandling(e -> e
                        .authenticationEntryPoint(unauthorized)
                        .accessDeniedHandler((request, response, ex) -> {
                            response.setStatus(403);
                            response.setContentType("application/json");
                            response.getWriter().write("{\"error\":\"forbidden\"}");
                        }))
                // After the header writer, so that a decoy carries the same headers as a real page.
                .addFilterAfter(sentinel, HeaderWriterFilter.class)
                .addFilterBefore(perAddress, BearerTokenAuthenticationFilter.class)
                .addFilterAfter(sentinel.accountGate(), BearerTokenAuthenticationFilter.class)
                .addFilterAfter(perAccount, BearerTokenAuthenticationFilter.class)
                .addFilterAfter(tenantQuota, BearerTokenAuthenticationFilter.class)
                .build();
    }

    @Override
    public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
        resolvers.add(new ActorContextArgumentResolver());
    }
}
