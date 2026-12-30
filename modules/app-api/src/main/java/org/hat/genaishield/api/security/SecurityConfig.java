package org.hat.genaishield.api.security;

import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.DispatcherType;
import org.hat.genaishield.api.sentinel.CallerKey;
import org.hat.genaishield.api.sentinel.Honeytokens;
import org.hat.genaishield.api.sentinel.SentinelFilter;
import org.hat.genaishield.api.sentinel.SentinelProperties;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.web.authentication.BearerTokenAuthenticationFilter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.header.HeaderWriterFilter;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;
import java.util.Optional;

/**
 * Every request needs a token signed by the configured issuer, except the health probe.
 * Signature, issuer, audience and dates are checked by Spring Security, tenant by TokenIdentityValidator.
 */
@Configuration
public class SecurityConfig implements WebMvcConfigurer {

    @Bean
    SecurityFilterChain apiSecurity(HttpSecurity http, RateLimitProperties limits, SentinelProperties sentinelProps,
                                    ThreatMonitor monitor, Honeytokens honeytokens, AuditLogPort audit,
                                    MeterRegistry metrics,
                                    org.hat.genaishield.core.ports.out.TenantQuotaRegistry quotaRegistry) throws Exception {
        // Not declared as beans: Spring Boot would also run them outside of this chain.
        SentinelFilter sentinel = new SentinelFilter(sentinelProps, monitor, honeytokens, audit, metrics);
        RateLimitingFilter perAddress = new RateLimitingFilter("rateLimitPerAddress",
                limits.getAddressCapacityPerMinute(), r -> Optional.of(CallerKey.of(r.getRemoteAddr())));
        RateLimitingFilter perAccount = new RateLimitingFilter("rateLimitPerAccount",
                limits.getCapacityPerMinute(), r -> TokenActor.currentAccount());
        TenantQuotaFilter tenantQuota = new TenantQuotaFilter("tenantQuota",
                new TenantQuotaLimiter(quotaRegistry, java.time.Clock.systemUTC()));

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
