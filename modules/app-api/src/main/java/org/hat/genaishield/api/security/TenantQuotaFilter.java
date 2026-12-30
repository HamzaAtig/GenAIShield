package org.hat.genaishield.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Optional;

/**
 * Enforces per-tenant quotas on the API. Runs after authentication, so the tenant is known. The
 * request token cost is estimated from the declared content length (about four bytes per token),
 * which gates oversized prompts without reading the body. Over quota returns 429.
 */
public class TenantQuotaFilter extends OncePerRequestFilter {

    private static final int BYTES_PER_TOKEN = 4;

    private final TenantQuotaLimiter limiter;

    public TenantQuotaFilter(String name, TenantQuotaLimiter limiter) {
        setBeanName(name);
        this.limiter = limiter;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (!RequestPath.of(request).startsWith("/api/v1/")) {
            filterChain.doFilter(request, response);
            return;
        }
        Optional<String> tenant = TokenActor.currentTenant();
        if (tenant.isEmpty()) {
            // No verified tenant: the auth layer decides, not the quota.
            filterChain.doFilter(request, response);
            return;
        }

        long estimatedTokens = Math.max(1, Math.max(0, request.getContentLengthLong()) / BYTES_PER_TOKEN);
        TenantQuotaLimiter.Result result = limiter.check(tenant.get(), estimatedTokens);
        if (result == TenantQuotaLimiter.Result.OK) {
            filterChain.doFilter(request, response);
            return;
        }

        String reason = result == TenantQuotaLimiter.Result.RATE_EXCEEDED
                ? "tenant_rate_limit_exceeded" : "tenant_token_budget_exceeded";
        response.setStatus(429);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"" + reason + "\"}");
    }
}
