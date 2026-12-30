package org.hat.genaishield.api.security;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.Refill;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

@Component
@Order(Ordered.HIGHEST_PRECEDENCE + 10)
public class RateLimitingFilter extends OncePerRequestFilter {

    /** Upper bound on memory: beyond it, the caller idle for the longest time is forgotten. */
    static final int MAX_TRACKED_CALLERS = 10_000;

    private final RateLimitProperties props;
    private final Map<String, Bucket> buckets = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
                    return size() > MAX_TRACKED_CALLERS;
                }
            });

    public RateLimitingFilter(RateLimitProperties props) {
        this.props = props;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (!RequestPath.of(request).startsWith("/api/v1/")) {
            filterChain.doFilter(request, response);
            return;
        }

        String tenantId = request.getHeader("X-Tenant-Id");
        if (tenantId == null || tenantId.isBlank()) tenantId = "demo";
        String userId = request.getHeader("X-User-Id");
        if (userId == null || userId.isBlank()) userId = "anonymous";

        String key = tenantId + ":" + userId;
        Bucket bucket = buckets.computeIfAbsent(key, k -> newBucket(props.getCapacityPerMinute()));

        if (bucket.tryConsume(1)) {
            filterChain.doFilter(request, response);
        } else {
            response.setStatus(429);
            response.setContentType("application/json");
            response.getWriter().write("{\"error\":\"rate_limit_exceeded\"}");
        }
    }

    int trackedCallers() {
        return buckets.size();
    }

    private static Bucket newBucket(long capacityPerMinute) {
        long cap = Math.max(1, capacityPerMinute);
        Bandwidth limit = Bandwidth.classic(cap, Refill.intervally(cap, Duration.ofMinutes(1)));
        return Bucket.builder().addLimit(limit).build();
    }
}
