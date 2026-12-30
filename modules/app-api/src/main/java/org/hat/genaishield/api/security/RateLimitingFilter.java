package org.hat.genaishield.api.security;

import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Duration;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/** Used twice: per address before the token is read, then per verified account. */
public class RateLimitingFilter extends OncePerRequestFilter {

    /** Upper bound on memory: beyond it, the caller idle for the longest time is forgotten. */
    static final int MAX_TRACKED_CALLERS = 10_000;

    private final long capacityPerMinute;
    private final Function<HttpServletRequest, Optional<String>> keyOf;
    private final Map<String, Bucket> buckets = Collections.synchronizedMap(
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Bucket> eldest) {
                    return size() > MAX_TRACKED_CALLERS;
                }
            });

    /** @param name must differ between two instances, or the second one is skipped */
    public RateLimitingFilter(String name, long capacityPerMinute, Function<HttpServletRequest, Optional<String>> keyOf) {
        setBeanName(name);
        this.capacityPerMinute = Math.max(1, capacityPerMinute);
        this.keyOf = keyOf;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request,
                                    HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        Optional<String> key = RequestPath.of(request).startsWith("/api/v1/") ? keyOf.apply(request) : Optional.empty();
        if (key.isEmpty() || buckets.computeIfAbsent(key.get(), k -> newBucket()).tryConsume(1)) {
            filterChain.doFilter(request, response);
            return;
        }
        response.setStatus(429);
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"rate_limit_exceeded\"}");
    }

    int trackedCallers() {
        return buckets.size();
    }

    private Bucket newBucket() {
        return Bucket.builder()
                .addLimit(Bandwidth.builder().capacity(capacityPerMinute)
                        .refillIntervally(capacityPerMinute, Duration.ofMinutes(1)).build())
                .build();
    }
}
