package org.hat.genaishield.api.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;

import static org.junit.jupiter.api.Assertions.assertEquals;

class RateLimitingFilterTest {

    @Test
    void blocks_after_capacity_exceeded() throws ServletException, IOException {
        RateLimitingFilter filter = filter(1);

        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/chat");
        MockHttpServletResponse res1 = new MockHttpServletResponse();
        MockHttpServletResponse res2 = new MockHttpServletResponse();

        FilterChain chain = (request, response) -> ((HttpServletResponse) response).setStatus(200);

        filter.doFilter(req, res1, chain);
        assertEquals(200, res1.getStatus());

        filter.doFilter(req, res2, chain);
        assertEquals(429, res2.getStatus());
    }

    @Test
    void memory_stays_bounded_with_many_callers() throws ServletException, IOException {
        RateLimitingFilter filter = filter(60);
        for (int i = 0; i < RateLimitingFilter.MAX_TRACKED_CALLERS + 500; i++) {
            MockHttpServletRequest req = new MockHttpServletRequest("POST", "/api/v1/chat");
            req.setRemoteAddr("caller-" + i);
            filter.doFilter(req, new MockHttpServletResponse(), (request, response) -> { });
        }
        assertEquals(RateLimitingFilter.MAX_TRACKED_CALLERS, filter.trackedCallers());
    }

    private static RateLimitingFilter filter(long capacity) {
        return new RateLimitingFilter("test", capacity, r -> java.util.Optional.of(r.getRemoteAddr()));
    }
}
