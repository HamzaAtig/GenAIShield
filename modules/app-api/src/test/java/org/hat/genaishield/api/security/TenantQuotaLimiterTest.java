package org.hat.genaishield.api.security;

import org.hat.genaishield.core.ports.out.TenantQuotaRegistry;
import org.hat.genaishield.infra.adapters.out.InMemoryTenantQuotaRegistry;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;

import static org.hat.genaishield.api.security.TenantQuotaLimiter.Result.*;
import static org.junit.jupiter.api.Assertions.*;

class TenantQuotaLimiterTest {

    private static TenantQuotaRegistry fixed(int requests, long tokens) {
        return new TenantQuotaRegistry() {
            @Override
            public TenantQuota defaults() {
                return new TenantQuota(requests, tokens);
            }

            @Override
            public TenantQuota effective(String tenantId) {
                return defaults();
            }

            @Override
            public TenantQuota update(String tenantId, Patch patch) {
                return defaults();
            }

            @Override
            public Map<String, TenantQuota> overrides() {
                return Map.of();
            }
        };
    }

    @Test
    void allows_up_to_the_request_rate_then_rejects() {
        var limiter = new TenantQuotaLimiter(fixed(3, 1_000_000), Clock.systemUTC());
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(RATE_EXCEEDED, limiter.check("t1", 1));
    }

    @Test
    void enforces_the_token_budget() {
        var limiter = new TenantQuotaLimiter(fixed(100, 100), Clock.systemUTC());
        assertEquals(OK, limiter.check("t1", 60));
        assertEquals(OK, limiter.check("t1", 40));
        assertEquals(BUDGET_EXCEEDED, limiter.check("t1", 1));
    }

    @Test
    void tenants_are_counted_independently() {
        var limiter = new TenantQuotaLimiter(fixed(1, 1_000_000), Clock.systemUTC());
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(OK, limiter.check("t2", 1));
        assertEquals(RATE_EXCEEDED, limiter.check("t1", 1));
    }

    @Test
    void the_window_resets_after_a_minute() {
        MutableClock clock = new MutableClock(60_000L);
        var limiter = new TenantQuotaLimiter(fixed(1, 1_000_000), clock);
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(RATE_EXCEEDED, limiter.check("t1", 1));
        clock.advanceMillis(60_000L);
        assertEquals(OK, limiter.check("t1", 1));
    }

    @Test
    void a_runtime_quota_change_takes_effect_at_the_next_request() {
        var registry = new InMemoryTenantQuotaRegistry(1, 1_000_000);
        var limiter = new TenantQuotaLimiter(registry, Clock.systemUTC());
        assertEquals(OK, limiter.check("t1", 1));
        assertEquals(RATE_EXCEEDED, limiter.check("t1", 1));
        registry.update("t1", new TenantQuotaRegistry.Patch(5, null));
        assertEquals(OK, limiter.check("t1", 1));
    }

    @Test
    void a_zero_quota_refuses_every_request_of_that_tenant_only() {
        var registry = new InMemoryTenantQuotaRegistry(5, 1_000_000);
        var limiter = new TenantQuotaLimiter(registry, Clock.systemUTC());
        registry.update("cut", new TenantQuotaRegistry.Patch(0, null));
        assertEquals(RATE_EXCEEDED, limiter.check("cut", 1));
        assertEquals(OK, limiter.check("other", 1));
    }

    static final class MutableClock extends Clock {
        private long millis;

        MutableClock(long millis) {
            this.millis = millis;
        }

        void advanceMillis(long delta) {
            millis += delta;
        }

        @Override
        public long millis() {
            return millis;
        }

        @Override
        public Instant instant() {
            return Instant.ofEpochMilli(millis);
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }
}
