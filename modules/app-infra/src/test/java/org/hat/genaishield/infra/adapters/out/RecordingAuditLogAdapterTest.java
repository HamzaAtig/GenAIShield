package org.hat.genaishield.infra.adapters.out;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.AuditQueryPort;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class RecordingAuditLogAdapterTest {

    private static ActorContext actor(String tenant, String user) {
        return new ActorContext(new Identity(user, tenant), Set.of("USER"));
    }

    @Test
    void records_events_newest_first() {
        var a = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        a.logEvent(actor("t1", "u1"), "chat.policy", Map.of("n", 1));
        a.logEvent(actor("t1", "u1"), "chat.response", Map.of("n", 2));
        var all = a.recent(new AuditQueryPort.Query(null, null, null, 10));
        assertEquals(2, all.size());
        assertEquals("chat.response", all.get(0).eventType());
        assertEquals("chat.policy", all.get(1).eventType());
    }

    @Test
    void filters_by_tenant_and_event_type() {
        var a = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        a.logEvent(actor("t1", "u1"), "chat.policy", Map.of());
        a.logEvent(actor("t2", "u2"), "chat.policy", Map.of());
        a.logEvent(actor("t1", "u1"), "ingest.completed", Map.of());
        assertEquals(2, a.recent(new AuditQueryPort.Query("t1", null, null, 10)).size());
        assertEquals(1, a.recent(new AuditQueryPort.Query("t1", "chat.policy", null, 10)).size());
        assertEquals(2, a.recent(new AuditQueryPort.Query(null, "chat.policy", null, 10)).size());
    }

    @Test
    void the_ring_evicts_the_oldest_beyond_capacity() {
        var a = new RecordingAuditLogAdapter(3, Clock.systemUTC());
        for (int i = 0; i < 5; i++) {
            a.logEvent(actor("t1", "u1"), "e" + i, Map.of());
        }
        var all = a.recent(new AuditQueryPort.Query(null, null, null, 10));
        assertEquals(3, all.size());
        assertEquals("e4", all.get(0).eventType());
        assertEquals("e2", all.get(2).eventType());
    }

    @Test
    void since_keeps_only_events_at_or_after_the_boundary() {
        MutableClock clock = new MutableClock(Instant.parse("2026-01-01T00:00:00Z"));
        var a = new RecordingAuditLogAdapter(100, clock);
        a.logEvent(actor("t1", "u1"), "old", Map.of());
        clock.advance(Duration.ofMinutes(10));
        Instant boundary = clock.instant();
        a.logEvent(actor("t1", "u1"), "new", Map.of());
        var since = a.recent(new AuditQueryPort.Query(null, null, boundary, 10));
        assertEquals(1, since.size());
        assertEquals("new", since.get(0).eventType());
    }

    @Test
    void the_limit_caps_the_result() {
        var a = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        for (int i = 0; i < 10; i++) {
            a.logEvent(actor("t1", "u1"), "e" + i, Map.of());
        }
        assertEquals(3, a.recent(new AuditQueryPort.Query(null, null, null, 3)).size());
    }

    static final class MutableClock extends Clock {
        private Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        void advance(Duration d) {
            now = now.plus(d);
        }

        @Override
        public Instant instant() {
            return now;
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
