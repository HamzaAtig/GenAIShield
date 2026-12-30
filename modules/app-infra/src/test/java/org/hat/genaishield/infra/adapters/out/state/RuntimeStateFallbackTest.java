package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.detection.InMemoryThreatStateStore;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.detection.ThreatStateStore;
import org.hat.genaishield.core.ports.out.TenantUsagePort;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.UnaryOperator;

import static org.junit.jupiter.api.Assertions.*;

/** What the service does when the database of the runtime state does not answer. */
class RuntimeStateFallbackTest {

    /** A shared store that can be switched off, as a database that stops answering. */
    private static final class Switchable implements ThreatStateStore {
        final ThreatStateStore real = new InMemoryThreatStateStore(100);
        final AtomicBoolean down = new AtomicBoolean();

        private void check() {
            if (down.get()) throw new IllegalStateException("connection refused");
        }

        @Override
        public Optional<ThreatState> find(String caller) {
            check();
            return real.find(caller);
        }

        @Override
        public ThreatState update(String caller, UnaryOperator<ThreatState> change) {
            check();
            return real.update(caller, change);
        }

        @Override
        public boolean remove(String caller) {
            check();
            return real.remove(caller);
        }

        @Override
        public Map<String, ThreatState> all() {
            check();
            return real.all();
        }
    }

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-03-01T10:00:00Z"), ZoneOffset.UTC);

    @Test
    void the_sentinel_keeps_counting_when_the_database_is_down() {
        Switchable db = new Switchable();
        FallbackThreatStateStore store = new FallbackThreatStateStore(db, 100);
        ThreatMonitor monitor = new ThreatMonitor(ThreatMonitor.Settings.defaults(), CLOCK, store, Duration.ZERO);

        db.down.set(true);
        assertEquals(ThreatMonitor.Level.NORMAL, monitor.assess("user:a").level());
        assertEquals(ThreatMonitor.Level.QUARANTINE, monitor.record("user:a", ThreatSignal.HONEYTOKEN_USED).level());
        assertEquals(ThreatMonitor.Level.QUARANTINE, monitor.assess("user:a").level());
        assertEquals(1, monitor.suspects().size());
        assertTrue(store.failures() > 0);

        // Back up: the quarantine decided during the outage still holds, and can be lifted.
        db.down.set(false);
        assertEquals(ThreatMonitor.Level.QUARANTINE, monitor.assess("user:a").level());
        assertTrue(monitor.release("user:a"));
        assertEquals(ThreatMonitor.Level.NORMAL, monitor.assess("user:a").level());
    }

    @Test
    void a_quarantine_of_the_shared_store_is_what_counts_when_it_answers() {
        Switchable db = new Switchable();
        ThreatMonitor writer = new ThreatMonitor(ThreatMonitor.Settings.defaults(), CLOCK, db, Duration.ZERO);
        writer.record("user:b", ThreatSignal.HONEYTOKEN_USED);

        ThreatMonitor reader = new ThreatMonitor(ThreatMonitor.Settings.defaults(), CLOCK,
                new FallbackThreatStateStore(db, 100), Duration.ZERO);
        assertEquals(ThreatMonitor.Level.QUARANTINE, reader.assess("user:b").level());
    }

    @Test
    void the_monitor_reuses_a_score_for_a_short_time_only() {
        AtomicInteger reads = new AtomicInteger();
        ThreatStateStore counting = new InMemoryThreatStateStore(100);
        ThreatStateStore store = new ThreatStateStore() {
            @Override
            public Optional<ThreatState> find(String caller) {
                reads.incrementAndGet();
                return counting.find(caller);
            }

            @Override
            public ThreatState update(String caller, UnaryOperator<ThreatState> change) {
                return counting.update(caller, change);
            }

            @Override
            public boolean remove(String caller) {
                return counting.remove(caller);
            }

            @Override
            public Map<String, ThreatState> all() {
                return counting.all();
            }
        };
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-01T10:00:00Z"));
        Clock clock = new Clock() {
            @Override
            public java.time.ZoneId getZone() {
                return ZoneOffset.UTC;
            }

            @Override
            public Clock withZone(java.time.ZoneId zone) {
                return this;
            }

            @Override
            public Instant instant() {
                return now.get();
            }
        };
        ThreatMonitor monitor = new ThreatMonitor(ThreatMonitor.Settings.defaults(), clock, store, Duration.ofSeconds(5));

        monitor.assess("user:c");
        monitor.assess("user:c");
        monitor.assess("user:c");
        assertEquals(1, reads.get(), "One read serves the requests of the next seconds.");

        // Another instance quarantines the caller: seen here once the copy expires.
        new ThreatMonitor(ThreatMonitor.Settings.defaults(), clock, counting, Duration.ZERO)
                .record("user:c", ThreatSignal.HONEYTOKEN_USED);
        assertEquals(ThreatMonitor.Level.NORMAL, monitor.assess("user:c").level());
        now.set(now.get().plusSeconds(6));
        assertEquals(ThreatMonitor.Level.QUARANTINE, monitor.assess("user:c").level());
        assertEquals(2, reads.get());

        // A signal recorded here is seen here at once, with no read.
        monitor.record("user:d", ThreatSignal.HONEYTOKEN_USED);
        assertEquals(ThreatMonitor.Level.QUARANTINE, monitor.assess("user:d").level());
        assertEquals(2, reads.get());
    }

    @Test
    void the_quota_stays_in_force_when_the_database_is_down() {
        AtomicBoolean down = new AtomicBoolean(true);
        TenantUsagePort memory = TenantUsagePort.inMemory(10);
        FallbackTenantUsage usage = new FallbackTenantUsage((tenant, minute, tokens, maxRequests, maxTokens) -> {
            if (down.get()) throw new IllegalStateException("connection refused");
            return memory.tryConsume(tenant, minute, tokens, maxRequests, maxTokens);
        }, 10);

        assertEquals(TenantUsagePort.Outcome.OK, usage.tryConsume("t", 1, 1, 2, 100));
        assertEquals(TenantUsagePort.Outcome.OK, usage.tryConsume("t", 1, 1, 2, 100));
        assertEquals(TenantUsagePort.Outcome.RATE_EXCEEDED, usage.tryConsume("t", 1, 1, 2, 100));
        assertEquals(3, usage.failures());

        down.set(false);
        assertEquals(TenantUsagePort.Outcome.OK, usage.tryConsume("t", 1, 1, 2, 100));
        assertEquals(3, usage.failures());
    }

    @Test
    void settings_are_served_from_the_last_copy_when_the_database_is_down() {
        AtomicBoolean down = new AtomicBoolean();
        AtomicReference<Instant> now = new AtomicReference<>(Instant.parse("2026-03-01T10:00:00Z"));
        Clock clock = Clock.fixed(now.get(), ZoneOffset.UTC);
        Snapshot<String> snapshot = new Snapshot<>(() -> {
            if (down.get()) throw new IllegalStateException("connection refused");
            return "tenant cut off";
        }, Duration.ZERO, clock);

        assertEquals("tenant cut off", snapshot.get());
        down.set(true);
        assertEquals("tenant cut off", snapshot.get(), "The last copy, not an error and not the defaults.");

        // With no copy at all, nothing is invented.
        snapshot.drop();
        assertThrows(IllegalStateException.class, snapshot::get);
    }
}
