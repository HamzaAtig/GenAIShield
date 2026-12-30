package org.hat.genaishield.core.detection;

import org.hat.genaishield.core.detection.ThreatMonitor.Level;
import org.junit.jupiter.api.Test;

import java.time.*;

import static org.junit.jupiter.api.Assertions.*;

class ThreatMonitorTest {

    private Instant now = Instant.parse("2026-01-01T00:00:00Z");
    private final ThreatMonitor monitor = new ThreatMonitor(ThreatMonitor.Settings.defaults(), new Clock() {
        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    });

    @Test
    void one_refused_prompt_is_not_an_attack_but_a_series_is() {
        assertEquals(Level.NORMAL, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
        assertEquals(Level.WATCH, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
        monitor.record("a", ThreatSignal.BLOCKED_PROMPT);
        assertEquals(Level.QUARANTINE, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
        assertEquals(Level.NORMAL, monitor.assess("b").level());
    }

    @Test
    void an_operator_can_release_a_quarantined_caller() {
        assertEquals(Level.QUARANTINE, monitor.record("a", ThreatSignal.HONEYTOKEN_USED).level());
        assertFalse(monitor.suspects().isEmpty());

        assertTrue(monitor.release("a"));
        assertEquals(Level.NORMAL, monitor.assess("a").level());
        assertTrue(monitor.suspects().isEmpty());
        assertFalse(monitor.release("a")); // already gone
    }

    @Test
    void an_agent_that_thinks_between_two_attempts_is_still_caught() {
        for (int i = 0; i < 3; i++) {
            assertNotEquals(Level.QUARANTINE, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
            now = now.plusSeconds(90);
        }
        assertEquals(Level.QUARANTINE, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
    }

    @Test
    void refusals_spread_over_a_day_never_add_up() {
        for (int i = 0; i < 20; i++) {
            assertEquals(Level.NORMAL, monitor.record("a", ThreatSignal.BLOCKED_PROMPT).level());
            now = now.plus(Duration.ofHours(1));
        }
    }

    @Test
    void quarantine_ends_then_doubles_and_is_capped_at_a_day() {
        assertEquals(Duration.ofMinutes(15), quarantine());
        assertEquals(Duration.ofMinutes(30), quarantine());
        for (int i = 0; i < 12; i++) quarantine();
        assertEquals(Duration.ofHours(24), quarantine());
    }

    @Test
    void requests_made_during_a_quarantine_do_not_extend_it() {
        Instant end = monitor.record("a", ThreatSignal.HONEYTOKEN_USED).quarantinedUntil();
        now = now.plusSeconds(60);
        assertEquals(end, monitor.record("a", ThreatSignal.HONEYTOKEN_USED).quarantinedUntil());
    }

    @Test
    void a_sweep_needs_many_different_paths() {
        for (int i = 0; i < 200; i++) assertTrue(monitor.unknownPath("a", "/same").isEmpty());
        for (int i = 0; i < 18; i++) assertTrue(monitor.unknownPath("a", "/p" + i).isEmpty());
        assertTrue(monitor.unknownPath("a", "/last").isPresent());
    }

    @Test
    void our_own_isolation_defect_never_penalizes_the_caller() {
        assertEquals(0, monitor.record("a", ThreatSignal.ISOLATION_MISMATCH).score());
    }

    private Duration quarantine() {
        Duration d = Duration.between(now, monitor.record("a", ThreatSignal.HONEYTOKEN_USED).quarantinedUntil());
        now = now.plus(d);
        assertNotEquals(Level.QUARANTINE, monitor.assess("a").level());
        return d;
    }
}
