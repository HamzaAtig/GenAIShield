package org.hat.genaishield.api.sentinel;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatMonitor.Level;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.junit.jupiter.api.Test;

import java.time.Clock;

import static org.junit.jupiter.api.Assertions.*;

class SentinelObservabilityTest {

    private ThreatMonitor monitorWithQuarantine(String caller) {
        ThreatMonitor monitor = new ThreatMonitor(ThreatMonitor.Settings.defaults(), Clock.systemUTC());
        // A honeytoken is weight 100: one use quarantines at once.
        assertEquals(Level.QUARANTINE, monitor.record(caller, ThreatSignal.HONEYTOKEN_USED).level());
        return monitor;
    }

    @Test
    void endpoint_releases_a_quarantined_caller() {
        ThreatMonitor monitor = monitorWithQuarantine("10.0.0.9");
        SentinelEndpoint endpoint = new SentinelEndpoint(monitor);

        var result = endpoint.release("10.0.0.9");

        assertEquals(Boolean.TRUE, result.get("released"));
        assertEquals(Level.NORMAL, monitor.assess("10.0.0.9").level());
    }

    @Test
    void metrics_expose_the_quarantined_count() {
        ThreatMonitor monitor = monitorWithQuarantine("10.0.0.9");
        MeterRegistry registry = new SimpleMeterRegistry();

        new SentinelMetrics(registry, monitor);

        assertEquals(1.0, registry.get("genaishield.sentinel.quarantined").gauge().value());
        assertEquals(1.0, registry.get("genaishield.sentinel.suspects").gauge().value());

        monitor.release("10.0.0.9");
        assertEquals(0.0, registry.get("genaishield.sentinel.quarantined").gauge().value());
    }
}
