package org.hat.genaishield.api.sentinel;

import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatMonitor.Level;
import org.springframework.stereotype.Component;

/**
 * Publishes the live state of the threat monitor as gauges, next to the per-signal counter
 * the filter already keeps. With the Prometheus registry on the path, these feed a dashboard
 * and alerts (a jump in quarantined callers is worth a page).
 */
@Component
public class SentinelMetrics {

    public SentinelMetrics(MeterRegistry registry, ThreatMonitor monitor) {
        Gauge.builder("genaishield.sentinel.suspects", monitor, m -> m.suspects().size())
                .description("Callers with a remaining threat score or an active quarantine")
                .register(registry);
        Gauge.builder("genaishield.sentinel.quarantined", monitor,
                        m -> m.suspects().stream().filter(a -> a.level() == Level.QUARANTINE).count())
                .description("Callers currently quarantined")
                .register(registry);
    }
}
