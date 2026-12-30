package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.detection.ThreatMonitor;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/** Current suspects. Not exposed over HTTP by default: it would show an attacker what was noticed. */
@Component
@Endpoint(id = "sentinel")
public class SentinelEndpoint {

    private final ThreatMonitor monitor;

    public SentinelEndpoint(ThreatMonitor monitor) {
        this.monitor = monitor;
    }

    @ReadOperation
    public Map<String, List<ThreatMonitor.Assessment>> suspects() {
        return Map.of("suspects", monitor.suspects());
    }
}
