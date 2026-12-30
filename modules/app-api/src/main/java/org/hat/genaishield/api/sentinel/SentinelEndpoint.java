package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.detection.ThreatMonitor;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.boot.actuate.endpoint.annotation.Selector;
import org.springframework.boot.actuate.endpoint.annotation.WriteOperation;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

/** Current suspects. Needs the OPS role: it would show an attacker what was noticed. */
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

    /** Lifts a caller's quarantine and clears its score. POST /actuator/sentinel/{caller}, OPS only. */
    @WriteOperation
    public Map<String, Object> release(@Selector String caller) {
        boolean released = monitor.release(caller);
        return Map.of("caller", caller, "released", released);
    }
}
