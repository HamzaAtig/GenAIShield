package org.hat.genaishield.core.ports.out;

import org.hat.genaishield.core.detection.ThreatSignal;

/** Lets a use case report a suspicious act. Never pass user content in the detail. */
@FunctionalInterface
public interface ThreatSignalPort {
    void report(ThreatSignal signal, String detail);
}
