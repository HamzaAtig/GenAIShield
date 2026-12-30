package org.hat.genaishield.core.detection;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;

/**
 * Where the score and the quarantine of each caller are kept.
 *
 * <p>In memory, a restart forgives every attacker and each instance of the service counts alone,
 * so a caller spread over several instances stays under the threshold on each. A shared store
 * makes the score one number for the whole deployment, and makes a quarantine outlive a restart.
 */
public interface ThreatStateStore {

    /** What must survive a restart for one caller. The score is the one computed at scoredAt. */
    record ThreatState(double score, Instant scoredAt, Instant quarantinedUntil, int quarantines,
                       Map<ThreatSignal, Integer> signals) {
        public ThreatState {
            signals = signals == null ? Map.of() : Map.copyOf(signals);
        }
    }

    Optional<ThreatState> find(String caller);

    /**
     * Reads the state of a caller, applies the change and writes the result, as one atomic step
     * across every instance. The change receives null when the caller is unknown.
     */
    ThreatState update(String caller, UnaryOperator<ThreatState> change);

    /** True when there was something to remove. */
    boolean remove(String caller);

    /** The callers that still hold a state, for the list of suspects. */
    Map<String, ThreatState> all();
}
