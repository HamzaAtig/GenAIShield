package org.hat.genaishield.infra.adapters.out.state;

import org.hat.genaishield.core.detection.InMemoryThreatStateStore;
import org.hat.genaishield.core.detection.ThreatStateStore;

import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;

/**
 * Keeps the sentinel working when the database does not answer.
 *
 * <p>The score is read on every request. Without this, a database outage would turn every
 * request, the health check included, into an error. During the outage the instance counts
 * alone, in memory, as it did before the state was shared. What it counted then is not copied
 * back: the shared score resumes where it was.
 */
public final class FallbackThreatStateStore implements ThreatStateStore {

    private final ThreatStateStore shared;
    private final ThreatStateStore local;
    private final Outage outage = new Outage("threat scores are counted by this instance alone, the database did not answer");

    public FallbackThreatStateStore(ThreatStateStore shared, int maxCallers) {
        this.shared = shared;
        this.local = new InMemoryThreatStateStore(maxCallers);
    }

    @Override
    public Optional<ThreatState> find(String caller) {
        try {
            Optional<ThreatState> found = shared.find(caller);
            // A quarantine decided here during an outage still holds once the database is back.
            return found.isPresent() ? found : local.find(caller);
        } catch (RuntimeException e) {
            outage.report(e);
            return local.find(caller);
        }
    }

    @Override
    public ThreatState update(String caller, UnaryOperator<ThreatState> change) {
        try {
            return shared.update(caller, change);
        } catch (RuntimeException e) {
            outage.report(e);
            return local.update(caller, change);
        }
    }

    @Override
    public boolean remove(String caller) {
        boolean wasLocal = local.remove(caller);
        try {
            return shared.remove(caller) || wasLocal;
        } catch (RuntimeException e) {
            outage.report(e);
            return wasLocal;
        }
    }

    @Override
    public Map<String, ThreatState> all() {
        try {
            Map<String, ThreatState> states = new java.util.LinkedHashMap<>(local.all());
            states.putAll(shared.all());
            return states;
        } catch (RuntimeException e) {
            outage.report(e);
            return local.all();
        }
    }

    /** Calls the database refused since the start. Zero in normal operation. */
    public long failures() {
        return outage.count();
    }
}
