package org.hat.genaishield.core.detection;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;

/** Threat states of one instance, lost at restart. Bounded: the least recently used caller goes first. */
public final class InMemoryThreatStateStore implements ThreatStateStore {

    private final Map<String, ThreatState> states;

    public InMemoryThreatStateStore(int maxCallers) {
        this.states = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, ThreatState> eldest) {
                return size() > maxCallers;
            }
        };
    }

    @Override
    public synchronized Optional<ThreatState> find(String caller) {
        return Optional.ofNullable(states.get(caller));
    }

    @Override
    public synchronized ThreatState update(String caller, UnaryOperator<ThreatState> change) {
        ThreatState next = change.apply(states.get(caller));
        states.put(caller, next);
        return next;
    }

    @Override
    public synchronized boolean remove(String caller) {
        return states.remove(caller) != null;
    }

    @Override
    public synchronized Map<String, ThreatState> all() {
        return new LinkedHashMap<>(states);
    }
}
