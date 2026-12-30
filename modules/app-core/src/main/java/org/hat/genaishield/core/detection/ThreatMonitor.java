package org.hat.genaishield.core.detection;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Adds up what each caller does. A single refusal proves nothing, and an attacking agent
 * rephrases after each one: only the sum over time tells them apart from an honest user.
 *
 * <p>The score and the quarantine live in a {@link ThreatStateStore}, so they can be shared by
 * every instance and survive a restart. What is kept here is short-lived and local: the paths
 * and the one-time keys of the current window.
 */
public final class ThreatMonitor {

    public enum Level {NORMAL, WATCH, QUARANTINE}

    public record Settings(int watchScore, int quarantineScore, Duration halfLife, Duration firstQuarantine,
                           Duration maxQuarantine, int unknownPathLimit, int maxCallers) {
        public static Settings defaults() {
            // Four refusals reach 50 even at one request every 90 seconds, three never do.
            return new Settings(30, 50, Duration.ofMinutes(10), Duration.ofMinutes(15), Duration.ofHours(24), 20, 10_000);
        }
    }

    public record Assessment(String caller, int score, Level level, Instant quarantinedUntil,
                             Map<ThreatSignal, Integer> signals) {
    }

    private static final int MAX_SCORE = 100;

    /** Short-lived, per instance: what was already seen in the current window. */
    private static final class Window {
        Instant start;
        final Set<Integer> unknownPaths = new HashSet<>();
        final Set<String> onceKeys = new HashSet<>();
    }

    private record Cached(ThreatStateStore.ThreatState state, Instant readAt) {
    }

    private final Settings settings;
    private final Clock clock;
    private final ThreatStateStore store;
    private final Duration cacheFor;
    private final Map<String, Window> windows;
    private final Map<String, Cached> cache = new ConcurrentHashMap<>();

    /** One instance, nothing kept after a restart. */
    public ThreatMonitor(Settings settings, Clock clock) {
        this(settings, clock, new InMemoryThreatStateStore(Objects.requireNonNull(settings, "settings").maxCallers()),
                Duration.ZERO);
    }

    /**
     * @param cacheFor how long a state read for a request may be reused. It bounds the time another
     *                 instance takes to see a quarantine, and spares one read for each request.
     */
    public ThreatMonitor(Settings settings, Clock clock, ThreatStateStore store, Duration cacheFor) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.store = Objects.requireNonNull(store, "store");
        this.cacheFor = cacheFor == null || cacheFor.isNegative() ? Duration.ZERO : cacheFor;
        this.windows = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Window> eldest) {
                return size() > settings.maxCallers();
            }
        };
    }

    public Assessment record(String caller, ThreatSignal signal) {
        Instant now = clock.instant();
        ThreatStateStore.ThreatState next = store.update(caller, current -> {
            double score = Math.min(MAX_SCORE, decayed(current, now) + signal.weight());
            Map<ThreatSignal, Integer> signals = new EnumMap<>(ThreatSignal.class);
            Instant quarantinedUntil = null;
            int quarantines = 0;
            if (current != null) {
                signals.putAll(current.signals());
                quarantinedUntil = current.quarantinedUntil();
                quarantines = current.quarantines();
            }
            signals.merge(signal, 1, Integer::sum);
            if (signal.weight() > 0 && score >= settings.quarantineScore() && !isQuarantined(quarantinedUntil, now)) {
                // Each new quarantine lasts twice as long as the one before.
                Duration d = settings.firstQuarantine().multipliedBy(1L << Math.min(quarantines, 10));
                quarantinedUntil = now.plus(d.compareTo(settings.maxQuarantine()) > 0 ? settings.maxQuarantine() : d);
                quarantines++;
            }
            return new ThreatStateStore.ThreatState(score, now, quarantinedUntil, quarantines, signals);
        });
        remember(caller, next, now);
        return assess(caller, next, now);
    }

    /** Same as record, but at most once per window for a given key. */
    public Optional<Assessment> recordOnce(String caller, ThreatSignal signal, String key) {
        boolean first;
        synchronized (windows) {
            Window w = window(caller, clock.instant());
            first = w.onceKeys.size() < 100 && w.onceKeys.add(signal + ":" + key);
        }
        return first ? Optional.of(record(caller, signal)) : Optional.empty();
    }

    public Optional<Assessment> unknownPath(String caller, String path) {
        synchronized (windows) {
            Set<Integer> seen = window(caller, clock.instant()).unknownPaths;
            seen.add(path.hashCode());
            if (seen.size() < settings.unknownPathLimit()) return Optional.empty();
            seen.clear();
        }
        return Optional.of(record(caller, ThreatSignal.PATH_SWEEP));
    }

    /** Read on every request. Served from a short cache, so the store is not asked each time. */
    public Assessment assess(String caller) {
        Instant now = clock.instant();
        Cached cached = cache.get(caller);
        ThreatStateStore.ThreatState state;
        if (cached != null && now.isBefore(cached.readAt().plus(cacheFor))) {
            state = cached.state();
        } else {
            state = store.find(caller).orElse(null);
            remember(caller, state, now);
        }
        return state == null ? new Assessment(caller, 0, Level.NORMAL, null, Map.of()) : assess(caller, state, now);
    }

    /** Callers with a remaining score or a quarantine, highest score first. */
    public List<Assessment> suspects() {
        Instant now = clock.instant();
        return store.all().entrySet().stream()
                .map(e -> assess(e.getKey(), e.getValue(), now))
                .filter(a -> a.score() > 0 || a.level() == Level.QUARANTINE)
                .sorted(Comparator.comparingInt(Assessment::score).reversed())
                .toList();
    }

    /** Clears a caller's score and quarantine, for an operator who judged it a false positive. */
    public boolean release(String caller) {
        synchronized (windows) {
            windows.remove(caller);
        }
        cache.remove(caller);
        return store.remove(caller);
    }

    private void remember(String caller, ThreatStateStore.ThreatState state, Instant now) {
        if (cacheFor.isZero()) return;
        // Bounded without bookkeeping: a full cache is dropped, the store still holds everything.
        if (cache.size() >= settings.maxCallers()) cache.clear();
        cache.put(caller, new Cached(state, now));
    }

    private Window window(String caller, Instant now) {
        Window w = windows.computeIfAbsent(caller, k -> new Window());
        if (w.start == null || now.isAfter(w.start.plus(settings.halfLife()))) {
            w.start = now;
            w.unknownPaths.clear();
            w.onceKeys.clear();
        }
        return w;
    }

    private double decayed(ThreatStateStore.ThreatState s, Instant now) {
        if (s == null || s.scoredAt() == null) return 0;
        double halfLives = (double) Duration.between(s.scoredAt(), now).toMillis() / settings.halfLife().toMillis();
        return s.score() * Math.pow(0.5, Math.max(0, halfLives));
    }

    private static boolean isQuarantined(Instant quarantinedUntil, Instant now) {
        return quarantinedUntil != null && now.isBefore(quarantinedUntil);
    }

    private Assessment assess(String caller, ThreatStateStore.ThreatState s, Instant now) {
        int score = (int) Math.round(decayed(s, now));
        boolean quarantined = isQuarantined(s.quarantinedUntil(), now);
        Level level = quarantined ? Level.QUARANTINE : score >= settings.watchScore() ? Level.WATCH : Level.NORMAL;
        return new Assessment(caller, score, level, quarantined ? s.quarantinedUntil() : null, Map.copyOf(s.signals()));
    }
}
