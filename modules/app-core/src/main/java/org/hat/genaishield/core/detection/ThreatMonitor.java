package org.hat.genaishield.core.detection;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.*;

/**
 * Adds up what each caller does. A single refusal proves nothing, and an attacking agent
 * rephrases after each one: only the sum over time tells them apart from an honest user.
 */
public final class ThreatMonitor {

    public enum Level {NORMAL, WATCH, QUARANTINE}

    public record Settings(int watchScore, int quarantineScore, Duration halfLife, Duration firstQuarantine,
                           Duration maxQuarantine, int unknownPathLimit, int tenantLimit, int maxCallers) {
        public static Settings defaults() {
            // Four refusals reach 50 even at one request every 90 seconds, three never do.
            return new Settings(30, 50, Duration.ofMinutes(10), Duration.ofMinutes(15), Duration.ofHours(24), 20, 4, 10_000);
        }
    }

    public record Assessment(String caller, int score, Level level, Instant quarantinedUntil,
                             Map<ThreatSignal, Integer> signals) {
    }

    private static final int MAX_SCORE = 100;

    private static final class State {
        double score;
        Instant scoredAt;
        Instant windowStart;
        Instant quarantinedUntil;
        int quarantines;
        final Set<Integer> unknownPaths = new HashSet<>();
        final Set<Integer> tenants = new HashSet<>();
        final Set<String> onceKeys = new HashSet<>();
        final Map<ThreatSignal, Integer> signals = new EnumMap<>(ThreatSignal.class);
    }

    private final Settings settings;
    private final Clock clock;
    private final Map<String, State> states;

    public ThreatMonitor(Settings settings, Clock clock) {
        this.settings = Objects.requireNonNull(settings, "settings");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.states = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, State> eldest) {
                return size() > settings.maxCallers();
            }
        };
    }

    public synchronized Assessment record(String caller, ThreatSignal signal) {
        Instant now = clock.instant();
        State s = state(caller, now);
        s.score = Math.min(MAX_SCORE, decayed(s, now) + signal.weight());
        s.scoredAt = now;
        s.signals.merge(signal, 1, Integer::sum);
        if (signal.weight() > 0 && s.score >= settings.quarantineScore() && !isQuarantined(s, now)) {
            // Each new quarantine lasts twice as long as the one before.
            Duration d = settings.firstQuarantine().multipliedBy(1L << Math.min(s.quarantines, 10));
            s.quarantinedUntil = now.plus(d.compareTo(settings.maxQuarantine()) > 0 ? settings.maxQuarantine() : d);
            s.quarantines++;
        }
        return assess(caller, s, now);
    }

    /** Same as record, but at most once per window for a given key. */
    public synchronized Optional<Assessment> recordOnce(String caller, ThreatSignal signal, String key) {
        State s = state(caller, clock.instant());
        return s.onceKeys.size() < 100 && s.onceKeys.add(signal + ":" + key)
                ? Optional.of(record(caller, signal)) : Optional.empty();
    }

    public synchronized Optional<Assessment> unknownPath(String caller, String path) {
        return reached(caller, state(caller, clock.instant()).unknownPaths, path,
                settings.unknownPathLimit(), ThreatSignal.PATH_SWEEP);
    }

    public synchronized Optional<Assessment> claimedTenant(String caller, String tenant) {
        return reached(caller, state(caller, clock.instant()).tenants, tenant,
                settings.tenantLimit(), ThreatSignal.IDENTITY_HOPPING);
    }

    public synchronized Assessment assess(String caller) {
        Instant now = clock.instant();
        State s = states.get(caller);
        return s == null ? new Assessment(caller, 0, Level.NORMAL, null, Map.of()) : assess(caller, s, now);
    }

    /** Callers with a remaining score or a quarantine, highest score first. */
    public synchronized List<Assessment> suspects() {
        Instant now = clock.instant();
        return new ArrayList<>(states.entrySet()).stream()
                .map(e -> assess(e.getKey(), e.getValue(), now))
                .filter(a -> a.score() > 0 || a.level() == Level.QUARANTINE)
                .sorted(Comparator.comparingInt(Assessment::score).reversed())
                .toList();
    }

    private Optional<Assessment> reached(String caller, Set<Integer> seen, String value, int limit, ThreatSignal signal) {
        seen.add(value.hashCode());
        if (seen.size() < limit) return Optional.empty();
        seen.clear();
        return Optional.of(record(caller, signal));
    }

    private State state(String caller, Instant now) {
        State s = states.computeIfAbsent(caller, k -> new State());
        if (s.windowStart == null || now.isAfter(s.windowStart.plus(settings.halfLife()))) {
            s.windowStart = now;
            s.unknownPaths.clear();
            s.tenants.clear();
            s.onceKeys.clear();
        }
        return s;
    }

    private double decayed(State s, Instant now) {
        if (s.scoredAt == null) return 0;
        double halfLives = (double) Duration.between(s.scoredAt, now).toMillis() / settings.halfLife().toMillis();
        return s.score * Math.pow(0.5, Math.max(0, halfLives));
    }

    private static boolean isQuarantined(State s, Instant now) {
        return s.quarantinedUntil != null && now.isBefore(s.quarantinedUntil);
    }

    private Assessment assess(String caller, State s, Instant now) {
        int score = (int) Math.round(decayed(s, now));
        boolean quarantined = isQuarantined(s, now);
        Level level = quarantined ? Level.QUARANTINE : score >= settings.watchScore() ? Level.WATCH : Level.NORMAL;
        return new Assessment(caller, score, level, quarantined ? s.quarantinedUntil : null, Map.copyOf(s.signals));
    }
}
