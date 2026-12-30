package org.hat.genaishield.infra.adapters.out.state;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.function.Supplier;

/**
 * A value read from the database and reused for a short time.
 *
 * <p>Settings are read on every request. Without this, each request would cost one query. With
 * it, a change made on another instance is seen here after the delay at most; the instance that
 * makes the change drops its own copy at once. When the database does not answer, the last
 * copy keeps being served.
 */
final class Snapshot<T> {

    private final Supplier<T> loader;
    private final Duration keepFor;
    private final Clock clock;
    private final Outage outage = new Outage("settings are served from an expired copy, the database did not answer");
    private volatile T value;
    private volatile Instant loadedAt;

    Snapshot(Supplier<T> loader, Duration keepFor, Clock clock) {
        this.loader = loader;
        this.keepFor = keepFor == null || keepFor.isNegative() ? Duration.ZERO : keepFor;
        this.clock = clock;
    }

    T get() {
        Instant now = clock.instant();
        T current = value;
        Instant at = loadedAt;
        if (current != null && at != null && now.isBefore(at.plus(keepFor))) {
            return current;
        }
        T fresh;
        try {
            fresh = loader.get();
        } catch (RuntimeException e) {
            // The database did not answer. An expired copy is better than a failed request, and
            // safer than the defaults: a tenant that was cut off stays cut off.
            if (current == null) throw e;
            outage.report(e);
            return current;
        }
        value = fresh;
        loadedAt = now;
        return fresh;
    }

    void drop() {
        loadedAt = null;
        value = null;
    }
}
