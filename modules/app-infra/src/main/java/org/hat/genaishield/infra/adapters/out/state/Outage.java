package org.hat.genaishield.infra.adapters.out.state;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.atomic.AtomicLong;

/** Reports a database that does not answer: the first time, then one time in a hundred. */
final class Outage {

    private static final Logger LOG = LoggerFactory.getLogger(Outage.class);

    private final String what;
    private final AtomicLong count = new AtomicLong();

    Outage(String what) {
        this.what = what;
    }

    void report(RuntimeException e) {
        long n = count.incrementAndGet();
        if (n == 1 || n % 100 == 0) {
            LOG.error("Runtime state: {} ({} times so far): {}", what, n, e.getMessage());
        }
    }

    long count() {
        return count.get();
    }
}
