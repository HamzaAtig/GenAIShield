package org.hat.genaishield.infra.adapters.out.state;

import org.springframework.jdbc.core.JdbcTemplate;

/** Read-change-write steps that must not interleave, on any instance. */
final class Locks {

    private Locks() {
    }

    /** Held until the end of the current transaction. Call it inside one. */
    static void forKey(JdbcTemplate jdbc, String key) {
        jdbc.query("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", rs -> {
        }, key);
    }
}
