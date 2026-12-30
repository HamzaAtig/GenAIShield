package org.hat.genaishield.infra.adapters.out.state;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.detection.ThreatStateStore;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;

/**
 * The score and the quarantine of each caller, in the database.
 *
 * <p>One score for the whole deployment: a caller spread over several instances adds up, and a
 * quarantine holds after a restart.
 */
public final class JdbcThreatStateStore implements ThreatStateStore {

    private static final TypeReference<Map<String, Integer>> COUNTS = new TypeReference<>() {
    };
    private static final String COLUMNS = "score, scored_at, quarantined_until, quarantines, signals";
    /** The list of suspects is for an operator: the most recent callers are enough. */
    private static final int MAX_LISTED = 5000;

    private final JdbcTemplate jdbc;
    private final TransactionTemplate tx;
    private final ObjectMapper json = new ObjectMapper();
    private final RowMapper<ThreatState> mapper = (rs, row) -> new ThreatState(
            rs.getDouble(1),
            instant(rs.getObject(2, OffsetDateTime.class)),
            instant(rs.getObject(3, OffsetDateTime.class)),
            rs.getInt(4),
            signals(rs.getString(5)));

    public JdbcThreatStateStore(JdbcTemplate jdbc, TransactionTemplate tx) {
        this.jdbc = jdbc;
        this.tx = tx;
    }

    @Override
    public Optional<ThreatState> find(String caller) {
        List<ThreatState> found = jdbc.query("SELECT " + COLUMNS + " FROM gs_threat_state WHERE caller = ?", mapper, caller);
        return found.stream().findFirst();
    }

    @Override
    public ThreatState update(String caller, UnaryOperator<ThreatState> change) {
        return tx.execute(status -> {
            // Two signals of the same caller, on any two instances, are added one after the other.
            Locks.forKey(jdbc, "threat:" + caller);
            ThreatState next = change.apply(find(caller).orElse(null));
            jdbc.update("""
                            INSERT INTO gs_threat_state (caller, score, scored_at, quarantined_until, quarantines, signals)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT (caller) DO UPDATE SET score = excluded.score, scored_at = excluded.scored_at,
                                quarantined_until = excluded.quarantined_until, quarantines = excluded.quarantines,
                                signals = excluded.signals""",
                    caller, next.score(), RuntimeStateSchema.at(next.scoredAt()),
                    RuntimeStateSchema.at(next.quarantinedUntil()), next.quarantines(), text(next.signals()));
            return next;
        });
    }

    @Override
    public boolean remove(String caller) {
        return jdbc.update("DELETE FROM gs_threat_state WHERE caller = ?", caller) > 0;
    }

    @Override
    public Map<String, ThreatState> all() {
        Map<String, ThreatState> found = new LinkedHashMap<>();
        jdbc.query("SELECT caller, " + COLUMNS + " FROM gs_threat_state ORDER BY scored_at DESC LIMIT " + MAX_LISTED, rs -> {
            found.put(rs.getString(1), new ThreatState(
                    rs.getDouble(2),
                    instant(rs.getObject(3, OffsetDateTime.class)),
                    instant(rs.getObject(4, OffsetDateTime.class)),
                    rs.getInt(5),
                    signals(rs.getString(6))));
        });
        return found;
    }

    private static Instant instant(OffsetDateTime value) {
        return value == null ? null : value.toInstant();
    }

    private String text(Map<ThreatSignal, Integer> signals) {
        Map<String, Integer> byName = new LinkedHashMap<>();
        signals.forEach((signal, count) -> byName.put(signal.name(), count));
        try {
            return json.writeValueAsString(byName);
        } catch (JsonProcessingException e) {
            return "{}";
        }
    }

    /** A signal this version does not know (written by a newer one) is left out, not fatal. */
    private Map<ThreatSignal, Integer> signals(String text) {
        Map<ThreatSignal, Integer> out = new EnumMap<>(ThreatSignal.class);
        try {
            json.readValue(text, COUNTS).forEach((name, count) -> {
                try {
                    out.put(ThreatSignal.valueOf(name), count);
                } catch (IllegalArgumentException unknown) {
                    // left out
                }
            });
        } catch (JsonProcessingException e) {
            // an unreadable count never hides the score
        }
        return out;
    }
}
