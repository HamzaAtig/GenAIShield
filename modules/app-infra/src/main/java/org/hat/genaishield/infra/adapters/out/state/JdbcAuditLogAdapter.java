package org.hat.genaishield.infra.adapters.out.state;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.hat.genaishield.infra.adapters.out.AuditStore;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Writes each audit event to the structured log, as before, and to the database.
 *
 * <p>The log stays the record a SIEM consumes. The table is what the audit endpoint reads: it
 * outlives a restart, it is the same on every instance, and it is not capped at the last thousand
 * events. A row that cannot be written never fails the request: the log line is already out, and
 * the loss is reported in the application log.
 */
public final class JdbcAuditLogAdapter implements AuditStore {

    private static final Logger LOG = LoggerFactory.getLogger(JdbcAuditLogAdapter.class);
    private static final TypeReference<Map<String, Object>> MAP = new TypeReference<>() {
    };
    private static final TypeReference<List<String>> STRINGS = new TypeReference<>() {
    };
    private static final int MAX_LIMIT = 1000;

    private final AuditLogPort log;
    private final JdbcTemplate jdbc;
    private final Clock clock;
    private final ObjectMapper json = new ObjectMapper();
    private final AtomicLong lost = new AtomicLong();

    public JdbcAuditLogAdapter(AuditLogPort log, JdbcTemplate jdbc, Clock clock) {
        this.log = log;
        this.jdbc = jdbc;
        this.clock = clock == null ? Clock.systemUTC() : clock;
    }

    @Override
    public void logEvent(ActorContext actor, String eventType, Map<String, Object> data) {
        log.logEvent(actor, eventType, data);
        try {
            jdbc.update("INSERT INTO gs_audit_event (at, tenant_id, user_id, roles, event_type, data) VALUES (?, ?, ?, ?, ?, ?)",
                    RuntimeStateSchema.at(clock.instant()),
                    actor.identity().tenantId(),
                    actor.identity().userId(),
                    json.writeValueAsString(actor.roles()),
                    eventType,
                    json.writeValueAsString(data == null ? Map.of() : data));
        } catch (JsonProcessingException | RuntimeException e) {
            long count = lost.incrementAndGet();
            // The first loss, then one line in a hundred: a database outage must not flood the log.
            if (count == 1 || count % 100 == 0) {
                LOG.error("Audit event not stored in the database ({} lost so far): {}", count, e.getMessage());
            }
        }
    }

    /** Events the database refused since the start. Zero in normal operation. */
    public long lost() {
        return lost.get();
    }

    @Override
    public List<AuditRecord> recent(Query query) {
        StringBuilder sql = new StringBuilder("SELECT at, tenant_id, user_id, roles, event_type, data FROM gs_audit_event WHERE true");
        List<Object> args = new ArrayList<>();
        if (query != null && query.tenantId() != null) {
            sql.append(" AND tenant_id = ?");
            args.add(query.tenantId());
        }
        if (query != null && query.eventType() != null) {
            sql.append(" AND event_type = ?");
            args.add(query.eventType());
        }
        if (query != null && query.since() != null) {
            sql.append(" AND at >= ?");
            args.add(RuntimeStateSchema.at(query.since()));
        }
        sql.append(" ORDER BY at DESC, id DESC LIMIT ?");
        args.add(query != null && query.limit() > 0 ? Math.min(query.limit(), MAX_LIMIT) : 100);
        return jdbc.query(sql.toString(), (rs, row) -> {
            Instant at = rs.getObject(1, OffsetDateTime.class).toInstant();
            return new AuditRecord(at, rs.getString(2), rs.getString(3), roles(rs.getString(4)),
                    rs.getString(5), data(rs.getString(6)));
        }, args.toArray());
    }

    private Set<String> roles(String text) {
        try {
            return new LinkedHashSet<>(json.readValue(text, STRINGS));
        } catch (JsonProcessingException e) {
            return Set.of();
        }
    }

    private Map<String, Object> data(String text) {
        try {
            return json.readValue(text, MAP);
        } catch (JsonProcessingException e) {
            return Map.of();
        }
    }
}
