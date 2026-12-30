package org.hat.genaishield.infra.adapters.out;

import net.logstash.logback.argument.StructuredArguments;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.hat.genaishield.core.ports.out.AuditQueryPort;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;

/**
 * Writes audit events to the structured log, as before, and also keeps the most recent ones in a
 * bounded in-memory ring so a SOC can query them. The durable record stays the log; this window is
 * for live investigation and export, and is capped so it cannot grow without limit.
 */
public final class RecordingAuditLogAdapter implements AuditLogPort, AuditQueryPort {

    private static final Logger AUDIT = LoggerFactory.getLogger("AUDIT");

    private final int capacity;
    private final Clock clock;
    private final Deque<AuditRecord> ring;

    public RecordingAuditLogAdapter(int capacity, Clock clock) {
        this.capacity = capacity <= 0 ? 1000 : capacity;
        this.clock = clock == null ? Clock.systemUTC() : clock;
        this.ring = new ArrayDeque<>(this.capacity);
    }

    @Override
    public void logEvent(ActorContext actor, String eventType, Map<String, Object> data) {
        // Event data first: it can never replace the identity fields.
        Map<String, Object> payload = new HashMap<>(data == null ? Map.of() : data);
        payload.put("eventType", eventType);
        payload.put("tenantId", actor.identity().tenantId());
        payload.put("userId", actor.identity().userId());
        payload.put("roles", actor.roles());

        AUDIT.info("audit", StructuredArguments.entries(payload));

        AuditRecord record = new AuditRecord(
                clock.instant(),
                actor.identity().tenantId(),
                actor.identity().userId(),
                actor.roles(),
                eventType,
                Map.copyOf(data == null ? Map.of() : data));
        synchronized (ring) {
            if (ring.size() >= capacity) {
                ring.removeFirst();
            }
            ring.addLast(record);
        }
    }

    @Override
    public List<AuditRecord> recent(Query query) {
        int limit = query != null && query.limit() > 0 ? query.limit() : 100;
        List<AuditRecord> snapshot;
        synchronized (ring) {
            snapshot = new ArrayList<>(ring);
        }
        List<AuditRecord> out = new ArrayList<>();
        // Newest first.
        for (ListIterator<AuditRecord> it = snapshot.listIterator(snapshot.size()); it.hasPrevious(); ) {
            AuditRecord r = it.previous();
            if (!matches(r, query)) {
                continue;
            }
            out.add(r);
            if (out.size() >= limit) {
                break;
            }
        }
        return List.copyOf(out);
    }

    private static boolean matches(AuditRecord r, Query q) {
        if (q == null) {
            return true;
        }
        if (q.tenantId() != null && !q.tenantId().equals(r.tenantId())) {
            return false;
        }
        if (q.eventType() != null && !q.eventType().equals(r.eventType())) {
            return false;
        }
        return q.since() == null || !r.at().isBefore(q.since());
    }
}
