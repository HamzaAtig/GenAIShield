package org.hat.genaishield.core.ports.out;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads back recent audit events. The audit log is written for a SIEM to consume, but a SOC also
 * needs to pull events on demand: to investigate a caller, to confirm a rule fired, to export a
 * slice. This port serves the recent window the service keeps in memory; the durable record stays
 * the structured log.
 */
public interface AuditQueryPort {

    record AuditRecord(Instant at, String tenantId, String userId, Set<String> roles,
                       String eventType, Map<String, Object> data) {
    }

    /** A filter over the recent window. Null fields do not constrain; limit caps the result, newest first. */
    record Query(String tenantId, String eventType, Instant since, int limit) {
    }

    /** Recent events matching the query, newest first. */
    List<AuditRecord> recent(Query query);
}
