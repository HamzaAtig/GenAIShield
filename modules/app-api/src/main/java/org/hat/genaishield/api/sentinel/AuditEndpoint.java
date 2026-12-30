package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.ports.out.AuditQueryPort;
import org.springframework.boot.actuate.endpoint.annotation.Endpoint;
import org.springframework.boot.actuate.endpoint.annotation.ReadOperation;
import org.springframework.lang.Nullable;
import org.springframework.stereotype.Component;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Query the recent audit window. Needs the OPS role, like the rest of actuator: audit events name
 * callers and what the rules did. GET /actuator/audit?tenantId=..&eventType=..&limit=.. returns
 * the matching events, newest first, in a flat shape a SIEM can ingest.
 */
@Component
@Endpoint(id = "audit")
public class AuditEndpoint {

    private final AuditQueryPort audit;

    public AuditEndpoint(AuditQueryPort audit) {
        this.audit = audit;
    }

    @ReadOperation
    public Map<String, Object> query(@Nullable String tenantId,
                                     @Nullable String eventType,
                                     @Nullable Integer limit) {
        int cap = limit != null && limit > 0 ? limit : 100;
        List<AuditQueryPort.AuditRecord> records =
                audit.recent(new AuditQueryPort.Query(tenantId, eventType, null, cap));
        List<Map<String, Object>> rows = records.stream().map(AuditEndpoint::toRow).toList();
        return Map.of("count", rows.size(), "records", rows);
    }

    private static Map<String, Object> toRow(AuditQueryPort.AuditRecord r) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("at", r.at().toString());
        row.put("tenantId", r.tenantId());
        row.put("userId", r.userId());
        row.put("roles", r.roles());
        row.put("eventType", r.eventType());
        row.put("data", r.data());
        return row;
    }
}
