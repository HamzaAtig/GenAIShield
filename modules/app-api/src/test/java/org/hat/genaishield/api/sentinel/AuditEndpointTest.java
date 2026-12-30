package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.infra.adapters.out.RecordingAuditLogAdapter;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

class AuditEndpointTest {

    private static ActorContext actor(String tenant, String user) {
        return new ActorContext(new Identity(user, tenant), Set.of("USER"));
    }

    @Test
    void query_returns_recorded_events() {
        var adapter = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        adapter.logEvent(actor("t1", "u1"), "chat.policy", Map.of("outcome", "BLOCK"));
        adapter.logEvent(actor("t2", "u2"), "chat.response", Map.of());
        var endpoint = new AuditEndpoint(adapter);

        assertEquals(2, endpoint.query(null, null, null).get("count"));
    }

    @Test
    void query_filters_by_tenant_and_exposes_a_flat_row() {
        var adapter = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        adapter.logEvent(actor("t1", "u1"), "chat.policy", Map.of("outcome", "BLOCK"));
        adapter.logEvent(actor("t2", "u2"), "chat.response", Map.of());
        var endpoint = new AuditEndpoint(adapter);

        Map<String, Object> filtered = endpoint.query("t1", null, null);
        assertEquals(1, filtered.get("count"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) filtered.get("records");
        assertEquals("chat.policy", rows.get(0).get("eventType"));
        assertEquals("t1", rows.get(0).get("tenantId"));
        assertEquals(Map.of("outcome", "BLOCK"), rows.get(0).get("data"));
    }
}
