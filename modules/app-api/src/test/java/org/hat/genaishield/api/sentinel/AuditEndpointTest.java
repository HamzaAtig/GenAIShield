package org.hat.genaishield.api.sentinel;

import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.infra.adapters.out.RecordingAuditLogAdapter;
import org.junit.jupiter.api.AfterEach;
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

    private RecordingAuditLogAdapter twoTenants() {
        var adapter = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        adapter.logEvent(actor("t1", "u1"), "chat.policy", Map.of("outcome", "BLOCK"));
        adapter.logEvent(actor("t2", "u2"), "chat.response", Map.of());
        return adapter;
    }

    @AfterEach
    void clear() {
        JwtContext.clear();
    }

    @Test
    void query_is_scoped_to_the_caller_tenant() {
        var endpoint = new AuditEndpoint(twoTenants());
        JwtContext.as("t1", "OPS");

        Map<String, Object> result = endpoint.query(null, null);
        assertEquals(1, result.get("count"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> rows = (List<Map<String, Object>>) result.get("records");
        assertEquals("t1", rows.get(0).get("tenantId"));
        assertEquals("chat.policy", rows.get(0).get("eventType"));
        assertEquals(Map.of("outcome", "BLOCK"), rows.get(0).get("data"));
    }

    @Test
    void query_without_a_token_returns_nothing() {
        var endpoint = new AuditEndpoint(twoTenants());

        Map<String, Object> result = endpoint.query(null, null);
        assertEquals(0, result.get("count"));
    }

    @Test
    void query_filters_by_event_type_within_the_tenant() {
        var adapter = new RecordingAuditLogAdapter(100, Clock.systemUTC());
        adapter.logEvent(actor("t1", "u1"), "chat.policy", Map.of());
        adapter.logEvent(actor("t1", "u1"), "chat.response", Map.of());
        var endpoint = new AuditEndpoint(adapter);
        JwtContext.as("t1", "OPS");

        assertEquals(1, endpoint.query("chat.policy", null).get("count"));
    }
}
