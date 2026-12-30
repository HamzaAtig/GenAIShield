package org.hat.genaishield.api.sentinel;

import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import jakarta.servlet.http.HttpServletResponse;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatMonitor.Level;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Clock;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.*;

class SentinelFilterTest {

    private final SentinelProperties props = new SentinelProperties();
    private final ThreatMonitor monitor = new ThreatMonitor(ThreatMonitor.Settings.defaults(), Clock.systemUTC());
    private final Honeytokens honeytokens = new Honeytokens("test-secret");
    private final List<String> events = new ArrayList<>();
    private final SentinelFilter filter = new SentinelFilter(props, monitor, honeytokens,
            (actor, type, data) -> events.add(String.valueOf(data)), new SimpleMeterRegistry());

    @Test
    void decoy_content_is_stable_for_a_caller_and_different_per_page_and_caller() throws Exception {
        String env = get("10.0.0.1", "/.env").getContentAsString();
        assertEquals(env, get("10.0.0.1", "/.env").getContentAsString());
        assertNotEquals(env, get("10.0.0.2", "/.env").getContentAsString());
        assertNotEquals(env, get("10.0.0.1", "/api/v1/admin/config").getContentAsString());
        assertEquals(token(env), token(get("10.0.0.1", "/actuator/env").getContentAsString()));
    }

    @Test
    void a_stolen_key_used_from_another_address_names_the_thief() throws Exception {
        props.setMode(SentinelProperties.Mode.ENFORCE);
        String key = token(get("10.0.0.1", "/.env").getContentAsString());

        MockHttpServletRequest req = request("10.9.9.9", "/api/v1/chat");
        req.addHeader("Authorization", "Bearer " + key);
        assertEquals(429, send(req).getStatus());
        assertEquals(Level.QUARANTINE, monitor.assess("10.9.9.9").level());
        assertTrue(events.get(events.size() - 1).contains(honeytokens.idOf("10.0.0.1")));
    }

    @Test
    void a_made_up_key_is_ignored() throws Exception {
        MockHttpServletRequest req = request("10.0.0.3", "/api/v1/chat");
        req.addHeader("X-Api-Key", "gs_live_" + "0".repeat(32));
        send(req);
        assertEquals(0, monitor.assess("10.0.0.3").score());
    }

    @Test
    void observe_mode_scores_but_never_refuses() throws Exception {
        monitor.record("10.0.0.4", ThreatSignal.HONEYTOKEN_USED);
        assertEquals(200, get("10.0.0.4", "/api/v1/chat").getStatus());
    }

    @Test
    void enforce_mode_sends_a_long_retry_after_on_every_route_but_health() throws Exception {
        props.setMode(SentinelProperties.Mode.ENFORCE);
        monitor.record("10.0.0.5", ThreatSignal.HONEYTOKEN_USED);
        for (String path : List.of("/", "/api/v1/chat", "/.env")) {
            var res = get("10.0.0.5", path);
            assertEquals(429, res.getStatus());
            assertTrue(Integer.parseInt(res.getHeader("Retry-After")) > 120);
        }
        assertEquals(200, get("10.0.0.5", "/actuator/health").getStatus());
        assertEquals(200, get("10.0.0.6", "/api/v1/chat").getStatus());
    }

    @Test
    void off_mode_serves_no_decoy() throws Exception {
        props.setMode(SentinelProperties.Mode.OFF);
        assertEquals("", get("10.0.0.7", "/.env").getContentAsString());
        assertTrue(events.isEmpty());
    }

    @Test
    void ipv6_addresses_of_one_network_count_as_one_caller() {
        assertEquals(CallerKey.of("2001:db8:1:2::1"), CallerKey.of("2001:db8:1:2:ffff::9"));
        assertNotEquals(CallerKey.of("2001:db8:1:2::1"), CallerKey.of("2001:db8:1:3::1"));
    }

    private static String token(String body) {
        var m = Pattern.compile("gs_live_[0-9a-f]{32}").matcher(body);
        assertTrue(m.find(), body);
        return m.group();
    }

    private MockHttpServletResponse get(String address, String path) throws Exception {
        return send(request(address, path));
    }

    private static MockHttpServletRequest request(String address, String path) {
        MockHttpServletRequest req = new MockHttpServletRequest("GET", path);
        req.setServletPath(path);
        req.setRemoteAddr(address);
        return req;
    }

    private MockHttpServletResponse send(MockHttpServletRequest req) throws Exception {
        MockHttpServletResponse res = new MockHttpServletResponse();
        filter.doFilter(req, res, (q, r) -> ((HttpServletResponse) r).setStatus(200));
        return res;
    }
}
