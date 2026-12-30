package org.hat.genaishield.api.sentinel;

import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.Filter;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.hat.genaishield.api.security.RequestPath;
import org.hat.genaishield.api.security.TokenActor;
import org.hat.genaishield.core.detection.ThreatMonitor;
import org.hat.genaishield.core.detection.ThreatMonitor.Assessment;
import org.hat.genaishield.core.detection.ThreatMonitor.Level;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.ActorContext;
import org.hat.genaishield.core.domain.Identity;
import org.hat.genaishield.core.ports.out.AuditLogPort;
import org.springframework.web.filter.OncePerRequestFilter;
import org.springframework.web.util.ContentCachingRequestWrapper;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Recognizes an automated attack from what a caller does across requests.
 * Acts done with a valid token count for the account, all others for the network address.
 */
public class SentinelFilter extends OncePerRequestFilter {

    private static final int INSPECTED_BODY_BYTES = 64 * 1024;
    private static final ActorContext SENTINEL = new ActorContext(new Identity("sentinel", "system"), Set.of());
    private static final Pattern SCANNER_AGENT = Pattern.compile(
            "(?i)\\b(artex|sqlmap|nuclei|nikto|ffuf|gobuster|dirsearch|feroxbuster|wpscan|zgrab|masscan|nmap|bbot)\\b");

    private final SentinelProperties props;
    private final ThreatMonitor monitor;
    private final Honeytokens honeytokens;
    private final AuditLogPort audit;
    private final MeterRegistry metrics;

    public SentinelFilter(SentinelProperties props, ThreatMonitor monitor, Honeytokens honeytokens,
                          AuditLogPort audit, MeterRegistry metrics) {
        this.props = props;
        this.monitor = monitor;
        this.honeytokens = honeytokens;
        this.audit = audit;
        this.metrics = metrics;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest original, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = RequestPath.of(original);
        // The health probe must keep working, whoever shares its address.
        if (props.getMode() == SentinelProperties.Mode.OFF || "/actuator/health".equals(path)) {
            chain.doFilter(original, response);
            return;
        }

        String caller = CallerKey.of(original.getRemoteAddr());
        if (refuseIfQuarantined(caller, response)) return;

        inspectHeaders(caller, original);
        // The request that crosses the limit is refused too.
        if (refuseIfQuarantined(caller, response)) return;

        if ("GET".equals(original.getMethod())) {
            Optional<Decoys.Page> page = Decoys.page(path, honeytokens.issueFor(caller));
            if (page.isPresent()) {
                note(caller, monitor.record(caller, ThreatSignal.DECOY_OPENED), ThreatSignal.DECOY_OPENED,
                        path + " token=" + honeytokens.idOf(caller));
                byte[] body = page.get().body().getBytes(StandardCharsets.UTF_8);
                response.setContentType(page.get().contentType());
                response.setContentLength(body.length);
                response.getOutputStream().write(body);
                return;
            }
        }
        if (Decoys.isScannerPath(path)) {
            record(caller, ThreatSignal.SCANNER_PATH, path);
        }

        ContentCachingRequestWrapper request = new ContentCachingRequestWrapper(original, INSPECTED_BODY_BYTES);
        try {
            chain.doFilter(request, response);
        } finally {
            // Known only now: the token was read further down the chain.
            String author = TokenActor.currentAccount().orElse(caller);
            RequestSignals.of(request).forEach(e -> record(author, e.signal(), e.detail()));
            honeytokens.findIn(new String(request.getContentAsByteArray(), StandardCharsets.UTF_8))
                    .ifPresent(id -> record(author, ThreatSignal.HONEYTOKEN_USED, "body token=" + id));
            // Without a token every path answers 401, known or not.
            if (Set.of(401, 403, 404).contains(response.getStatus())) {
                monitor.unknownPath(author, path)
                        .ifPresent(a -> note(author, a, ThreatSignal.PATH_SWEEP, "last=" + path));
            }
        }
    }

    /** Refuses a quarantined account wherever it connects from, without touching others at the same address. */
    public Filter accountGate() {
        return new OncePerRequestFilter() {
            @Override
            protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
                    throws ServletException, IOException {
                Optional<String> account = TokenActor.currentAccount();
                if (account.isPresent() && refuseIfQuarantined(account.get(), response)) return;
                chain.doFilter(request, response);
            }
        };
    }

    private void inspectHeaders(String caller, HttpServletRequest request) {
        String agent = request.getHeader("User-Agent");
        if (agent != null) {
            var m = SCANNER_AGENT.matcher(agent);
            if (m.find()) {
                String tool = m.group(1).toLowerCase(Locale.ROOT);
                monitor.recordOnce(caller, ThreatSignal.SCANNER_AGENT, tool)
                        .ifPresent(a -> note(caller, a, ThreatSignal.SCANNER_AGENT, tool));
            }
        }

        for (String name : Collections.list(request.getHeaderNames())) {
            for (String value : Collections.list(request.getHeaders(name))) {
                honeytokens.findIn(value).ifPresent(id ->
                        record(caller, ThreatSignal.HONEYTOKEN_USED, "header token=" + id));
            }
        }
        honeytokens.findIn(decode(request.getQueryString())).ifPresent(id ->
                record(caller, ThreatSignal.HONEYTOKEN_USED, "query token=" + id));
    }

    private boolean refuseIfQuarantined(String caller, HttpServletResponse response) throws IOException {
        if (props.getMode() != SentinelProperties.Mode.ENFORCE) return false;
        Assessment a = monitor.assess(caller);
        if (a.level() != Level.QUARANTINE) return false;

        // Same body as the ordinary rate limit: it tells nothing about the detection.
        // A long Retry-After on every route is what ARTEX takes for a ban, and it then stops by itself.
        long seconds = Math.max(1, Duration.between(Instant.now(), a.quarantinedUntil()).toSeconds());
        response.setStatus(429);
        response.setHeader("Retry-After", String.valueOf(seconds));
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"rate_limit_exceeded\"}");
        return true;
    }

    private void record(String caller, ThreatSignal signal, String detail) {
        note(caller, monitor.record(caller, signal), signal, detail);
    }

    private void note(String caller, Assessment a, ThreatSignal signal, String detail) {
        metrics.counter("genaishield.sentinel.signals", "signal", signal.name()).increment();
        audit.logEvent(SENTINEL, "sentinel.signal", Map.of(
                "caller", caller,
                "signal", signal.name(),
                "detail", detail.length() > 200 ? detail.substring(0, 200) : detail,
                "score", a.score(),
                "threatLevel", a.level().name(),
                "mode", props.getMode().name()
        ));
    }

    private static String decode(String query) {
        if (query == null) return null;
        try {
            return URLDecoder.decode(query, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return query;
        }
    }
}
