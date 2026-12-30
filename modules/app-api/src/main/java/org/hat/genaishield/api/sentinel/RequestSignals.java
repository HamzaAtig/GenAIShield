package org.hat.genaishield.api.sentinel;

import jakarta.servlet.http.HttpServletRequest;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.ports.out.ThreatSignalPort;
import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import java.util.ArrayList;
import java.util.List;

/** Keeps the signals of a use case on the current request. SentinelFilter knows the caller and scores them. */
@Component
public class RequestSignals implements ThreatSignalPort {

    record Entry(ThreatSignal signal, String detail) {
    }

    private static final String KEY = RequestSignals.class.getName();

    @Override
    public void report(ThreatSignal signal, String detail) {
        RequestAttributes request = RequestContextHolder.getRequestAttributes();
        if (request == null) return;
        @SuppressWarnings("unchecked")
        List<Entry> entries = (List<Entry>) request.getAttribute(KEY, RequestAttributes.SCOPE_REQUEST);
        if (entries == null) {
            entries = new ArrayList<>();
            request.setAttribute(KEY, entries, RequestAttributes.SCOPE_REQUEST);
        }
        entries.add(new Entry(signal, detail));
    }

    public static void report(HttpServletRequest request, ThreatSignal signal, String detail) {
        List<Entry> entries = new ArrayList<>(of(request));
        entries.add(new Entry(signal, detail));
        request.setAttribute(KEY, entries);
    }

    @SuppressWarnings("unchecked")
    static List<Entry> of(HttpServletRequest request) {
        Object v = request.getAttribute(KEY);
        return v == null ? List.of() : (List<Entry>) v;
    }
}
