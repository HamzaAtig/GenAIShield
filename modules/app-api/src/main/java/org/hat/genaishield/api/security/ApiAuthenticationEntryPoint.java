package org.hat.genaishield.api.security;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.hat.genaishield.api.sentinel.RequestSignals;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.web.AuthenticationEntryPoint;

import java.io.IOException;

/** Same short answer for every refusal: the reason would help someone who forges tokens. */
public class ApiAuthenticationEntryPoint implements AuthenticationEntryPoint {

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
            throws IOException {
        if (isForged(request, ex)) {
            RequestSignals.report(request, ThreatSignal.FORGED_TOKEN, "signature or algorithm refused");
        }
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setHeader("WWW-Authenticate", request.getHeader("Authorization") == null
                ? "Bearer" : "Bearer error=\"invalid_token\"");
        response.setContentType("application/json");
        response.getWriter().write("{\"error\":\"unauthorized\"}");
    }

    /** An expired token is a normal event, and "Bearer undefined" is a client bug. A bad signature is neither. */
    private static boolean isForged(HttpServletRequest request, AuthenticationException ex) {
        String header = request.getHeader("Authorization");
        return ex.getCause() instanceof BadJwtException
                && !(ex.getCause() instanceof JwtValidationException)
                && header != null && header.chars().filter(c -> c == '.').count() == 2;
    }
}
