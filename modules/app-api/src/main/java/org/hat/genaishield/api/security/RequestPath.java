package org.hat.genaishield.api.security;

import jakarta.servlet.http.HttpServletRequest;

/** Path as the application routes it: decoded and normalized. The raw URI can be written in many ways. */
public final class RequestPath {

    private RequestPath() {
    }

    public static String of(HttpServletRequest request) {
        String path = request.getServletPath() + (request.getPathInfo() == null ? "" : request.getPathInfo());
        return path.isEmpty() ? request.getRequestURI() : path;
    }
}
