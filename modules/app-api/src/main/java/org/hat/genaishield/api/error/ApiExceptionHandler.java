package org.hat.genaishield.api.error;

import jakarta.servlet.http.HttpServletRequest;
import org.hat.genaishield.api.sentinel.RequestSignals;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.ForgedInputException;
import org.springframework.http.HttpStatus;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.support.MissingServletRequestPartException;

import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.io.IOException;
import java.util.Map;

@RestControllerAdvice
public class ApiExceptionHandler {

    /** Known only from a forged request: same answer as any bad request, but the sentinel is told. */
    @ExceptionHandler(ForgedInputException.class)
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, Object> handleForgedInput(ForgedInputException ex, HttpServletRequest request) {
        RequestSignals.report(request, ThreatSignal.FORGED_INPUT, ex.getMessage());
        return handleBadRequest(ex);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    @ResponseStatus(HttpStatus.NOT_FOUND)
    public Map<String, Object> handleNotFound() {
        return Map.of("error", "not_found", "message", "Resource not found");
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    @ResponseStatus(HttpStatus.METHOD_NOT_ALLOWED)
    public Map<String, Object> handleMethod() {
        return Map.of("error", "method_not_allowed", "message", "Method not allowed");
    }

    @ExceptionHandler({IllegalArgumentException.class, IOException.class, MissingServletRequestPartException.class})
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    public Map<String, Object> handleBadRequest(Exception ex) {
        return Map.of(
                "error", "bad_request",
                "message", ex.getMessage() == null ? "Invalid request" : ex.getMessage()
        );
    }

    @ExceptionHandler(Exception.class)
    @ResponseStatus(HttpStatus.INTERNAL_SERVER_ERROR)
    public Map<String, Object> handleUnexpected(Exception ex) {
        return Map.of(
                "error", "internal_error",
                "message", "Unexpected server error"
        );
    }
}
