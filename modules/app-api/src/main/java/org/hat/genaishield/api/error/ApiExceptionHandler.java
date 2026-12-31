package org.hat.genaishield.api.error;

import jakarta.servlet.http.HttpServletRequest;
import org.hat.genaishield.api.sentinel.RequestSignals;
import org.hat.genaishield.core.detection.ThreatSignal;
import org.hat.genaishield.core.domain.ForgedInputException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.TypeMismatchException;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.multipart.MaxUploadSizeExceededException;
import org.springframework.web.multipart.MultipartException;
import org.springframework.web.multipart.support.MissingServletRequestPartException;
import org.springframework.web.servlet.resource.NoResourceFoundException;

import java.io.IOException;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Every failure of a request becomes a short JSON body. A body never names a class, a library, a
 * query or a path: an error is read by attackers too, and each detail tells them where to aim.
 * The detail goes to the log, next to the correlation id.
 */
@RestControllerAdvice
public class ApiExceptionHandler {

    private static final Logger LOG = LoggerFactory.getLogger(ApiExceptionHandler.class);

    /** A qualified class name, an exception name or the position a parser reports. */
    private static final Pattern INTERNAL = Pattern.compile(
            "\\b[a-z][a-z0-9_]*(\\.[a-z][a-z0-9_]*)+\\.[A-Z]|\\w+(Exception|Error)\\b|\\[Source:|\\bline: \\d|\\bat \\[");

    /** Known only from a forged request: same answer as any bad request, but the sentinel is told. */
    @ExceptionHandler(ForgedInputException.class)
    public ResponseEntity<Map<String, Object>> handleForgedInput(ForgedInputException ex, HttpServletRequest request) {
        RequestSignals.report(request, ThreatSignal.FORGED_INPUT, ex.getMessage());
        return handleBadRequest(ex);
    }

    @ExceptionHandler(NoResourceFoundException.class)
    public ResponseEntity<Map<String, Object>> handleNotFound() {
        return answer(HttpStatus.NOT_FOUND, "not_found", "Resource not found");
    }

    @ExceptionHandler(HttpRequestMethodNotSupportedException.class)
    public ResponseEntity<Map<String, Object>> handleMethod() {
        return answer(HttpStatus.METHOD_NOT_ALLOWED, "method_not_allowed", "Method not allowed");
    }

    /** A message written in this code base is kept. One written by a library or the JDK is not. */
    @ExceptionHandler(IllegalArgumentException.class)
    public ResponseEntity<Map<String, Object>> handleBadRequest(IllegalArgumentException ex) {
        return answer(HttpStatus.BAD_REQUEST, "bad_request", safeMessage(ex.getMessage()));
    }

    /**
     * A body that cannot be read or parsed, a missing part, a value of the wrong type. The parser
     * message is not sent: it holds the position in the input and the names of the classes involved.
     */
    @ExceptionHandler({HttpMessageNotReadableException.class, IOException.class, MissingServletRequestPartException.class,
            MultipartException.class, TypeMismatchException.class})
    public ResponseEntity<Map<String, Object>> handleUnreadable(Exception ex) {
        LOG.debug("Unreadable request: {}", ex.toString());
        return answer(HttpStatus.BAD_REQUEST, "bad_request", "Invalid request");
    }

    @ExceptionHandler(MaxUploadSizeExceededException.class)
    public ResponseEntity<Map<String, Object>> handleTooLarge() {
        return answer(HttpStatus.PAYLOAD_TOO_LARGE, "payload_too_large", "Request too large");
    }

    /**
     * Everything else. Spring says for its own exceptions which status they stand for (wrong media
     * type, missing parameter): the client made the mistake, so it gets a 4xx, with a fixed message.
     * Only a failure of the service itself is a 500, and it is the only one logged as an error.
     */
    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, Object>> handleUnexpected(Exception ex) {
        if (ex instanceof ErrorResponse known && known.getStatusCode().is4xxClientError()) {
            String error = switch (known.getStatusCode().value()) {
                case 404 -> "not_found";
                case 405 -> "method_not_allowed";
                case 406 -> "not_acceptable";
                case 413 -> "payload_too_large";
                case 415 -> "unsupported_media_type";
                default -> "bad_request";
            };
            return answer(known.getStatusCode(), error, "Invalid request");
        }
        LOG.error("Unexpected failure of a request", ex);
        return answer(HttpStatus.INTERNAL_SERVER_ERROR, "internal_error", "Unexpected server error");
    }

    /** Always JSON, whatever the caller asked for: an error it cannot be given in must still be an error. */
    private static ResponseEntity<Map<String, Object>> answer(HttpStatusCode status, String error, String message) {
        return ResponseEntity.status(status).contentType(MediaType.APPLICATION_JSON)
                .body(Map.of("error", error, "message", message));
    }

    static String safeMessage(String message) {
        return message == null || message.isBlank() || INTERNAL.matcher(message).find() ? "Invalid request" : message;
    }
}
