package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"

	"github.com/hat/genaishield/shield/internal/correlation"
)

// MaxJSONBody caps a JSON request body. The bodies this service reads are a few fields long.
const MaxJSONBody = 64 << 10

// Answer writes the short JSON body every failure gets, the shape of the Java ApiExceptionHandler.
// A body never names a type, a library, a query or a path: an error is read by attackers too.
// The detail goes to the log, next to the correlation id.
func Answer(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]any{"error": code, "message": message})
}

// NotFound is the answer for a path this service does not serve.
func NotFound(w http.ResponseWriter) {
	Answer(w, http.StatusNotFound, "not_found", "Resource not found")
}

// MethodNotAllowed is the answer for a known path asked with another method.
func MethodNotAllowed(w http.ResponseWriter) {
	Answer(w, http.StatusMethodNotAllowed, "method_not_allowed", "Method not allowed")
}

// TooLarge is the answer for a body over the limit.
func TooLarge(w http.ResponseWriter) {
	Answer(w, http.StatusRequestEntityTooLarge, "payload_too_large", "Request too large")
}

// InternalError logs the failure with the correlation id and answers 500 with a fixed message.
func InternalError(w http.ResponseWriter, r *http.Request, what string, err error) {
	slog.Error(what, "error", err.Error(), "correlationId", correlation.ID(r.Context()), "path", r.URL.Path)
	Answer(w, http.StatusInternalServerError, "internal_error", "Unexpected server error")
}

// badRequest is the answer for a body or a parameter that cannot be read or bound: a fixed
// message that gives nothing of the parser away. A value the registry refuses is reported with
// its own message instead (the endpoint answers before this shape applies).
func badRequest(w http.ResponseWriter) {
	Answer(w, http.StatusBadRequest, "bad_request", "Invalid request")
}

// arguments are the arguments of a write operation, by name, as raw JSON values.
type arguments map[string]json.RawMessage

// decodeArguments gathers the arguments of a write operation the way the Java actuator does: the
// fields of the JSON body, up to MaxJSONBody, then the query parameters, which win over the body.
// It binds them into v. An empty body is fine: every field is optional. Of a query parameter
// given twice, the first value counts. It answers the request itself on a failure and reports
// whether the handler may go on.
func decodeArguments(w http.ResponseWriter, r *http.Request, v any) (arguments, bool) {
	args := arguments{}
	if r.Body != nil {
		err := json.NewDecoder(http.MaxBytesReader(w, r.Body, MaxJSONBody)).Decode(&args)
		var tooLarge *http.MaxBytesError
		switch {
		case err == nil || errors.Is(err, io.EOF):
		case errors.As(err, &tooLarge):
			TooLarge(w)
			return nil, false
		default:
			badRequest(w)
			return nil, false
		}
	}
	if args == nil {
		args = arguments{}
	}
	for name, values := range r.URL.Query() {
		if len(values) == 0 {
			continue
		}
		quoted, _ := json.Marshal(values[0])
		args[name] = quoted
	}
	merged, err := json.Marshal(args)
	if err == nil {
		err = json.Unmarshal(merged, v)
	}
	if err != nil {
		badRequest(w)
		return nil, false
	}
	return args, true
}

// selector is the value of a path selector such as {tenantId}. The Java actuator lets an argument
// of the same name, in the body or the query, replace the one of the path. The handlers check the
// caller against the value that is used, so this opens nothing: it is kept for the same answers.
func (a arguments) selector(name, fromPath string) string {
	raw, ok := a[name]
	if !ok || isNull(raw) {
		return fromPath
	}
	if s, isText := text(raw); isText {
		return s
	}
	return string(raw)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
