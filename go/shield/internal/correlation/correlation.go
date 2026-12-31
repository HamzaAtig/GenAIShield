// Package correlation gives every request an id, returned in X-Correlation-Id and written on
// each log line, so a failure reported by a client can be found in the log. It mirrors the Java
// CorrelationIdFilter: the id the client sent is kept, a missing one is generated.
package correlation

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/http"
	"strings"
)

// Header carries the id.
const Header = "X-Correlation-Id"

type ctxKey int

const idKey ctxKey = 0

// Middleware sets the id on the response and in the request context.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(Header)
		if strings.TrimSpace(id) == "" {
			id = newID()
		}
		w.Header().Set(Header, id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), idKey, id)))
	})
}

// ID reads the id of the current request, empty outside a request.
func ID(ctx context.Context) string {
	id, _ := ctx.Value(idKey).(string)
	return id
}

// newID returns a random UUID, version 4.
func newID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
