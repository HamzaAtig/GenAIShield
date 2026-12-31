// Package httpapi holds the endpoint handlers, each with the contract of its Java endpoint, and
// the JSON answers they share.
package httpapi

import (
	"context"
	"net/http"
	"strconv"

	"github.com/hat/genaishield/shield/internal/auth"
	"github.com/hat/genaishield/shield/internal/store"
)

// Reader is the read port the handler needs. The Postgres store satisfies it; a test supplies a fake.
type Reader interface {
	Recent(ctx context.Context, q store.Query) ([]store.Record, error)
}

// Audit serves GET /actuator/audit, like the Java AuditEndpoint: the events of the caller's own
// tenant, newest first, in a flat shape a SIEM can ingest.
type Audit struct {
	reader Reader
}

// NewAudit builds the handler over a reader.
func NewAudit(reader Reader) *Audit {
	return &Audit{reader: reader}
}

// ServeHTTP answers the query. The tenant comes from the token, never from a parameter, so an OPS
// of one tenant cannot read another tenant. No tenant gives an empty result, like the Java endpoint.
func (a *Audit) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenant := auth.Tenant(r.Context())
	if tenant == "" {
		writeJSON(w, http.StatusOK, map[string]any{"count": 0, "records": []any{}})
		return
	}
	params := r.URL.Query()
	limit, ok := parseLimit(params.Get("limit"))
	if !ok {
		badRequest(w)
		return
	}
	q := store.Query{TenantID: tenant, Limit: limit}
	if params.Has("eventType") {
		eventType := params.Get("eventType")
		q.EventType = &eventType
	}
	records, err := a.reader.Recent(r.Context(), q)
	if err != nil {
		InternalError(w, r, "audit read failed", err)
		return
	}
	rows := make([]map[string]any, 0, len(records))
	for _, rec := range records {
		rows = append(rows, map[string]any{
			"at":        FormatInstant(rec.At),
			"tenantId":  rec.TenantID,
			"userId":    rec.UserID,
			"roles":     rec.Roles,
			"eventType": rec.EventType,
			"data":      rec.Data,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": len(rows), "records": rows})
}

// parseLimit mirrors the Java parameter: absent gives 100, a value above zero is used, zero or
// less gives 100, and a value that is not a 32-bit integer is refused.
func parseLimit(raw string) (int, bool) {
	if raw == "" {
		return 100, true
	}
	n, err := strconv.ParseInt(raw, 10, 32)
	if err != nil {
		return 0, false
	}
	if n <= 0 {
		return 100, true
	}
	return int(n), true
}
