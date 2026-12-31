// Package httpapi serves GET /actuator/audit with the same contract as the Java AuditEndpoint:
// the events of the caller's own tenant, newest first, in a flat shape a SIEM can ingest.
package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/hat/genaishield/audit-service/internal/auth"
	"github.com/hat/genaishield/audit-service/internal/store"
)

// Reader is the read port the handler needs. The Postgres store satisfies it; a test supplies a fake.
type Reader interface {
	Recent(ctx context.Context, q store.Query) ([]store.Record, error)
}

// Audit is the audit read handler.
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
	q := store.Query{
		TenantID:  tenant,
		EventType: r.URL.Query().Get("eventType"),
		Limit:     parseLimit(r.URL.Query().Get("limit")),
	}
	records, err := a.reader.Recent(r.Context(), q)
	if err != nil {
		http.Error(w, "audit read failed", http.StatusInternalServerError)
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

// parseLimit mirrors the Java default and guard: a value above zero is used, anything else gives 100.
func parseLimit(raw string) int {
	if raw == "" {
		return 100
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 100
	}
	return n
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
