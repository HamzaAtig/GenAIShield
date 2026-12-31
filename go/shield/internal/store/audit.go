// Package store is the Postgres side of the service: audit events, tenant overrides and threat
// scores, in the tables the Java service uses, so both can run on one database during the
// migration. Each file is the counterpart of a Java Jdbc adapter.
package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hat/genaishield/shield/internal/audit"
)

// MaxLimit caps a query, like the Java adapter.
const MaxLimit = 1000

// Record is one audit event, shaped like the Java AuditQueryPort.AuditRecord.
type Record struct {
	At        time.Time
	TenantID  string
	UserID    string
	Roles     []string
	EventType string
	Data      map[string]any
}

// Query filters the events. A nil EventType does not constrain; an empty one matches nothing,
// like the Java adapter. Limit caps the result, newest first.
type Query struct {
	TenantID  string
	EventType *string
	Limit     int
}

// Audit reads the audit table.
type Audit struct {
	pool *pgxpool.Pool
}

// New builds a reader over the given pool.
func New(pool *pgxpool.Pool) *Audit {
	return &Audit{pool: pool}
}

// Recent returns the events matching the query, newest first. The query is always scoped to one
// tenant: the caller's own tenant, exactly as the Java endpoint scopes it.
func (a *Audit) Recent(ctx context.Context, q Query) ([]Record, error) {
	var sql strings.Builder
	sql.WriteString("SELECT at, tenant_id, user_id, roles, event_type, data FROM gs_audit_event WHERE tenant_id = $1")
	args := []any{q.TenantID}
	if q.EventType != nil {
		args = append(args, *q.EventType)
		sql.WriteString(" AND event_type = $" + strconv.Itoa(len(args)))
	}
	limit := q.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > MaxLimit {
		limit = MaxLimit
	}
	args = append(args, limit)
	sql.WriteString(" ORDER BY at DESC, id DESC LIMIT $" + strconv.Itoa(len(args)))

	rows, err := a.pool.Query(ctx, sql.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Record, 0, limit)
	for rows.Next() {
		var at time.Time
		var tenant, user, rolesJSON, eventType, dataJSON string
		if err := rows.Scan(&at, &tenant, &user, &rolesJSON, &eventType, &dataJSON); err != nil {
			return nil, err
		}
		out = append(out, Record{
			At:        at.UTC(),
			TenantID:  tenant,
			UserID:    user,
			Roles:     parseRoles(rolesJSON),
			EventType: eventType,
			Data:      parseData(dataJSON),
		})
	}
	return out, rows.Err()
}

// Append stores one event. The roles and the data are stored as JSON text, like the Java adapter.
func (a *Audit) Append(ctx context.Context, e audit.Event) error {
	roles := e.Actor.Roles
	if roles == nil {
		roles = []string{}
	}
	data := e.Data
	if data == nil {
		data = map[string]any{}
	}
	rolesJSON, err := json.Marshal(roles)
	if err != nil {
		return err
	}
	dataJSON, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = a.pool.Exec(ctx,
		"INSERT INTO gs_audit_event (at, tenant_id, user_id, roles, event_type, data) VALUES ($1, $2, $3, $4, $5, $6)",
		e.At.UTC(), e.Actor.TenantID, e.Actor.UserID, string(rolesJSON), e.EventType, string(dataJSON))
	return err
}

// parseRoles reads the stored JSON array of roles. An unreadable value gives no roles, never more,
// matching the Java adapter.
func parseRoles(text string) []string {
	var roles []string
	if err := json.Unmarshal([]byte(text), &roles); err != nil {
		return []string{}
	}
	if roles == nil {
		return []string{}
	}
	return roles
}

// parseData reads the stored JSON object of event data. An unreadable value gives an empty object.
func parseData(text string) map[string]any {
	var data map[string]any
	if err := json.Unmarshal([]byte(text), &data); err != nil {
		return map[string]any{}
	}
	if data == nil {
		return map[string]any{}
	}
	return data
}
