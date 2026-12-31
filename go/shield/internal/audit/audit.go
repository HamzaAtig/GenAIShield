// Package audit records what the service did and decided: one event per act, with who did it.
// Each event goes to the structured log, the record a SIEM consumes, and to the database, which
// the audit endpoint reads. It is the Go counterpart of the Java JsonAuditLogAdapter and
// JdbcAuditLogAdapter.
package audit

import (
	"context"
	"io"
	"log/slog"
	"sync/atomic"
	"time"
)

// Actor is who an event is attributed to.
type Actor struct {
	UserID   string
	TenantID string
	Roles    []string
}

// Sentinel is the actor of the events the detection writes itself.
var Sentinel = Actor{UserID: "sentinel", TenantID: "system", Roles: []string{}}

// Event is one audit event as stored.
type Event struct {
	At        time.Time
	Actor     Actor
	EventType string
	Data      map[string]any
}

// Writer stores an event. The database store satisfies it.
type Writer interface {
	Append(ctx context.Context, e Event) error
}

// Log is the write port the rest of the service uses.
type Log interface {
	LogEvent(ctx context.Context, actor Actor, eventType string, data map[string]any)
}

// Recorder writes each event to the structured log and to the writer. A row that cannot be
// written never fails the request: the log line is already out, and the loss is reported.
type Recorder struct {
	lines  *slog.Logger
	writer Writer
	now    func() time.Time
	lost   atomic.Int64
}

// NewRecorder builds the recorder. Lines go to out, one JSON object per line, with the field
// names the Java Logstash encoder uses, so a pipeline built on the Java log keeps working.
// A nil writer keeps the log only. A nil clock means time.Now.
func NewRecorder(out io.Writer, writer Writer, now func() time.Time) *Recorder {
	if now == nil {
		now = time.Now
	}
	handler := slog.NewJSONHandler(out, &slog.HandlerOptions{ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
		switch a.Key {
		case slog.TimeKey:
			a.Key = "@timestamp"
		case slog.MessageKey:
			a.Key = "message"
		}
		return a
	}})
	return &Recorder{lines: slog.New(handler).With("logger_name", "AUDIT"), writer: writer, now: now}
}

// Lost counts the events the database refused since the start. Zero in normal operation.
func (r *Recorder) Lost() int64 { return r.lost.Load() }

// LogEvent records one event.
func (r *Recorder) LogEvent(ctx context.Context, actor Actor, eventType string, data map[string]any) {
	if data == nil {
		data = map[string]any{}
	}
	roles := actor.Roles
	if roles == nil {
		roles = []string{}
	}
	// Event data first: it can never replace the identity fields.
	attrs := make([]any, 0, 2*len(data)+8)
	for k, v := range data {
		switch k {
		case "eventType", "tenantId", "userId", "roles":
			continue
		}
		attrs = append(attrs, k, v)
	}
	attrs = append(attrs, "eventType", eventType, "tenantId", actor.TenantID, "userId", actor.UserID, "roles", roles)
	r.lines.Info("audit", attrs...)

	if r.writer == nil {
		return
	}
	actor.Roles = roles
	// The request may be over when the event is written: the event must still be stored.
	err := r.writer.Append(context.WithoutCancel(ctx), Event{At: r.now(), Actor: actor, EventType: eventType, Data: data})
	if err != nil {
		n := r.lost.Add(1)
		// The first loss, then one in a hundred: a database outage must not flood the log.
		if n == 1 || n%100 == 0 {
			slog.Error("audit event not stored in the database", "lost", n, "error", err.Error())
		}
	}
}
