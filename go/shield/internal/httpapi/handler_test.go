package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hat/genaishield/shield/internal/auth"
	"github.com/hat/genaishield/shield/internal/store"
)

type fakeReader struct {
	got     store.Query
	records []store.Record
}

func (f *fakeReader) Recent(_ context.Context, q store.Query) ([]store.Record, error) {
	f.got = q
	return f.records, nil
}

func TestAuditHandlerContract(t *testing.T) {
	reader := &fakeReader{records: []store.Record{
		{
			At:       time.Date(2026, 12, 31, 8, 58, 44, 123_000_000, time.UTC),
			TenantID: "t1", UserID: "alice", Roles: []string{"OPS"},
			EventType: "login", Data: map[string]any{"ip": "127.0.0.1"},
		},
		{
			At:       time.Date(2026, 12, 31, 8, 57, 0, 0, time.UTC),
			TenantID: "t1", UserID: "bob", Roles: []string{"INGEST"},
			EventType: "ingest", Data: map[string]any{},
		},
	}}
	req := httptest.NewRequest(http.MethodGet, "/actuator/audit?eventType=login&limit=50", nil)
	req = req.WithContext(auth.WithTenant(context.Background(), "t1"))
	rec := httptest.NewRecorder()

	NewAudit(reader).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status %d", rec.Code)
	}
	if reader.got.TenantID != "t1" || reader.got.EventType == nil || *reader.got.EventType != "login" || reader.got.Limit != 50 {
		t.Fatalf("query not forwarded: %+v", reader.got)
	}
	var body struct {
		Count   int `json:"count"`
		Records []struct {
			At        string         `json:"at"`
			TenantID  string         `json:"tenantId"`
			UserID    string         `json:"userId"`
			Roles     []string       `json:"roles"`
			EventType string         `json:"eventType"`
			Data      map[string]any `json:"data"`
		} `json:"records"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if body.Count != 2 || len(body.Records) != 2 {
		t.Fatalf("count %d, records %d", body.Count, len(body.Records))
	}
	first := body.Records[0]
	if first.At != "2026-12-31T08:58:44.123Z" || first.UserID != "alice" || first.EventType != "login" {
		t.Errorf("first row wrong: %+v", first)
	}
	if len(first.Roles) != 1 || first.Roles[0] != "OPS" || first.Data["ip"] != "127.0.0.1" {
		t.Errorf("first row roles/data wrong: %+v", first)
	}
}

func TestAuditHandlerNoTenantIsEmpty(t *testing.T) {
	reader := &fakeReader{records: []store.Record{{TenantID: "t1"}}}
	req := httptest.NewRequest(http.MethodGet, "/actuator/audit", nil) // no tenant in context
	rec := httptest.NewRecorder()

	NewAudit(reader).ServeHTTP(rec, req)

	var body struct {
		Count   int   `json:"count"`
		Records []any `json:"records"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body.Count != 0 || len(body.Records) != 0 {
		t.Fatalf("expected empty, got count %d", body.Count)
	}
}

func TestParseLimit(t *testing.T) {
	for raw, want := range map[string]int{"": 100, "0": 100, "-5": 100, "25": 25, "2147483647": 2147483647} {
		if got, ok := parseLimit(raw); !ok || got != want {
			t.Errorf("parseLimit(%q) = %d %v, want %d", raw, got, ok, want)
		}
	}
	// Not a 32-bit integer: refused, like the Java parameter binding.
	for _, raw := range []string{"x", "1.5", "2147483648", "1e3", " 5"} {
		if _, ok := parseLimit(raw); ok {
			t.Errorf("parseLimit(%q) accepted", raw)
		}
	}
}
