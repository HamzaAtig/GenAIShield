package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hat/genaishield/audit-service/internal/store"
	"github.com/hat/genaishield/audit-service/internal/threat"
)

type fakeThreat struct {
	states  []store.CallerState
	removed bool
}

func (f *fakeThreat) All(_ context.Context) ([]store.CallerState, error) { return f.states, nil }
func (f *fakeThreat) Remove(_ context.Context, _ string) (bool, error)   { return f.removed, nil }

func TestAssessDecayAndLevel(t *testing.T) {
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)

	// Fresh score, no decay: stays, and 50 >= 30 is WATCH.
	a := settings.Assess("c", threat.State{Score: 50, ScoredAt: now}, now)
	if a.Score != 50 || a.Level != "WATCH" || a.QuarantinedUntil != nil {
		t.Errorf("fresh wrong: %+v", a)
	}
	// One half-life old: halves to 40.
	a = settings.Assess("c", threat.State{Score: 80, ScoredAt: now.Add(-10 * time.Minute)}, now)
	if a.Score != 40 {
		t.Errorf("decay wrong: %d", a.Score)
	}
	// Below the watch threshold: NORMAL.
	a = settings.Assess("c", threat.State{Score: 10, ScoredAt: now}, now)
	if a.Level != "NORMAL" {
		t.Errorf("want NORMAL, got %s", a.Level)
	}
	// Quarantined: level is QUARANTINE whatever the score, and the time is reported.
	until := now.Add(time.Hour)
	a = settings.Assess("c", threat.State{Score: 5, ScoredAt: now, QuarantinedUntil: &until}, now)
	if a.Level != "QUARANTINE" || a.QuarantinedUntil == nil {
		t.Errorf("quarantine wrong: %+v", a)
	}
}

func TestSentinelSuspectsFilterAndSort(t *testing.T) {
	now := time.Now()
	until := now.Add(time.Hour)
	reader := &fakeThreat{states: []store.CallerState{
		{Caller: "a", State: threat.State{Score: 50, ScoredAt: now}},                          // WATCH, kept
		{Caller: "b", State: threat.State{Score: 0, ScoredAt: now.Add(-48 * time.Hour)}},      // NORMAL score 0, dropped
		{Caller: "c", State: threat.State{Score: 0, ScoredAt: now, QuarantinedUntil: &until}}, // QUARANTINE, kept
		{Caller: "d", State: threat.State{Score: 70, ScoredAt: now}},                          // WATCH, kept
	}}
	rec := httptest.NewRecorder()
	NewSentinel(reader).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actuator/sentinel", nil))

	var out struct {
		Suspects []assessment `json:"suspects"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if len(out.Suspects) != 3 {
		t.Fatalf("expected 3 suspects (b dropped), got %d: %s", len(out.Suspects), rec.Body.String())
	}
	// Highest score first: d(70), a(50), c(0 but quarantined).
	if out.Suspects[0].Caller != "d" || out.Suspects[1].Caller != "a" || out.Suspects[2].Caller != "c" {
		t.Errorf("order wrong: %v", []string{out.Suspects[0].Caller, out.Suspects[1].Caller, out.Suspects[2].Caller})
	}
}

func TestSentinelSuspectsEmpty(t *testing.T) {
	rec := httptest.NewRecorder()
	NewSentinel(&fakeThreat{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actuator/sentinel", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"suspects":[]}` {
		t.Errorf("empty suspects wrong: %s", rec.Body.String())
	}
}

func TestSentinelRelease(t *testing.T) {
	h := NewSentinelRelease(&fakeThreat{removed: true})
	req := httptest.NewRequest(http.MethodPost, "/actuator/sentinel/agent-9", nil)
	req.SetPathValue("caller", "agent-9")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var out struct {
		Caller   string `json:"caller"`
		Released bool   `json:"released"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.Caller != "agent-9" || !out.Released {
		t.Errorf("release wrong: %s", rec.Body.String())
	}
}
