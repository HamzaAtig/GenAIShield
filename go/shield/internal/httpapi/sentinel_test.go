package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hat/genaishield/shield/internal/threat"
)

type fakeMonitor struct {
	suspects []threat.Assessment
	released bool
	err      error
}

func (f *fakeMonitor) Suspects(context.Context) ([]threat.Assessment, error) {
	return f.suspects, f.err
}
func (f *fakeMonitor) Release(context.Context, string) (bool, error) { return f.released, f.err }

func TestSentinelSuspectsShape(t *testing.T) {
	until := time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)
	m := &fakeMonitor{suspects: []threat.Assessment{
		{Caller: "a", Score: 90, Level: "QUARANTINE", QuarantinedUntil: &until, Signals: map[string]int{"HONEYTOKEN_USED": 1}},
		{Caller: "b", Score: 50, Level: "WATCH"},
	}}
	rec := httptest.NewRecorder()
	NewSentinel(m).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actuator/sentinel", nil))
	want := `{"suspects":[{"caller":"a","score":90,"level":"QUARANTINE","quarantinedUntil":"2027-06-01T00:00:00Z","signals":{"HONEYTOKEN_USED":1}},` +
		`{"caller":"b","score":50,"level":"WATCH","quarantinedUntil":null,"signals":{}}]}`
	if strings.TrimSpace(rec.Body.String()) != want {
		t.Errorf("got  %s\nwant %s", rec.Body.String(), want)
	}
}

func TestSentinelSuspectsEmpty(t *testing.T) {
	rec := httptest.NewRecorder()
	NewSentinel(&fakeMonitor{}).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actuator/sentinel", nil))
	if strings.TrimSpace(rec.Body.String()) != `{"suspects":[]}` {
		t.Errorf("empty suspects wrong: %s", rec.Body.String())
	}
}

func TestSentinelRelease(t *testing.T) {
	h := NewSentinelRelease(&fakeMonitor{released: true})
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

// A failure of the store is a 500 with the fixed body, and nothing of the cause.
func TestFailureAnswersTheFixedBody(t *testing.T) {
	rec := httptest.NewRecorder()
	NewSentinel(&fakeMonitor{err: errors.New("pq: relation gs_threat_state does not exist")}).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/actuator/sentinel", nil))
	if rec.Code != 500 || strings.TrimSpace(rec.Body.String()) != `{"error":"internal_error","message":"Unexpected server error"}` {
		t.Errorf("got %d %s", rec.Code, rec.Body.String())
	}
}
