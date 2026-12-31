package httpapi

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/hat/genaishield/audit-service/internal/store"
	"github.com/hat/genaishield/audit-service/internal/threat"
)

// settings are the detection thresholds, shared with the write path.
var settings = threat.Defaults()

// ThreatReader is the read port the suspects handler needs.
type ThreatReader interface {
	All(ctx context.Context) ([]store.CallerState, error)
}

// ThreatRemover is the write port the release handler needs.
type ThreatRemover interface {
	Remove(ctx context.Context, caller string) (bool, error)
}

// assessment is one caller's current standing, shaped like the Java ThreatMonitor.Assessment.
type assessment struct {
	Caller           string         `json:"caller"`
	Score            int            `json:"score"`
	Level            string         `json:"level"`
	QuarantinedUntil *string        `json:"quarantinedUntil"`
	Signals          map[string]int `json:"signals"`
}

// Sentinel serves GET /actuator/sentinel: the current suspects. OPS only, and global, not per
// tenant, exactly like the Java endpoint.
type Sentinel struct {
	reader ThreatReader
}

// NewSentinel builds the suspects handler.
func NewSentinel(reader ThreatReader) *Sentinel {
	return &Sentinel{reader: reader}
}

func (h *Sentinel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	states, err := h.reader.All(r.Context())
	if err != nil {
		http.Error(w, "sentinel read failed", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	suspects := []assessment{}
	for _, cs := range states {
		a := settings.Assess(cs.Caller, cs.State, now)
		if a.Score > 0 || a.Level == "QUARANTINE" {
			suspects = append(suspects, toJSON(a))
		}
	}
	// Highest score first; ties keep the read order (scored_at DESC), like Java's stable sort.
	sort.SliceStable(suspects, func(i, j int) bool { return suspects[i].Score > suspects[j].Score })
	writeJSON(w, http.StatusOK, map[string]any{"suspects": suspects})
}

func toJSON(a threat.Assessment) assessment {
	var until *string
	if a.QuarantinedUntil != nil {
		str := FormatInstant(*a.QuarantinedUntil)
		until = &str
	}
	signals := a.Signals
	if signals == nil {
		signals = map[string]int{}
	}
	return assessment{Caller: a.Caller, Score: a.Score, Level: a.Level, QuarantinedUntil: until, Signals: signals}
}

// SentinelRelease serves POST /actuator/sentinel/{caller}: clears a caller's score and quarantine.
type SentinelRelease struct {
	remover ThreatRemover
}

// NewSentinelRelease builds the release handler.
func NewSentinelRelease(remover ThreatRemover) *SentinelRelease {
	return &SentinelRelease{remover: remover}
}

func (h *SentinelRelease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	caller := r.PathValue("caller")
	released, err := h.remover.Remove(r.Context(), caller)
	if err != nil {
		http.Error(w, "release failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"caller": caller, "released": released})
}
