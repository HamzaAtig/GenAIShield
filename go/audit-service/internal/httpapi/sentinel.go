package httpapi

import (
	"context"
	"math"
	"net/http"
	"sort"
	"time"

	"github.com/hat/genaishield/audit-service/internal/store"
)

// Threat-monitor settings, fixed in Java ThreatMonitor.Settings.defaults(). Only the two the read
// path uses are kept here: the watch threshold and the score half-life.
const (
	threatWatchScore = 30
	threatHalfLife   = 10 * time.Minute
)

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
		a := assess(cs.Caller, cs.State, now)
		if a.Score > 0 || a.Level == "QUARANTINE" {
			suspects = append(suspects, a)
		}
	}
	// Highest score first; ties keep the read order (scored_at DESC), like Java's stable sort.
	sort.SliceStable(suspects, func(i, j int) bool { return suspects[i].Score > suspects[j].Score })
	writeJSON(w, http.StatusOK, map[string]any{"suspects": suspects})
}

func assess(caller string, s store.ThreatState, now time.Time) assessment {
	score := int(math.Floor(decayed(s.Score, s.ScoredAt, now) + 0.5))
	quarantined := s.QuarantinedUntil != nil && now.Before(*s.QuarantinedUntil)
	level := "NORMAL"
	if quarantined {
		level = "QUARANTINE"
	} else if score >= threatWatchScore {
		level = "WATCH"
	}
	var until *string
	if quarantined {
		str := FormatInstant(*s.QuarantinedUntil)
		until = &str
	}
	signals := s.Signals
	if signals == nil {
		signals = map[string]int{}
	}
	return assessment{Caller: caller, Score: score, Level: level, QuarantinedUntil: until, Signals: signals}
}

// decayed is the score at now, halving every half-life since it was scored. Matches Java
// ThreatMonitor.decayed, millisecond for millisecond.
func decayed(score float64, scoredAt, now time.Time) float64 {
	if scoredAt.IsZero() {
		return 0
	}
	halfLives := float64(now.Sub(scoredAt).Milliseconds()) / float64(threatHalfLife.Milliseconds())
	if halfLives < 0 {
		halfLives = 0
	}
	return score * math.Pow(0.5, halfLives)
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
