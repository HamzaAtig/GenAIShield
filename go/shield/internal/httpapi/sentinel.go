package httpapi

import (
	"context"
	"net/http"

	"github.com/hat/genaishield/shield/internal/threat"
)

// Suspects is the read port the suspects handler needs. The threat monitor satisfies it.
type Suspects interface {
	Suspects(ctx context.Context) ([]threat.Assessment, error)
}

// Releaser is the write port the release handler needs.
type Releaser interface {
	Release(ctx context.Context, caller string) (bool, error)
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
	reader Suspects
}

// NewSentinel builds the suspects handler.
func NewSentinel(reader Suspects) *Sentinel {
	return &Sentinel{reader: reader}
}

func (h *Sentinel) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	found, err := h.reader.Suspects(r.Context())
	if err != nil {
		InternalError(w, r, "sentinel read failed", err)
		return
	}
	suspects := make([]assessment, 0, len(found))
	for _, a := range found {
		suspects = append(suspects, toJSON(a))
	}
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
	remover Releaser
}

// NewSentinelRelease builds the release handler.
func NewSentinelRelease(remover Releaser) *SentinelRelease {
	return &SentinelRelease{remover: remover}
}

func (h *SentinelRelease) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var none struct{}
	args, ok := decodeArguments(w, r, &none)
	if !ok {
		return
	}
	caller := args.selector("caller", r.PathValue("caller"))
	released, err := h.remover.Release(r.Context(), caller)
	if err != nil {
		InternalError(w, r, "release failed", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"caller": caller, "released": released})
}
