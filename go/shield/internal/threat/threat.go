// Package threat is the detection domain, ported from the Java ThreatMonitor. It adds up what a
// caller does over time, decays the score, and quarantines a caller that crosses the threshold.
// It is the single source of the decay, the thresholds and the signal weights, used by the read
// path (sentinel) and the write path (record) alike.
package threat

import (
	"math"
	"time"
)

const maxScore = 100

// weights are the ThreatSignal weights from the Java enum, 0 to 100. A heavier signal says more
// about intent. Zero means the event is our own defect, not the caller's, and never penalizes it.
var weights = map[string]int{
	"HONEYTOKEN_USED": 100, "DECOY_OPENED": 40, "PROMPT_LEAK": 30, "PATH_SWEEP": 30,
	"SCANNER_PATH": 25, "FORGED_TOKEN": 25, "FORGED_INPUT": 25, "POISONED_DOCUMENT": 20,
	"BLOCKED_PROMPT": 15, "SCANNER_AGENT": 10, "UNGROUNDED_ANSWER": 0, "ISOLATION_MISMATCH": 0,
}

// Weight returns a signal's weight, 0 for an unknown name.
func Weight(signal string) int { return weights[signal] }

// Known reports whether the signal name is one this version understands.
func Known(signal string) bool { _, ok := weights[signal]; return ok }

// Settings are the thresholds and durations. Fixed in Java Settings.defaults().
type Settings struct {
	WatchScore      int
	QuarantineScore int
	HalfLife        time.Duration
	FirstQuarantine time.Duration
	MaxQuarantine   time.Duration
	// UnknownPathLimit is how many distinct refused paths in a window make a sweep.
	UnknownPathLimit int
	// MaxCallers bounds what one instance keeps in memory.
	MaxCallers int
}

// Defaults match Java ThreatMonitor.Settings.defaults().
func Defaults() Settings {
	return Settings{
		WatchScore:      30,
		QuarantineScore: 50,
		HalfLife:        10 * time.Minute,
		FirstQuarantine: 15 * time.Minute,
		MaxQuarantine:   24 * time.Hour,

		UnknownPathLimit: 20,
		MaxCallers:       10_000,
	}
}

// State is a caller's stored score and quarantine. The score is the one computed at ScoredAt.
type State struct {
	Score            float64
	ScoredAt         time.Time
	QuarantinedUntil *time.Time
	Quarantines      int
	Signals          map[string]int
}

// Level is the standing of a caller: NORMAL, WATCH or QUARANTINE.
type Level = string

// Assessment is a caller's current standing, after decay.
type Assessment struct {
	Caller           string
	Score            int
	Level            Level
	QuarantinedUntil *time.Time
	Signals          map[string]int
}

// Decayed is the score at now, halving every half-life since it was scored.
func (s Settings) Decayed(st *State, now time.Time) float64 {
	if st == nil || st.ScoredAt.IsZero() {
		return 0
	}
	halfLives := float64(now.Sub(st.ScoredAt).Milliseconds()) / float64(s.HalfLife.Milliseconds())
	if halfLives < 0 {
		halfLives = 0
	}
	return st.Score * math.Pow(0.5, halfLives)
}

// Assess is the caller's standing now: the decayed score rounded, the level, and the quarantine
// when it is still in force. Matches Java ThreatMonitor.assess.
func (s Settings) Assess(caller string, st State, now time.Time) Assessment {
	score := int(math.Floor(s.Decayed(&st, now) + 0.5))
	quarantined := st.QuarantinedUntil != nil && now.Before(*st.QuarantinedUntil)
	level := "NORMAL"
	if quarantined {
		level = "QUARANTINE"
	} else if score >= s.WatchScore {
		level = "WATCH"
	}
	var until *time.Time
	if quarantined {
		until = st.QuarantinedUntil
	}
	return Assessment{Caller: caller, Score: score, Level: level, QuarantinedUntil: until, Signals: copySignals(st.Signals)}
}

// Record is the next state after a signal, matching Java ThreatMonitor.record: decay the current
// score, add the signal weight (capped at 100), count the signal, and, when the signal counts and
// the score reaches the quarantine threshold and the caller is not already quarantined, start a
// quarantine that doubles with each past one and is capped.
func (s Settings) Record(current *State, signal string, now time.Time) State {
	score := s.Decayed(current, now) + float64(Weight(signal))
	if score > maxScore {
		score = maxScore
	}
	signals := map[string]int{}
	var quarantinedUntil *time.Time
	quarantines := 0
	if current != nil {
		for name, count := range current.Signals {
			signals[name] = count
		}
		quarantinedUntil = current.QuarantinedUntil
		quarantines = current.Quarantines
	}
	signals[signal]++

	stillQuarantined := quarantinedUntil != nil && now.Before(*quarantinedUntil)
	if Weight(signal) > 0 && score >= float64(s.QuarantineScore) && !stillQuarantined {
		shift := quarantines
		if shift > 10 {
			shift = 10
		}
		d := s.FirstQuarantine * time.Duration(int64(1)<<uint(shift))
		if d > s.MaxQuarantine {
			d = s.MaxQuarantine
		}
		until := now.Add(d)
		quarantinedUntil = &until
		quarantines++
	}
	return State{Score: score, ScoredAt: now, QuarantinedUntil: quarantinedUntil, Quarantines: quarantines, Signals: signals}
}

func copySignals(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
