package threat

import (
	"testing"
	"time"
)

// These mirror the Java ThreatMonitorTest vectors, the reference for the write path (record has no
// HTTP surface). A fixed clock, the same signals, the same expected levels and durations.

func chain(s Settings, now *time.Time) func(signal string) Assessment {
	var st *State
	return func(signal string) Assessment {
		ns := s.Record(st, signal, *now)
		st = &ns
		return s.Assess("a", ns, *now)
	}
}

func TestOneRefusedIsNotAnAttackButASeriesIs(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	step := chain(s, &now)
	if step("BLOCKED_PROMPT").Level != "NORMAL" {
		t.Error("first refusal should be NORMAL")
	}
	if step("BLOCKED_PROMPT").Level != "WATCH" {
		t.Error("second should be WATCH")
	}
	step("BLOCKED_PROMPT")
	if step("BLOCKED_PROMPT").Level != "QUARANTINE" {
		t.Error("fourth should be QUARANTINE")
	}
}

func TestHoneytokenQuarantinesAtOnce(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	a := s.Assess("a", s.Record(nil, "HONEYTOKEN_USED", now), now)
	if a.Level != "QUARANTINE" || a.Score != 100 {
		t.Errorf("honeytoken wrong: %+v", a)
	}
}

func TestAgentThatThinksBetweenAttemptsIsStillCaught(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	var st *State
	for i := 0; i < 3; i++ {
		ns := s.Record(st, "BLOCKED_PROMPT", now)
		st = &ns
		if s.Assess("a", ns, now).Level == "QUARANTINE" {
			t.Fatalf("too early at i=%d", i)
		}
		now = now.Add(90 * time.Second)
	}
	ns := s.Record(st, "BLOCKED_PROMPT", now)
	if s.Assess("a", ns, now).Level != "QUARANTINE" {
		t.Error("the fourth attempt, even delayed, should quarantine")
	}
}

func TestRefusalsSpreadOverADayNeverAddUp(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	var st *State
	for i := 0; i < 20; i++ {
		ns := s.Record(st, "BLOCKED_PROMPT", now)
		st = &ns
		if s.Assess("a", ns, now).Level != "NORMAL" {
			t.Fatalf("one an hour should stay NORMAL, i=%d", i)
		}
		now = now.Add(time.Hour)
	}
}

func TestQuarantineDoublesAndIsCappedAtADay(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	var st *State
	quarantine := func() time.Duration {
		ns := s.Record(st, "HONEYTOKEN_USED", now)
		st = &ns
		d := ns.QuarantinedUntil.Sub(now)
		now = now.Add(d)
		if s.Assess("a", ns, now).Level == "QUARANTINE" {
			t.Fatal("quarantine should have ended")
		}
		return d
	}
	if quarantine() != 15*time.Minute {
		t.Error("first quarantine should be 15 min")
	}
	if quarantine() != 30*time.Minute {
		t.Error("second should double to 30 min")
	}
	for i := 0; i < 12; i++ {
		quarantine()
	}
	if quarantine() != 24*time.Hour {
		t.Error("should be capped at 24 h")
	}
}

func TestRequestsDuringQuarantineDoNotExtendIt(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	first := s.Record(nil, "HONEYTOKEN_USED", now)
	end := *first.QuarantinedUntil
	later := now.Add(60 * time.Second)
	again := s.Record(&first, "HONEYTOKEN_USED", later)
	if !again.QuarantinedUntil.Equal(end) {
		t.Errorf("quarantine must not be extended: %v vs %v", again.QuarantinedUntil, end)
	}
}

func TestOurOwnIsolationDefectNeverPenalizesTheCaller(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := Defaults()
	a := s.Assess("a", s.Record(nil, "ISOLATION_MISMATCH", now), now)
	if a.Score != 0 || a.Level != "NORMAL" {
		t.Errorf("a zero-weight signal should not score: %+v", a)
	}
}
