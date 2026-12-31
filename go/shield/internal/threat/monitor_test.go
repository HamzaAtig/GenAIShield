package threat

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"
)

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *clock { return &clock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)} }

var ctx = context.Background()

func TestRecordOnceCountsOncePerWindow(t *testing.T) {
	c := newClock()
	m := NewMonitor(Defaults(), NewMemory(100), 0, c.now)
	if _, first := m.RecordOnce(ctx, "a", "SCANNER_AGENT", "sqlmap"); !first {
		t.Fatal("first sighting not recorded")
	}
	for i := 0; i < 50; i++ {
		if _, again := m.RecordOnce(ctx, "a", "SCANNER_AGENT", "sqlmap"); again {
			t.Fatal("the same key counted twice in one window")
		}
	}
	if m.Assess(ctx, "a").Score != 10 {
		t.Fatalf("score %d, want 10", m.Assess(ctx, "a").Score)
	}
	// Another key counts, another caller counts.
	if _, first := m.RecordOnce(ctx, "a", "SCANNER_AGENT", "nuclei"); !first {
		t.Fatal("a second tool should count")
	}
	if _, first := m.RecordOnce(ctx, "b", "SCANNER_AGENT", "sqlmap"); !first {
		t.Fatal("another caller should count")
	}
	// A new window starts after the half-life.
	c.advance(Defaults().HalfLife + time.Second)
	if _, first := m.RecordOnce(ctx, "a", "SCANNER_AGENT", "sqlmap"); !first {
		t.Fatal("a new window should count again")
	}
}

func TestUnknownPathsBecomeASweep(t *testing.T) {
	c := newClock()
	m := NewMonitor(Defaults(), NewMemory(100), 0, c.now)
	// The same path asked many times is not a sweep.
	for i := 0; i < 100; i++ {
		if _, swept := m.UnknownPath(ctx, "a", "/favicon.ico"); swept {
			t.Fatal("one path is not a sweep")
		}
	}
	// Nineteen more distinct paths reach the limit of twenty.
	for i := 0; i < 18; i++ {
		if _, swept := m.UnknownPath(ctx, "a", "/p"+strconv.Itoa(i)); swept {
			t.Fatalf("too early at %d", i)
		}
	}
	a, swept := m.UnknownPath(ctx, "a", "/last")
	if !swept || a.Score != 30 || a.Level != "WATCH" {
		t.Fatalf("sweep not recorded: %v %+v", swept, a)
	}
	// The count starts again.
	if _, swept := m.UnknownPath(ctx, "a", "/again"); swept {
		t.Fatal("the count did not restart")
	}
}

func TestSuspectsFilterAndOrder(t *testing.T) {
	c := newClock()
	store := NewMemory(100)
	m := NewMonitor(Defaults(), store, 0, c.now)
	m.Record(ctx, "watch", "DECOY_OPENED")      // 40
	m.Record(ctx, "zero", "ISOLATION_MISMATCH") // 0, never a suspect
	m.Record(ctx, "jailed", "HONEYTOKEN_USED")  // 100, quarantined
	m.Record(ctx, "low", "SCANNER_AGENT")       // 10
	got, err := m.Suspects(ctx)
	if err != nil || len(got) != 3 {
		t.Fatalf("suspects: %d %v", len(got), err)
	}
	if got[0].Caller != "jailed" || got[1].Caller != "watch" || got[2].Caller != "low" {
		t.Fatalf("order wrong: %s %s %s", got[0].Caller, got[1].Caller, got[2].Caller)
	}
	// A day later the scores are gone, the quarantine too.
	c.advance(25 * time.Hour)
	if got, _ := m.Suspects(ctx); len(got) != 0 {
		t.Fatalf("still %d suspects a day later", len(got))
	}
}

// Another instance quarantines a caller. This one sees it once its cached read is too old.
func TestCacheBoundsTheTimeToSeeAnotherInstance(t *testing.T) {
	c := newClock()
	store := NewMemory(100)
	here := NewMonitor(Defaults(), store, 5*time.Second, c.now)
	elsewhere := NewMonitor(Defaults(), store, 5*time.Second, c.now)

	if here.Assess(ctx, "a").Level != "NORMAL" {
		t.Fatal("should start NORMAL")
	}
	elsewhere.Record(ctx, "a", "HONEYTOKEN_USED")
	if here.Assess(ctx, "a").Level != "NORMAL" {
		t.Fatal("the cached read should still be served")
	}
	c.advance(6 * time.Second)
	if here.Assess(ctx, "a").Level != "QUARANTINE" {
		t.Fatal("the quarantine should be seen after the cache time")
	}
	// A release here is seen here at once.
	if released, _ := here.Release(ctx, "a"); !released {
		t.Fatal("not released")
	}
	if here.Assess(ctx, "a").Level != "NORMAL" {
		t.Fatal("release not seen")
	}
}

type brokenStore struct{ Store }

var errDown = errors.New("connection refused")

func (brokenStore) Find(context.Context, string) (*State, error) { return nil, errDown }
func (brokenStore) RecordSignal(context.Context, string, string, Settings, time.Time) (State, error) {
	return State{}, errDown
}
func (brokenStore) Remove(context.Context, string) (bool, error) { return false, errDown }
func (brokenStore) All(context.Context) ([]CallerState, error)   { return nil, errDown }

// The database is down: the instance counts alone and still quarantines.
func TestFallbackCountsAloneDuringAnOutage(t *testing.T) {
	c := newClock()
	f := NewFallback(brokenStore{}, 100)
	m := NewMonitor(Defaults(), f, 0, c.now)
	if m.Record(ctx, "a", "HONEYTOKEN_USED").Level != "QUARANTINE" {
		t.Fatal("no quarantine during the outage")
	}
	if m.Assess(ctx, "a").Level != "QUARANTINE" {
		t.Fatal("the local quarantine is not read back")
	}
	if got, err := m.Suspects(ctx); err != nil || len(got) != 1 {
		t.Fatalf("suspects during the outage: %d %v", len(got), err)
	}
	if released, err := m.Release(ctx, "a"); err != nil || !released {
		t.Fatalf("release during the outage: %v %v", released, err)
	}
	if f.Failures() == 0 {
		t.Fatal("the outage was not counted")
	}
}

// The database is back: its state wins, and a quarantine decided during the outage still holds.
func TestFallbackAfterTheOutage(t *testing.T) {
	c := newClock()
	shared := NewMemory(100)
	f := NewFallback(shared, 100)
	_, _ = f.local.RecordSignal(ctx, "during", "HONEYTOKEN_USED", Defaults(), c.now())
	_, _ = shared.RecordSignal(ctx, "shared", "DECOY_OPENED", Defaults(), c.now())
	_, _ = f.local.RecordSignal(ctx, "both", "SCANNER_AGENT", Defaults(), c.now())
	_, _ = shared.RecordSignal(ctx, "both", "HONEYTOKEN_USED", Defaults(), c.now())

	if st, _ := f.Find(ctx, "during"); st == nil || st.QuarantinedUntil == nil {
		t.Fatal("the outage quarantine was lost")
	}
	if st, _ := f.Find(ctx, "both"); st == nil || st.Score != 100 {
		t.Fatalf("the shared state should win: %+v", st)
	}
	all, _ := f.All(ctx)
	if len(all) != 3 {
		t.Fatalf("merge wrong: %+v", all)
	}
	for _, cs := range all {
		if cs.Caller == "both" && cs.State.Score != 100 {
			t.Fatal("merge kept the local state")
		}
	}
}

func TestMemoryForgetsTheLeastRecentlyUsed(t *testing.T) {
	m := NewMemory(2)
	now := time.Now()
	_, _ = m.RecordSignal(ctx, "a", "DECOY_OPENED", Defaults(), now)
	_, _ = m.RecordSignal(ctx, "b", "DECOY_OPENED", Defaults(), now)
	_, _ = m.Find(ctx, "a") // a is now the most recent
	_, _ = m.RecordSignal(ctx, "c", "DECOY_OPENED", Defaults(), now)
	if st, _ := m.Find(ctx, "b"); st != nil {
		t.Fatal("b should have been forgotten")
	}
	if st, _ := m.Find(ctx, "a"); st == nil {
		t.Fatal("a should have been kept")
	}
}
