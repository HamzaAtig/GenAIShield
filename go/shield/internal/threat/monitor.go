package threat

import (
	"context"
	"log/slog"
	"sort"
	"sync"
	"time"
)

// maxOnceKeys bounds the one-time keys kept for a caller in a window, like the Java monitor.
const maxOnceKeys = 100

// Monitor adds up what each caller does. A single refusal proves nothing, and an attacking agent
// rephrases after each one: only the sum over time tells them apart from an honest user.
//
// The score and the quarantine live in a Store, so they can be shared by every instance and
// survive a restart. What is kept here is short-lived and local: the paths and the one-time keys
// of the current window, and a short cache of the states read for a request. It is the Go
// counterpart of the Java ThreatMonitor.
type Monitor struct {
	settings Settings
	store    Store
	cacheFor time.Duration
	now      func() time.Time

	mu      sync.Mutex
	windows *lru[*window]
	cache   map[string]cached
}

// window is what was already seen from a caller in the current window.
type window struct {
	start        time.Time
	unknownPaths map[string]struct{}
	onceKeys     map[string]struct{}
}

type cached struct {
	state  *State
	readAt time.Time
}

// NewMonitor builds a monitor. cacheFor is how long a state read for a request may be reused: it
// bounds the time another instance takes to see a quarantine, and spares one read per request.
// A nil clock means time.Now.
func NewMonitor(s Settings, store Store, cacheFor time.Duration, now func() time.Time) *Monitor {
	if now == nil {
		now = time.Now
	}
	if cacheFor < 0 {
		cacheFor = 0
	}
	return &Monitor{settings: s, store: store, cacheFor: cacheFor, now: now,
		windows: newLRU[*window](s.MaxCallers), cache: map[string]cached{}}
}

// Record adds a signal to a caller and returns its new standing.
func (m *Monitor) Record(ctx context.Context, caller, signal string) Assessment {
	now := m.now()
	// The request may be gone when its signals are scored: the score must still be written.
	next, err := m.store.RecordSignal(context.WithoutCancel(ctx), caller, signal, m.settings, now)
	if err != nil {
		slog.Error("threat signal not recorded", "signal", signal, "error", err.Error())
		return Assessment{Caller: caller, Level: "NORMAL", Signals: map[string]int{}}
	}
	m.remember(caller, &next, now)
	return m.settings.Assess(caller, next, now)
}

// RecordOnce is Record, at most once per window for a given key.
func (m *Monitor) RecordOnce(ctx context.Context, caller, signal, key string) (Assessment, bool) {
	m.mu.Lock()
	w := m.window(caller, m.now())
	_, seen := w.onceKeys[signal+":"+key]
	first := !seen && len(w.onceKeys) < maxOnceKeys
	if first {
		w.onceKeys[signal+":"+key] = struct{}{}
	}
	m.mu.Unlock()
	if !first {
		return Assessment{}, false
	}
	return m.Record(ctx, caller, signal), true
}

// UnknownPath notes a path that answered 401, 403 or 404. Enough distinct ones in a window is a
// sweep: it is recorded once, and the count starts again.
func (m *Monitor) UnknownPath(ctx context.Context, caller, path string) (Assessment, bool) {
	m.mu.Lock()
	seen := m.window(caller, m.now()).unknownPaths
	seen[path] = struct{}{}
	sweep := len(seen) >= m.settings.UnknownPathLimit
	if sweep {
		clear(seen)
	}
	m.mu.Unlock()
	if !sweep {
		return Assessment{}, false
	}
	return m.Record(ctx, caller, "PATH_SWEEP"), true
}

// Assess is read on every request. It is served from the short cache when it can be.
func (m *Monitor) Assess(ctx context.Context, caller string) Assessment {
	now := m.now()
	m.mu.Lock()
	c, hit := m.cache[caller]
	m.mu.Unlock()
	state := c.state
	if !hit || !now.Before(c.readAt.Add(m.cacheFor)) {
		found, err := m.store.Find(ctx, caller)
		if err != nil {
			// Never an error for the caller: an honest request must not fail on our outage.
			slog.Error("threat state not read", "error", err.Error())
			found = nil
		}
		state = found
		m.remember(caller, state, now)
	}
	if state == nil {
		return Assessment{Caller: caller, Level: "NORMAL", Signals: map[string]int{}}
	}
	return m.settings.Assess(caller, *state, now)
}

// Suspects lists the callers with a remaining score or a quarantine, highest score first.
func (m *Monitor) Suspects(ctx context.Context) ([]Assessment, error) {
	states, err := m.store.All(ctx)
	if err != nil {
		return nil, err
	}
	now := m.now()
	out := []Assessment{}
	for _, cs := range states {
		a := m.settings.Assess(cs.Caller, cs.State, now)
		if a.Score > 0 || a.Level == "QUARANTINE" {
			out = append(out, a)
		}
	}
	// Ties keep the read order, like Java's stable sort.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out, nil
}

// Release clears a caller's score and quarantine, for an operator who judged it a false positive.
func (m *Monitor) Release(ctx context.Context, caller string) (bool, error) {
	m.mu.Lock()
	m.windows.remove(caller)
	delete(m.cache, caller)
	m.mu.Unlock()
	return m.store.Remove(ctx, caller)
}

func (m *Monitor) remember(caller string, state *State, now time.Time) {
	if m.cacheFor == 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// Bounded without bookkeeping: a full cache is dropped, the store still holds everything.
	if len(m.cache) >= m.settings.MaxCallers {
		clear(m.cache)
	}
	m.cache[caller] = cached{state: state, readAt: now}
}

// window returns the caller's current window, starting a new one when the last is over. The
// caller of this function holds the lock.
func (m *Monitor) window(caller string, now time.Time) *window {
	w, ok := m.windows.get(caller)
	if !ok {
		w = &window{unknownPaths: map[string]struct{}{}, onceKeys: map[string]struct{}{}}
		m.windows.put(caller, w)
	}
	if w.start.IsZero() || now.After(w.start.Add(m.settings.HalfLife)) {
		w.start = now
		clear(w.unknownPaths)
		clear(w.onceKeys)
	}
	return w
}
