package threat

import (
	"container/list"
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// CallerState pairs a caller with its state.
type CallerState struct {
	Caller string
	State  State
}

// Store is where the scores and quarantines live. The database store shares them between
// instances and keeps them across a restart; the memory store is for one instance.
type Store interface {
	// Find returns a caller's state, nil when it has none.
	Find(ctx context.Context, caller string) (*State, error)
	// RecordSignal applies a signal to a caller, atomically, and returns the new state.
	RecordSignal(ctx context.Context, caller, signal string, s Settings, now time.Time) (State, error)
	// Remove clears a caller. It reports whether there was a state.
	Remove(ctx context.Context, caller string) (bool, error)
	// All lists the callers that hold a state.
	All(ctx context.Context) ([]CallerState, error)
}

// Memory keeps the states of one instance, lost at restart. Bounded: the least recently used
// caller goes first. It is the Go counterpart of the Java InMemoryThreatStateStore.
type Memory struct {
	mu     sync.Mutex
	states *lru[State]
}

// NewMemory builds a store that tracks at most maxCallers.
func NewMemory(maxCallers int) *Memory {
	return &Memory{states: newLRU[State](maxCallers)}
}

func (m *Memory) Find(_ context.Context, caller string) (*State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if st, ok := m.states.get(caller); ok {
		return &st, nil
	}
	return nil, nil
}

func (m *Memory) RecordSignal(_ context.Context, caller, signal string, s Settings, now time.Time) (State, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var current *State
	if st, ok := m.states.get(caller); ok {
		current = &st
	}
	next := s.Record(current, signal, now)
	m.states.put(caller, next)
	return next, nil
}

func (m *Memory) Remove(_ context.Context, caller string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.states.remove(caller), nil
}

func (m *Memory) All(_ context.Context) ([]CallerState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CallerState, 0, m.states.len())
	m.states.each(func(caller string, st State) { out = append(out, CallerState{Caller: caller, State: st}) })
	return out, nil
}

// Fallback keeps the sentinel working when the database does not answer. The score is read on
// every request: without this, a database outage would turn every request into an error. During
// the outage the instance counts alone, in memory. What it counted then is not copied back: the
// shared score resumes where it was. It mirrors the Java FallbackThreatStateStore.
type Fallback struct {
	shared   Store
	local    *Memory
	failures atomic.Int64
}

// NewFallback wraps the shared store.
func NewFallback(shared Store, maxCallers int) *Fallback {
	return &Fallback{shared: shared, local: NewMemory(maxCallers)}
}

// Failures counts the calls the shared store refused since the start. Zero in normal operation.
func (f *Fallback) Failures() int64 { return f.failures.Load() }

// outage reports the first failure, then one in a hundred: an outage must not flood the log.
func (f *Fallback) outage(err error) {
	n := f.failures.Add(1)
	if n == 1 || n%100 == 0 {
		slog.Error("runtime state: threat scores are counted by this instance alone, the database did not answer",
			"times", n, "error", err.Error())
	}
}

func (f *Fallback) Find(ctx context.Context, caller string) (*State, error) {
	found, err := f.shared.Find(ctx, caller)
	if err != nil {
		f.outage(err)
		return f.local.Find(ctx, caller)
	}
	if found != nil {
		return found, nil
	}
	// A quarantine decided here during an outage still holds once the database is back.
	return f.local.Find(ctx, caller)
}

func (f *Fallback) RecordSignal(ctx context.Context, caller, signal string, s Settings, now time.Time) (State, error) {
	next, err := f.shared.RecordSignal(ctx, caller, signal, s, now)
	if err != nil {
		f.outage(err)
		return f.local.RecordSignal(ctx, caller, signal, s, now)
	}
	return next, nil
}

func (f *Fallback) Remove(ctx context.Context, caller string) (bool, error) {
	wasLocal, _ := f.local.Remove(ctx, caller)
	removed, err := f.shared.Remove(ctx, caller)
	if err != nil {
		f.outage(err)
		return wasLocal, nil
	}
	return removed || wasLocal, nil
}

func (f *Fallback) All(ctx context.Context) ([]CallerState, error) {
	local, _ := f.local.All(ctx)
	shared, err := f.shared.All(ctx)
	if err != nil {
		f.outage(err)
		return local, nil
	}
	// Local first, the shared state replacing a caller both know, like the Java merge.
	out := make([]CallerState, 0, len(local)+len(shared))
	at := map[string]int{}
	for _, cs := range local {
		at[cs.Caller] = len(out)
		out = append(out, cs)
	}
	for _, cs := range shared {
		if i, ok := at[cs.Caller]; ok {
			out[i] = cs
			continue
		}
		out = append(out, cs)
	}
	return out, nil
}

// lru is a bounded map: beyond max entries, the least recently used goes. Not safe for concurrent
// use, the owner holds a lock.
type lru[V any] struct {
	max   int
	order *list.List
	items map[string]*list.Element
}

type lruEntry[V any] struct {
	key   string
	value V
}

func newLRU[V any](max int) *lru[V] {
	if max < 1 {
		max = 1
	}
	return &lru[V]{max: max, order: list.New(), items: map[string]*list.Element{}}
}

func (l *lru[V]) get(key string) (V, bool) {
	if e, ok := l.items[key]; ok {
		l.order.MoveToBack(e)
		return e.Value.(*lruEntry[V]).value, true
	}
	var zero V
	return zero, false
}

func (l *lru[V]) put(key string, value V) {
	if e, ok := l.items[key]; ok {
		e.Value.(*lruEntry[V]).value = value
		l.order.MoveToBack(e)
		return
	}
	l.items[key] = l.order.PushBack(&lruEntry[V]{key: key, value: value})
	if l.order.Len() > l.max {
		oldest := l.order.Front()
		l.order.Remove(oldest)
		delete(l.items, oldest.Value.(*lruEntry[V]).key)
	}
}

func (l *lru[V]) remove(key string) bool {
	e, ok := l.items[key]
	if !ok {
		return false
	}
	l.order.Remove(e)
	delete(l.items, key)
	return true
}

func (l *lru[V]) len() int { return l.order.Len() }

func (l *lru[V]) each(fn func(key string, value V)) {
	for e := l.order.Front(); e != nil; e = e.Next() {
		entry := e.Value.(*lruEntry[V])
		fn(entry.key, entry.value)
	}
}
