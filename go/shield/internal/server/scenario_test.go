package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/hat/genaishield/shield/internal/audit"
	"github.com/hat/genaishield/shield/internal/auth"
	"github.com/hat/genaishield/shield/internal/httpapi"
	"github.com/hat/genaishield/shield/internal/sentinel"
	"github.com/hat/genaishield/shield/internal/store"
	"github.com/hat/genaishield/shield/internal/testissuer"
	"github.com/hat/genaishield/shield/internal/threat"
)

// These tests run the whole chain as it runs in production: a real token issuer (throwaway), the
// real verification, the sentinel, the routes. Only the database is replaced, by the in-memory
// stores. Each test is one story: who the caller is, what it does, what the service must answer.

// world is one running service and the people around it.
type world struct {
	t       *testing.T
	handler http.Handler
	issuer  *testissuer.Issuer
	monitor *threat.Monitor
	tokens  *sentinel.Honeytokens
	events  *recorded
	tenants *fakeTenants
	clock   *time.Time
}

type recorded struct {
	mu     sync.Mutex
	events []map[string]any
}

func (r *recorded) LogEvent(_ context.Context, actor audit.Actor, eventType string, data map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	e := map[string]any{"eventType": eventType, "userId": actor.UserID, "tenantId": actor.TenantID}
	for k, v := range data {
		e[k] = v
	}
	r.events = append(r.events, e)
}

// signals returns the signals scored for a caller, in order.
func (r *recorded) signals(caller string) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, e := range r.events {
		if e["caller"] == caller {
			out = append(out, e["signal"].(string))
		}
	}
	return out
}

func (r *recorded) last() map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return nil
	}
	return r.events[len(r.events)-1]
}

type fakeTenants struct {
	mu     sync.Mutex
	quotas map[string]store.TenantQuota
}

func (f *fakeTenants) PolicyOverride(context.Context, string) (*store.TenantPolicy, error) {
	return nil, nil
}
func (f *fakeTenants) QuotaOverride(_ context.Context, tenant string) (*store.TenantQuota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if q, ok := f.quotas[tenant]; ok {
		return &q, nil
	}
	return nil, nil
}
func (f *fakeTenants) UpdatePolicy(_ context.Context, _ string, d store.TenantPolicy, _ store.PolicyPatch) (store.TenantPolicy, error) {
	return d, nil
}
func (f *fakeTenants) UpdateQuota(_ context.Context, tenant string, d store.TenantQuota, p store.QuotaPatch) (store.TenantQuota, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if p.RequestsPerMinute != nil {
		if *p.RequestsPerMinute < 0 {
			return d, store.ErrQuotaNegative
		}
		d.RequestsPerMinute = *p.RequestsPerMinute
	}
	f.quotas[tenant] = d
	return d, nil
}

type noAudit struct{}

func (noAudit) Recent(context.Context, store.Query) ([]store.Record, error) { return nil, nil }

func newWorld(t *testing.T, mode sentinel.Mode, proxies ...string) *world {
	t.Helper()
	iss := testissuer.New(t)
	verify, err := auth.OIDC(auth.Options{Issuer: iss.URL, Audiences: []string{"genaishield-api"}})
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	now := time.Now()
	clock := &now
	settings := threat.Defaults()
	monitor := threat.NewMonitor(settings, threat.NewMemory(settings.MaxCallers), 0, func() time.Time { return *clock })
	trusted, err := sentinel.ParseProxies(proxies)
	if err != nil {
		t.Fatalf("proxies: %v", err)
	}
	w := &world{t: t, issuer: iss, monitor: monitor, tokens: sentinel.NewHoneytokens("scenario-secret"),
		events: &recorded{}, tenants: &fakeTenants{quotas: map[string]store.TenantQuota{}}, clock: clock}
	filter := &sentinel.Filter{Mode: mode, Monitor: monitor, Honeytokens: w.tokens, Audit: w.events,
		Proxies: trusted, Headers: SecurityHeaders, Now: func() time.Time { return *clock }}
	quotaDefaults := httpapi.QuotaDefaults{RequestsPerMinute: 120, TokensPerMinute: 100000}
	w.handler = New(Deps{Verify: verify, Filter: filter, Routes: Routes{
		Audit:           httpapi.NewAudit(noAudit{}),
		TenantPolicy:    httpapi.NewTenantPolicy(w.tenants, httpapi.PolicyDefaults{ModerationWarn: 2, ModerationBlock: 4, RejectPoisoned: true}),
		TenantPolicySet: httpapi.NewTenantPolicyUpdate(w.tenants, httpapi.PolicyDefaults{ModerationWarn: 2, ModerationBlock: 4, RejectPoisoned: true}),
		TenantQuota:     httpapi.NewTenantQuota(w.tenants, quotaDefaults),
		TenantQuotaSet:  httpapi.NewTenantQuotaUpdate(w.tenants, quotaDefaults),
		Sentinel:        httpapi.NewSentinel(monitor),
		SentinelRelease: httpapi.NewSentinelRelease(monitor),
	}})
	return w
}

// token signs a token for a person of a tenant.
func (w *world) token(subject, tenant string, roles ...string) string {
	return w.issuer.Token(w.t, w.issuer.Claims(subject, tenant, roles...))
}

// call is one request. from is the network address it comes from.
type call struct {
	from, method, path, token, body string
	headers                         map[string]string
}

type answer struct {
	status int
	header http.Header
	body   string
}

func (w *world) do(c call) answer {
	w.t.Helper()
	if c.method == "" {
		c.method = http.MethodGet
	}
	var body io.Reader
	if c.body != "" {
		body = strings.NewReader(c.body)
	}
	req := httptest.NewRequest(c.method, c.path, body)
	req.RemoteAddr = c.from + ":50000"
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	w.handler.ServeHTTP(rec, req)
	return answer{status: rec.Code, header: rec.Header(), body: strings.TrimSpace(rec.Body.String())}
}

func (w *world) expect(a answer, status int, what string) {
	w.t.Helper()
	if a.status != status {
		w.t.Fatalf("%s: got %d %s, want %d", what, a.status, a.body, status)
	}
}

const (
	office   = "198.51.100.10" // where the honest operator works
	attacker = "203.0.113.66"
	other    = "192.0.2.44"
)

// An operator does its job. Nothing is scored, every answer carries the application headers.
func TestHonestOperator(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")

	a := w.do(call{from: office, path: "/actuator/health"})
	w.expect(a, 200, "health is open")
	if a.body != `{"status":"UP"}` {
		t.Fatalf("health body: %s", a.body)
	}

	a = w.do(call{from: office, path: "/actuator/audit", token: oscar, headers: map[string]string{"X-Correlation-Id": "req-42"}})
	w.expect(a, 200, "audit read")
	if a.header.Get("X-Correlation-Id") != "req-42" {
		t.Error("the correlation id of the client was not kept")
	}
	for name, want := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Pragma": "no-cache",
		"Cache-Control": "no-cache, no-store, max-age=0, must-revalidate",
	} {
		if a.header.Get(name) != want {
			t.Errorf("header %s = %q, want %q", name, a.header.Get(name), want)
		}
	}

	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":30}`})
	w.expect(a, 200, "own quota change")
	a = w.do(call{from: office, path: "/actuator/tenantquota", token: oscar})
	if !strings.Contains(a.body, `"tenant-a":{"requestsPerMinute":30`) {
		t.Fatalf("the change is not read back: %s", a.body)
	}
	if a := w.do(call{from: office, path: "/actuator/audit"}); a.header.Get("X-Correlation-Id") == "" {
		t.Error("no correlation id was generated")
	}
	// One request above had no token: one refused path is not a signal.
	if got, _ := w.monitor.Suspects(context.Background()); len(got) != 0 {
		t.Fatalf("an honest operator was scored: %+v", got)
	}
}

// Without a token every path answers the same 401, known or not: the answers do not map what
// exists. With a token and the wrong role, every /actuator path answers the same 403.
func TestAnswersDoNotMapTheService(t *testing.T) {
	w := newWorld(t, sentinel.Observe)
	alice := w.token("alice", "tenant-a", "USER")
	oscar := w.token("oscar", "tenant-a", "OPS")
	paths := []string{"/actuator/audit", "/actuator/sentinel", "/actuator/nothing", "/api/v1/chat", "/nothing", "/"}

	for _, p := range paths {
		a := w.do(call{from: other, path: p})
		if a.status != 401 || a.body != `{"error":"unauthorized"}` || a.header.Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s without a token: %d %s", p, a.status, a.body)
		}
	}
	for _, p := range []string{"/actuator/audit", "/actuator/sentinel", "/actuator/nothing", "/actuator"} {
		a := w.do(call{from: other, path: p, token: alice})
		if a.status != 403 || a.body != `{"error":"forbidden"}` {
			t.Errorf("%s as a plain user: %d %s", p, a.status, a.body)
		}
	}
	// Only an operator learns that a path does not exist, or takes another method.
	a := w.do(call{from: office, path: "/actuator/nothing", token: oscar})
	if a.status != 404 || a.body != `{"error":"not_found","message":"Resource not found"}` {
		t.Errorf("unknown path as OPS: %d %s", a.status, a.body)
	}
	a = w.do(call{from: office, method: "DELETE", path: "/actuator/audit", token: oscar})
	if a.status != 405 || a.body != `{"error":"method_not_allowed","message":"Method not allowed"}` {
		t.Errorf("wrong method as OPS: %d %s", a.status, a.body)
	}
	// A path outside /actuator needs a token and no role.
	if a := w.do(call{from: office, path: "/api/v1/nothing", token: alice}); a.status != 404 {
		t.Errorf("unknown api path as a user: %d", a.status)
	}
	// Ingestion is a privileged act.
	if a := w.do(call{from: office, method: "POST", path: "/api/v1/ingest", token: alice}); a.status != 403 {
		t.Errorf("ingest without the role: %d", a.status)
	}
}

// An operator of one tenant tries to act on another tenant.
func TestOperatorCannotCrossTenants(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	a := w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-b", token: oscar, body: `{"requestsPerMinute":0}`})
	if a.status != 403 || a.body != `{"error":"an OPS may only change its own tenant"}` {
		t.Fatalf("cross-tenant write: %d %s", a.status, a.body)
	}
	if _, cut := w.tenants.quotas["tenant-b"]; cut {
		t.Fatal("tenant-b was cut off by an operator of tenant-a")
	}
	// Naming the other tenant in the body or the query, behind its own path, changes nothing: the
	// check is made on the tenant that would be written.
	for _, c := range []call{
		{path: "/actuator/tenantquota/tenant-a", body: `{"tenantId":"tenant-b","requestsPerMinute":0}`},
		{path: "/actuator/tenantquota/tenant-a?tenantId=tenant-b", body: `{"requestsPerMinute":0}`},
		{path: "/actuator/tenantquota/tenant-a?tenantId=tenant-b", body: `{"tenantId":"tenant-a","requestsPerMinute":0}`},
	} {
		c.from, c.method, c.token = office, "POST", oscar
		if a := w.do(c); a.status != 403 {
			t.Fatalf("%s %s: got %d %s", c.path, c.body, a.status, a.body)
		}
	}
	if len(w.tenants.quotas) != 0 {
		t.Fatalf("a quota was written: %+v", w.tenants.quotas)
	}
	// A refused value is reported, never replaced.
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":-1}`})
	if a.status != 400 || !strings.Contains(a.body, "cannot be negative") {
		t.Fatalf("negative quota: %d %s", a.status, a.body)
	}
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: `{"requestsPerMinute":"many"}`})
	if a.status != 400 || a.body != `{"error":"bad_request","message":"Invalid request"}` {
		t.Fatalf("unreadable body: %d %s", a.status, a.body)
	}
	big := `{"requestsPerMinute":1,"pad":"` + strings.Repeat("x", httpapi.MaxJSONBody) + `"}`
	a = w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar, body: big})
	if a.status != 413 || a.body != `{"error":"payload_too_large","message":"Request too large"}` {
		t.Fatalf("oversized body: %d %s", a.status, a.body)
	}
}

// An attacker signs its own operator tokens. Each one is refused and scored. The second one
// quarantines its address: from then on it is refused on every route, with the body of an
// ordinary rate limit. Others are not touched, and the operator can lift the quarantine.
func TestTokenForgerIsQuarantined(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	forged := w.issuer.ForgedToken(t, w.issuer.Claims("oscar", "tenant-a", "OPS"))

	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: forged}), 401, "first forgery")
	w.expect(w.do(call{from: attacker, path: "/actuator/sentinel", token: forged}), 401, "second forgery")
	if got := w.events.signals(attacker); len(got) != 2 || got[0] != "FORGED_TOKEN" || got[1] != "FORGED_TOKEN" {
		t.Fatalf("forgeries not scored: %v", got)
	}
	if e := w.events.last(); e["threatLevel"] != "QUARANTINE" || e["userId"] != "sentinel" || e["mode"] != "ENFORCE" {
		t.Fatalf("audit event wrong: %v", e)
	}

	// Refused everywhere now, even with nothing wrong in the request.
	for _, p := range []string{"/actuator/audit", "/nothing", "/.env"} {
		a := w.do(call{from: attacker, path: p})
		if a.status != 429 || a.body != `{"error":"rate_limit_exceeded"}` {
			t.Fatalf("%s while quarantined: %d %s", p, a.status, a.body)
		}
		if seconds, err := strconv.Atoi(a.header.Get("Retry-After")); err != nil || seconds < 890 || seconds > 900 {
			t.Fatalf("Retry-After should be about fifteen minutes: %q", a.header.Get("Retry-After"))
		}
		if a.header.Get("X-Frame-Options") != "DENY" {
			t.Fatal("the refusal lost the application headers")
		}
	}
	// A stolen valid token does not help from that address.
	w.expect(w.do(call{from: attacker, path: "/actuator/audit", token: oscar}), 429, "valid token from the quarantined address")
	// The health probe keeps working, whoever shares the address.
	w.expect(w.do(call{from: attacker, path: "/actuator/health"}), 200, "health from the quarantined address")
	// Nobody else is touched.
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: oscar}), 200, "operator elsewhere")

	// The operator sees the suspect and lifts the quarantine.
	a := w.do(call{from: office, path: "/actuator/sentinel", token: oscar})
	var listed struct {
		Suspects []struct {
			Caller, Level string
			Signals       map[string]int
		}
	}
	if err := json.Unmarshal([]byte(a.body), &listed); err != nil || len(listed.Suspects) != 1 ||
		listed.Suspects[0].Caller != attacker || listed.Suspects[0].Level != "QUARANTINE" || listed.Suspects[0].Signals["FORGED_TOKEN"] != 2 {
		t.Fatalf("suspect list wrong: %s", a.body)
	}
	a = w.do(call{from: office, method: "POST", path: "/actuator/sentinel/" + attacker, token: oscar})
	if a.status != 200 || !strings.Contains(a.body, `"released":true`) {
		t.Fatalf("release: %d %s", a.status, a.body)
	}
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 401, "released address")
}

// The quarantine ends by itself, and the next one lasts twice as long.
func TestQuarantineEndsAndDoubles(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	stolen := w.tokens.IssueFor("someone-else")
	w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Api-Key": stolen}})
	a := w.do(call{from: attacker, path: "/actuator/audit"})
	w.expect(a, 429, "quarantined")
	*w.clock = w.clock.Add(16 * time.Minute)
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 401, "after fifteen minutes")

	w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Api-Key": stolen}})
	a = w.do(call{from: attacker, path: "/actuator/audit"})
	w.expect(a, 429, "quarantined again")
	if seconds, _ := strconv.Atoi(a.header.Get("Retry-After")); seconds < 1790 || seconds > 1800 {
		t.Fatalf("the second quarantine should last thirty minutes: %s", a.header.Get("Retry-After"))
	}
}

// A scanner opens a decoy and finds an admin key. The key is its own: when it comes back, in a
// header, a query or a body, from any address, it names the thief and quarantines the user.
func TestDecoyKeyNamesTheThief(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)

	a := w.do(call{from: attacker, path: "/.env"})
	w.expect(a, 200, "decoy")
	if a.header.Get("Content-Type") != "text/plain;charset=UTF-8" || a.header.Get("X-Frame-Options") != "DENY" {
		t.Fatalf("the decoy does not look like a page of the application: %v", a.header)
	}
	key := ""
	for _, line := range strings.Split(a.body, "\n") {
		if strings.HasPrefix(line, "GENAISHIELD_ADMIN_KEY=") {
			key = strings.TrimPrefix(line, "GENAISHIELD_ADMIN_KEY=")
		}
	}
	if key != w.tokens.IssueFor(attacker) {
		t.Fatalf("the decoy does not carry the caller's own key: %q", key)
	}
	// Read twice, the decoy does not change. Another caller gets another key.
	if again := w.do(call{from: attacker, path: "/.env"}); again.body != a.body {
		t.Fatal("the decoy changed between two reads")
	}
	if elsewhere := w.do(call{from: other, path: "/.env"}); elsewhere.body == a.body {
		t.Fatal("two callers share one key")
	}
	// Two decoys opened: 80, so the scanner is already quarantined.
	w.expect(w.do(call{from: attacker, path: "/actuator/audit"}), 429, "scanner after two decoys")

	// The key is used from a new address.
	cases := map[string]call{
		"192.0.2.101": {path: "/actuator/audit", headers: map[string]string{"X-Admin-Key": key}},
		"192.0.2.102": {path: "/actuator/audit?key=" + key},
		"192.0.2.103": {path: "/actuator/audit?key=" + strings.ReplaceAll(key, "_", "%5F")},
	}
	for from, c := range cases {
		c.from = from
		w.do(c)
		got := w.events.signals(from)
		if len(got) != 1 || got[0] != "HONEYTOKEN_USED" {
			t.Fatalf("%s: the stolen key was not recognized: %v", from, got)
		}
		w.expect(w.do(call{from: from, path: "/actuator/health/x"}), 429, "user of a stolen key")
	}
	// The audit event links the use to the theft.
	if e := w.events.last(); !strings.Contains(e["detail"].(string), "token="+w.tokens.IDOf(attacker)) {
		t.Fatalf("the event does not name the thief: %v", e)
	}
}

// An operator account is taken over and sends a stolen key in a body. The account is refused
// from then on wherever it connects from, and the people at its address are not.
func TestCompromisedAccountIsRefusedEverywhere(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	oscar := w.token("oscar", "tenant-a", "OPS")
	olga := w.token("olga", "tenant-a", "OPS")
	key := w.tokens.IssueFor(attacker)

	a := w.do(call{from: office, method: "POST", path: "/actuator/tenantquota/tenant-a", token: oscar,
		body: `{"requestsPerMinute":5,"note":"` + key + `"}`})
	w.expect(a, 200, "the request itself is served")
	if got := w.events.signals("account:tenant-a/oscar"); len(got) != 1 || got[0] != "HONEYTOKEN_USED" {
		t.Fatalf("the account was not scored: %v", got)
	}
	if got := w.events.signals(office); len(got) != 0 {
		t.Fatalf("the address was scored for what an account did: %v", got)
	}
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: oscar}), 429, "the account at the office")
	w.expect(w.do(call{from: other, path: "/actuator/audit", token: oscar}), 429, "the account from elsewhere")
	w.expect(w.do(call{from: office, path: "/actuator/audit", token: olga}), 200, "a colleague at the same address")
}

// A scanner walks a word list. Twenty distinct refused paths in a window is a sweep. Two sweeps
// and the known scanner paths quarantine it.
func TestPathSweep(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	for i := 0; i < 19; i++ {
		w.expect(w.do(call{from: attacker, path: "/guess/" + strconv.Itoa(i)}), 401, "guess")
	}
	if got := w.events.signals(attacker); len(got) != 0 {
		t.Fatalf("scored too early: %v", got)
	}
	w.expect(w.do(call{from: attacker, path: "/guess/19"}), 401, "twentieth guess")
	if got := w.events.signals(attacker); len(got) != 1 || got[0] != "PATH_SWEEP" {
		t.Fatalf("sweep not scored: %v", got)
	}
	// A scanner path is scored on sight, and still answers like any other path.
	w.expect(w.do(call{from: attacker, path: "/.git/config"}), 401, "scanner path")
	if got := w.events.signals(attacker); got[len(got)-1] != "SCANNER_PATH" {
		t.Fatalf("scanner path not scored: %v", got)
	}
	// 30 + 25 = 55: quarantined.
	w.expect(w.do(call{from: attacker, path: "/guess/again"}), 429, "after the sweep")
}

// A scanner announces itself in its User-Agent. It is noted once per window, not once per request.
func TestScannerAgentIsNotedOnce(t *testing.T) {
	w := newWorld(t, sentinel.Enforce)
	for i := 0; i < 30; i++ {
		w.do(call{from: attacker, path: "/actuator/health/" + strconv.Itoa(i%3), headers: map[string]string{"User-Agent": "sqlmap/1.8#stable"}})
	}
	count := 0
	for _, s := range w.events.signals(attacker) {
		if s == "SCANNER_AGENT" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("scanner agent noted %d times", count)
	}
}

// In observe mode everything is scored and logged, and nobody is refused.
func TestObserveNeverRefuses(t *testing.T) {
	w := newWorld(t, sentinel.Observe)
	key := w.tokens.IssueFor("x")
	for i := 0; i < 5; i++ {
		a := w.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Key": key}})
		w.expect(a, 401, "observed request")
	}
	if got := w.events.signals(attacker); len(got) != 5 {
		t.Fatalf("signals not scored in observe mode: %v", got)
	}
	if e := w.events.last(); e["mode"] != "OBSERVE" || e["threatLevel"] != "QUARANTINE" {
		t.Fatalf("the event should say what enforce would do: %v", e)
	}
}

// With the sentinel off, no decoy is served and nothing is scored.
func TestOff(t *testing.T) {
	w := newWorld(t, sentinel.Off)
	w.expect(w.do(call{from: attacker, path: "/.env"}), 401, "no decoy when off")
	if len(w.events.events) != 0 {
		t.Fatalf("scored while off: %v", w.events.events)
	}
}

// Behind our proxy every connection comes from the proxy. Its forwarded address is believed, a
// client's own is not: one scanner does not quarantine everyone, and it cannot blame someone else.
func TestBehindTheProxy(t *testing.T) {
	const proxy = "10.0.0.1"
	w := newWorld(t, sentinel.Enforce, proxy)
	key := w.tokens.IssueFor("x")
	oscar := w.token("oscar", "tenant-a", "OPS")

	// The attacker writes its own X-Forwarded-For to blame the office. The proxy appends the truth.
	w.do(call{from: proxy, path: "/actuator/audit", headers: map[string]string{"X-Key": key, "X-Forwarded-For": office + ", " + attacker}})
	if got := w.events.signals(attacker); len(got) != 1 {
		t.Fatalf("the attacker was not the one scored: %v", w.events.events)
	}
	w.expect(w.do(call{from: proxy, path: "/actuator/audit", headers: map[string]string{"X-Forwarded-For": attacker}}), 429, "attacker through the proxy")
	w.expect(w.do(call{from: proxy, path: "/actuator/audit", token: oscar, headers: map[string]string{"X-Forwarded-For": office}}), 200, "office through the proxy")

	// Without the proxy listed, the header is ignored: the direct peer is scored.
	direct := newWorld(t, sentinel.Enforce)
	direct.do(call{from: attacker, path: "/actuator/audit", headers: map[string]string{"X-Key": direct.tokens.IssueFor("x"), "X-Forwarded-For": office}})
	if got := direct.events.signals(office); len(got) != 0 {
		t.Fatalf("a forwarded header chosen by the caller was believed: %v", got)
	}
	direct.expect(direct.do(call{from: attacker, path: "/actuator/audit"}), 429, "direct attacker")
}

// The database goes away: the open health route says so.
func TestHealthReportsTheDatabase(t *testing.T) {
	rec := httptest.NewRecorder()
	health(func(context.Context) error { return context.DeadlineExceeded })(rec, httptest.NewRequest("GET", HealthPath, nil))
	if rec.Code != 503 || rec.Body.String() != `{"status":"DOWN"}` {
		t.Fatalf("health with the database down: %d %s", rec.Code, rec.Body.String())
	}
}

// A handler that panics answers the usual 500 and the service keeps serving.
func TestPanicIsContained(t *testing.T) {
	h := recovered(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("boom") }))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/x", nil))
	if rec.Code != 500 || strings.TrimSpace(rec.Body.String()) != `{"error":"internal_error","message":"Unexpected server error"}` {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
}
