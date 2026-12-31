package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hat/genaishield/audit-service/internal/auth"
	"github.com/hat/genaishield/audit-service/internal/store"
)

type fakeTenant struct {
	policy *store.TenantPolicy
	quota  *store.TenantQuota
}

func (f *fakeTenant) PolicyOverride(_ context.Context, _ string) (*store.TenantPolicy, error) {
	return f.policy, nil
}
func (f *fakeTenant) QuotaOverride(_ context.Context, _ string) (*store.TenantQuota, error) {
	return f.quota, nil
}

func TestJavaDoubleKeepsDecimal(t *testing.T) {
	for in, want := range map[JavaDouble]string{2.0: "2.0", 4.0: "4.0", 2.5: "2.5", 0.3: "0.3", 10: "10.0"} {
		b, _ := in.MarshalJSON()
		if string(b) != want {
			t.Errorf("JavaDouble(%v) = %s, want %s", float64(in), b, want)
		}
	}
}

func TestTenantPolicyWithOverride(t *testing.T) {
	reader := &fakeTenant{policy: &store.TenantPolicy{ModerationWarn: 1.5, ModerationBlock: 3.0, RejectPoisoned: false}}
	h := NewTenantPolicy(reader, PolicyDefaults{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true})

	req := httptest.NewRequest(http.MethodGet, "/actuator/tenantpolicy", nil)
	req = req.WithContext(auth.WithTenant(context.Background(), "t1"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	// The default thresholds keep a trailing .0, like the Java doubles.
	if !strings.Contains(rec.Body.String(), `"moderationWarn":2.0`) {
		t.Fatalf("defaults not formatted like Java: %s", rec.Body.String())
	}
	var out struct {
		Defaults  policyShape            `json:"defaults"`
		Overrides map[string]policyShape `json:"overrides"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if out.Defaults.Warn != 2.0 || out.Defaults.Block != 4.0 || !out.Defaults.Reject {
		t.Errorf("defaults wrong: %+v", out.Defaults)
	}
	ov, ok := out.Overrides["t1"]
	if !ok || len(out.Overrides) != 1 {
		t.Fatalf("expected one override for t1: %+v", out.Overrides)
	}
	if ov.Warn != 1.5 || ov.Block != 3.0 || ov.Reject {
		t.Errorf("override wrong: %+v", ov)
	}
}

func TestTenantPolicyNoTenantHasNoOverride(t *testing.T) {
	h := NewTenantPolicy(&fakeTenant{policy: &store.TenantPolicy{}}, PolicyDefaults{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true})
	req := httptest.NewRequest(http.MethodGet, "/actuator/tenantpolicy", nil) // no tenant in context
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out struct {
		Defaults  policyShape            `json:"defaults"`
		Overrides map[string]policyShape `json:"overrides"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if len(out.Overrides) != 0 || out.Defaults.Warn != 2.0 {
		t.Fatalf("expected defaults and no overrides: %+v", out)
	}
}

func TestTenantQuotaWithOverride(t *testing.T) {
	reader := &fakeTenant{quota: &store.TenantQuota{RequestsPerMinute: 30, TokensPerMinute: 5000}}
	h := NewTenantQuota(reader, QuotaDefaults{RequestsPerMinute: 120, TokensPerMinute: 100000})
	req := httptest.NewRequest(http.MethodGet, "/actuator/tenantquota", nil)
	req = req.WithContext(auth.WithTenant(context.Background(), "t1"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	var out struct {
		Defaults  quotaShape            `json:"defaults"`
		Overrides map[string]quotaShape `json:"overrides"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json: %v", err)
	}
	if out.Defaults.Requests != 120 || out.Defaults.Tokens != 100000 {
		t.Errorf("defaults wrong: %+v", out.Defaults)
	}
	if out.Overrides["t1"].Requests != 30 || out.Overrides["t1"].Tokens != 5000 {
		t.Errorf("override wrong: %+v", out.Overrides["t1"])
	}
}

type policyShape struct {
	Warn   float64 `json:"moderationWarn"`
	Block  float64 `json:"moderationBlock"`
	Reject bool    `json:"rejectPoisonedDocuments"`
}

type quotaShape struct {
	Requests int   `json:"requestsPerMinute"`
	Tokens   int64 `json:"tokensPerMinute"`
}

type fakeWriter struct {
	policy    store.TenantPolicy
	quota     store.TenantQuota
	err       error
	gotTenant string
	gotPatch  store.PolicyPatch
	called    bool
}

func (f *fakeWriter) UpdatePolicy(_ context.Context, tenantID string, _ store.TenantPolicy, patch store.PolicyPatch) (store.TenantPolicy, error) {
	f.called = true
	f.gotTenant = tenantID
	f.gotPatch = patch
	if f.err != nil {
		return store.TenantPolicy{}, f.err
	}
	return f.policy, nil
}

func (f *fakeWriter) UpdateQuota(_ context.Context, tenantID string, _ store.TenantQuota, _ store.QuotaPatch) (store.TenantQuota, error) {
	f.called = true
	f.gotTenant = tenantID
	if f.err != nil {
		return store.TenantQuota{}, f.err
	}
	return f.quota, nil
}

func policyPost(tenant, path, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "/actuator/tenantpolicy/"+path, strings.NewReader(body))
	req.SetPathValue("tenantId", path)
	return req.WithContext(auth.WithTenant(context.Background(), tenant))
}

func TestPolicyUpdateSuccess(t *testing.T) {
	writer := &fakeWriter{policy: store.TenantPolicy{ModerationWarn: 3.0, ModerationBlock: 4.0, RejectPoisoned: true}}
	h := NewTenantPolicyUpdate(writer, PolicyDefaults{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, policyPost("t1", "t1", `{"moderationWarn":3}`))

	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	if writer.gotPatch.ModerationWarn == nil || *writer.gotPatch.ModerationWarn != 3 {
		t.Errorf("patch not forwarded: %+v", writer.gotPatch)
	}
	var out struct {
		TenantID string      `json:"tenantId"`
		Policy   policyShape `json:"policy"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.TenantID != "t1" || out.Policy.Warn != 3.0 || out.Policy.Block != 4.0 {
		t.Errorf("body wrong: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"moderationWarn":3.0`) {
		t.Errorf("double not formatted like Java: %s", rec.Body.String())
	}
}

func TestPolicyUpdateWrongTenant(t *testing.T) {
	writer := &fakeWriter{}
	h := NewTenantPolicyUpdate(writer, PolicyDefaults{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, policyPost("t1", "t2", `{"moderationWarn":3}`)) // caller t1, path t2

	if rec.Code != 403 {
		t.Fatalf("want 403, got %d", rec.Code)
	}
	if writer.called {
		t.Error("writer must not run for another tenant")
	}
	if !strings.Contains(rec.Body.String(), "an OPS may only change its own tenant") {
		t.Errorf("body wrong: %s", rec.Body.String())
	}
}

func TestPolicyUpdateRejected(t *testing.T) {
	writer := &fakeWriter{err: store.ErrPolicyThreshold}
	h := NewTenantPolicyUpdate(writer, PolicyDefaults{ModerationWarn: 2.0, ModerationBlock: 4.0, RejectPoisoned: true})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, policyPost("t1", "t1", `{"moderationBlock":0}`))

	if rec.Code != 400 {
		t.Fatalf("want 400, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "A moderation threshold must be positive.") {
		t.Errorf("body wrong: %s", rec.Body.String())
	}
}

func TestQuotaUpdateSuccess(t *testing.T) {
	writer := &fakeWriter{quota: store.TenantQuota{RequestsPerMinute: 0, TokensPerMinute: 5000}}
	h := NewTenantQuotaUpdate(writer, QuotaDefaults{RequestsPerMinute: 120, TokensPerMinute: 100000})
	req := httptest.NewRequest(http.MethodPost, "/actuator/tenantquota/t1", strings.NewReader(`{"requestsPerMinute":0}`))
	req.SetPathValue("tenantId", "t1")
	req = req.WithContext(auth.WithTenant(context.Background(), "t1"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 200 {
		t.Fatalf("status %d: %s", rec.Code, rec.Body.String())
	}
	var out struct {
		TenantID string     `json:"tenantId"`
		Quota    quotaShape `json:"quota"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	if out.TenantID != "t1" || out.Quota.Requests != 0 || out.Quota.Tokens != 5000 {
		t.Errorf("body wrong: %s", rec.Body.String())
	}
}

func TestQuotaUpdateMalformedBody(t *testing.T) {
	writer := &fakeWriter{}
	h := NewTenantQuotaUpdate(writer, QuotaDefaults{RequestsPerMinute: 120, TokensPerMinute: 100000})
	req := httptest.NewRequest(http.MethodPost, "/actuator/tenantquota/t1", strings.NewReader(`{"requestsPerMinute":"many"}`))
	req.SetPathValue("tenantId", "t1")
	req = req.WithContext(auth.WithTenant(context.Background(), "t1"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != 400 {
		t.Fatalf("want 400, got %d", rec.Code)
	}
	// Same shape as the Java ApiExceptionHandler, nothing of the parser.
	if !strings.Contains(rec.Body.String(), `"error":"bad_request"`) || !strings.Contains(rec.Body.String(), `"message":"Invalid request"`) {
		t.Errorf("body not aligned with Java: %s", rec.Body.String())
	}
	if writer.called {
		t.Error("writer must not run on a malformed body")
	}
}
