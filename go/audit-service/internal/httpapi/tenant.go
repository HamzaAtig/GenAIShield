package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/hat/genaishield/audit-service/internal/auth"
	"github.com/hat/genaishield/audit-service/internal/store"
)

// TenantReader is the read port the tenant handlers need.
type TenantReader interface {
	PolicyOverride(ctx context.Context, tenantID string) (*store.TenantPolicy, error)
	QuotaOverride(ctx context.Context, tenantID string) (*store.TenantQuota, error)
}

// TenantWriter is the write port the update handlers need.
type TenantWriter interface {
	UpdatePolicy(ctx context.Context, tenantID string, defaults store.TenantPolicy, patch store.PolicyPatch) (store.TenantPolicy, error)
	UpdateQuota(ctx context.Context, tenantID string, defaults store.TenantQuota, patch store.QuotaPatch) (store.TenantQuota, error)
}

const deniedOtherTenant = "an OPS may only change its own tenant"

// badRequest writes the shape the Java ApiExceptionHandler returns for a body that cannot be read
// or bound: a fixed message that gives nothing of the parser away. A value the registry refuses is
// reported with its own message instead (the endpoint catches it before this shape applies).
func badRequest(w http.ResponseWriter) {
	writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_request", "message": "Invalid request"})
}

// PolicyDefaults is the baseline a tenant runs on without an override.
type PolicyDefaults struct {
	ModerationWarn  float64
	ModerationBlock float64
	RejectPoisoned  bool
}

// QuotaDefaults is the baseline quota a tenant runs on without an override.
type QuotaDefaults struct {
	RequestsPerMinute int
	TokensPerMinute   int64
}

// TenantPolicy serves GET /actuator/tenantpolicy, matching the Java endpoint: the defaults, and
// the caller tenant's override when it has one.
type TenantPolicy struct {
	reader   TenantReader
	defaults PolicyDefaults
}

// NewTenantPolicy builds the handler.
func NewTenantPolicy(reader TenantReader, defaults PolicyDefaults) *TenantPolicy {
	return &TenantPolicy{reader: reader, defaults: defaults}
}

func (h *TenantPolicy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenant := auth.Tenant(r.Context())
	overrides := map[string]any{}
	if tenant != "" {
		o, err := h.reader.PolicyOverride(r.Context(), tenant)
		if err != nil {
			http.Error(w, "policy read failed", http.StatusInternalServerError)
			return
		}
		if o != nil {
			overrides[tenant] = policyJSON(o.ModerationWarn, o.ModerationBlock, o.RejectPoisoned)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"defaults":  policyJSON(h.defaults.ModerationWarn, h.defaults.ModerationBlock, h.defaults.RejectPoisoned),
		"overrides": overrides,
	})
}

func policyJSON(warn, block float64, reject bool) map[string]any {
	return map[string]any{
		"moderationWarn":          JavaDouble(warn),
		"moderationBlock":         JavaDouble(block),
		"rejectPoisonedDocuments": reject,
	}
}

// TenantQuota serves GET /actuator/tenantquota, matching the Java endpoint.
type TenantQuota struct {
	reader   TenantReader
	defaults QuotaDefaults
}

// NewTenantQuota builds the handler.
func NewTenantQuota(reader TenantReader, defaults QuotaDefaults) *TenantQuota {
	return &TenantQuota{reader: reader, defaults: defaults}
}

func (h *TenantQuota) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenant := auth.Tenant(r.Context())
	overrides := map[string]any{}
	if tenant != "" {
		o, err := h.reader.QuotaOverride(r.Context(), tenant)
		if err != nil {
			http.Error(w, "quota read failed", http.StatusInternalServerError)
			return
		}
		if o != nil {
			overrides[tenant] = quotaJSON(o.RequestsPerMinute, o.TokensPerMinute)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"defaults":  quotaJSON(h.defaults.RequestsPerMinute, h.defaults.TokensPerMinute),
		"overrides": overrides,
	})
}

func quotaJSON(requestsPerMinute int, tokensPerMinute int64) map[string]any {
	return map[string]any{
		"requestsPerMinute": requestsPerMinute,
		"tokensPerMinute":   tokensPerMinute,
	}
}

// TenantPolicyUpdate serves POST /actuator/tenantpolicy/{tenantId}, matching the Java write
// operation: OPS only, bounded to the caller's own tenant, a partial update, the refused value
// reported as 400 and never replaced by a default.
type TenantPolicyUpdate struct {
	writer   TenantWriter
	defaults PolicyDefaults
}

// NewTenantPolicyUpdate builds the handler.
func NewTenantPolicyUpdate(writer TenantWriter, defaults PolicyDefaults) *TenantPolicyUpdate {
	return &TenantPolicyUpdate{writer: writer, defaults: defaults}
}

func (h *TenantPolicyUpdate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantId")
	if caller := auth.Tenant(r.Context()); caller == "" || caller != tenantID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": deniedOtherTenant})
		return
	}
	var body struct {
		ModerationWarn  *float64 `json:"moderationWarn"`
		ModerationBlock *float64 `json:"moderationBlock"`
		RejectPoisoned  *bool    `json:"rejectPoisoned"`
	}
	if err := decodeBody(r, &body); err != nil {
		badRequest(w)
		return
	}
	defaults := store.TenantPolicy{
		ModerationWarn: h.defaults.ModerationWarn, ModerationBlock: h.defaults.ModerationBlock, RejectPoisoned: h.defaults.RejectPoisoned}
	patch := store.PolicyPatch{ModerationWarn: body.ModerationWarn, ModerationBlock: body.ModerationBlock, RejectPoisoned: body.RejectPoisoned}
	eff, err := h.writer.UpdatePolicy(r.Context(), tenantID, defaults, patch)
	if errors.Is(err, store.ErrPolicyThreshold) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err != nil {
		http.Error(w, "policy update failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenantId": tenantID,
		"policy":   policyJSON(eff.ModerationWarn, eff.ModerationBlock, eff.RejectPoisoned),
	})
}

// TenantQuotaUpdate serves POST /actuator/tenantquota/{tenantId}, matching the Java write operation.
type TenantQuotaUpdate struct {
	writer   TenantWriter
	defaults QuotaDefaults
}

// NewTenantQuotaUpdate builds the handler.
func NewTenantQuotaUpdate(writer TenantWriter, defaults QuotaDefaults) *TenantQuotaUpdate {
	return &TenantQuotaUpdate{writer: writer, defaults: defaults}
}

func (h *TenantQuotaUpdate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tenantID := r.PathValue("tenantId")
	if caller := auth.Tenant(r.Context()); caller == "" || caller != tenantID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": deniedOtherTenant})
		return
	}
	var body struct {
		RequestsPerMinute *int   `json:"requestsPerMinute"`
		TokensPerMinute   *int64 `json:"tokensPerMinute"`
	}
	if err := decodeBody(r, &body); err != nil {
		badRequest(w)
		return
	}
	defaults := store.TenantQuota{RequestsPerMinute: h.defaults.RequestsPerMinute, TokensPerMinute: h.defaults.TokensPerMinute}
	patch := store.QuotaPatch{RequestsPerMinute: body.RequestsPerMinute, TokensPerMinute: body.TokensPerMinute}
	eff, err := h.writer.UpdateQuota(r.Context(), tenantID, defaults, patch)
	if errors.Is(err, store.ErrQuotaNegative) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if err != nil {
		http.Error(w, "quota update failed", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenantId": tenantID,
		"quota":    quotaJSON(eff.RequestsPerMinute, eff.TokensPerMinute),
	})
}

// decodeBody reads the JSON body into v. An empty body is fine: every field is optional.
func decodeBody(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(v)
	if err == io.EOF {
		return nil
	}
	return err
}
