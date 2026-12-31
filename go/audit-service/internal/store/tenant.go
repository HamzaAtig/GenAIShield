package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Validation errors, worded exactly like the Java registries so the message reaches the operator
// unchanged in the 400 body.
var (
	ErrPolicyThreshold = errors.New("A moderation threshold must be positive.")
	ErrQuotaNegative   = errors.New("A quota cannot be negative. Zero cuts the tenant off.")
)

// PolicyPatch is a partial change: a nil field leaves that setting unchanged.
type PolicyPatch struct {
	ModerationWarn  *float64
	ModerationBlock *float64
	RejectPoisoned  *bool
}

// QuotaPatch is a partial change: a nil field leaves that setting unchanged.
type QuotaPatch struct {
	RequestsPerMinute *int
	TokensPerMinute   *int64
}

// patchPolicy applies a partial change over a base, matching Java InMemoryTenantPolicyRegistry:
// a threshold must be positive, and warn is clamped to at most block so a bad pair cannot disable
// blocking.
func patchPolicy(base TenantPolicy, p PolicyPatch) (TenantPolicy, error) {
	warn, block, reject := base.ModerationWarn, base.ModerationBlock, base.RejectPoisoned
	if p.ModerationWarn != nil {
		warn = *p.ModerationWarn
	}
	if p.ModerationBlock != nil {
		block = *p.ModerationBlock
	}
	if p.RejectPoisoned != nil {
		reject = *p.RejectPoisoned
	}
	if warn <= 0 || block <= 0 {
		return TenantPolicy{}, ErrPolicyThreshold
	}
	if warn > block {
		warn = block
	}
	return TenantPolicy{ModerationWarn: warn, ModerationBlock: block, RejectPoisoned: reject}, nil
}

// patchQuota applies a partial change over a base, matching Java InMemoryTenantQuotaRegistry:
// zero cuts the tenant off, a negative value is refused.
func patchQuota(base TenantQuota, p QuotaPatch) (TenantQuota, error) {
	requests, tokens := base.RequestsPerMinute, base.TokensPerMinute
	if p.RequestsPerMinute != nil {
		requests = *p.RequestsPerMinute
	}
	if p.TokensPerMinute != nil {
		tokens = *p.TokensPerMinute
	}
	if requests < 0 || tokens < 0 {
		return TenantQuota{}, ErrQuotaNegative
	}
	return TenantQuota{RequestsPerMinute: requests, TokensPerMinute: tokens}, nil
}

// TenantPolicy is a per-tenant security setting override, shaped like the Java
// TenantPolicyRegistry.TenantPolicy.
type TenantPolicy struct {
	ModerationWarn  float64
	ModerationBlock float64
	RejectPoisoned  bool
}

// TenantQuota is a per-tenant quota override, shaped like the Java TenantQuotaRegistry.TenantQuota.
type TenantQuota struct {
	RequestsPerMinute int
	TokensPerMinute   int64
}

// Tenant reads the per-tenant override tables. Read only, like the audit store.
type Tenant struct {
	pool *pgxpool.Pool
}

// NewTenant builds a reader over the pool.
func NewTenant(pool *pgxpool.Pool) *Tenant {
	return &Tenant{pool: pool}
}

// PolicyOverride returns the tenant's policy override, or nil when the tenant runs on the defaults.
func (t *Tenant) PolicyOverride(ctx context.Context, tenantID string) (*TenantPolicy, error) {
	if tenantID == "" {
		return nil, nil
	}
	var p TenantPolicy
	err := t.pool.QueryRow(ctx,
		"SELECT moderation_warn, moderation_block, reject_poisoned FROM gs_tenant_policy WHERE tenant_id = $1",
		tenantID).Scan(&p.ModerationWarn, &p.ModerationBlock, &p.RejectPoisoned)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// QuotaOverride returns the tenant's quota override, or nil when the tenant runs on the defaults.
func (t *Tenant) QuotaOverride(ctx context.Context, tenantID string) (*TenantQuota, error) {
	if tenantID == "" {
		return nil, nil
	}
	var q TenantQuota
	err := t.pool.QueryRow(ctx,
		"SELECT requests_per_minute, tokens_per_minute FROM gs_tenant_quota WHERE tenant_id = $1",
		tenantID).Scan(&q.RequestsPerMinute, &q.TokensPerMinute)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &q, nil
}

// UpdatePolicy applies a partial change for a tenant and returns the new effective policy. It
// mirrors JdbcTenantPolicyRegistry: a per-tenant advisory lock inside the transaction, read the
// current override (or the defaults), patch, upsert. defaults is the baseline for a tenant that
// has no row yet.
func (t *Tenant) UpdatePolicy(ctx context.Context, tenantID string, defaults TenantPolicy, patch PolicyPatch) (TenantPolicy, error) {
	var out TenantPolicy
	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "policy:"+tenantID); err != nil {
		return out, err
	}
	base := defaults
	var cur TenantPolicy
	err = tx.QueryRow(ctx,
		"SELECT moderation_warn, moderation_block, reject_poisoned FROM gs_tenant_policy WHERE tenant_id = $1",
		tenantID).Scan(&cur.ModerationWarn, &cur.ModerationBlock, &cur.RejectPoisoned)
	if err == nil {
		base = cur
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	changed, verr := patchPolicy(base, patch)
	if verr != nil {
		return out, verr
	}
	if _, err := tx.Exec(ctx, `INSERT INTO gs_tenant_policy (tenant_id, moderation_warn, moderation_block, reject_poisoned)
		VALUES ($1, $2, $3, $4)
		ON CONFLICT (tenant_id) DO UPDATE SET moderation_warn = excluded.moderation_warn,
			moderation_block = excluded.moderation_block, reject_poisoned = excluded.reject_poisoned,
			updated_at = now()`,
		tenantID, changed.ModerationWarn, changed.ModerationBlock, changed.RejectPoisoned); err != nil {
		return out, err
	}
	if err := tx.Commit(ctx); err != nil {
		return out, err
	}
	return changed, nil
}

// UpdateQuota applies a partial change for a tenant and returns the new effective quota. It mirrors
// JdbcTenantQuotaRegistry.
func (t *Tenant) UpdateQuota(ctx context.Context, tenantID string, defaults TenantQuota, patch QuotaPatch) (TenantQuota, error) {
	var out TenantQuota
	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(ctx)

	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "quota:"+tenantID); err != nil {
		return out, err
	}
	base := defaults
	var cur TenantQuota
	err = tx.QueryRow(ctx,
		"SELECT requests_per_minute, tokens_per_minute FROM gs_tenant_quota WHERE tenant_id = $1",
		tenantID).Scan(&cur.RequestsPerMinute, &cur.TokensPerMinute)
	if err == nil {
		base = cur
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return out, err
	}
	changed, verr := patchQuota(base, patch)
	if verr != nil {
		return out, verr
	}
	if _, err := tx.Exec(ctx, `INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute)
		VALUES ($1, $2, $3)
		ON CONFLICT (tenant_id) DO UPDATE SET requests_per_minute = excluded.requests_per_minute,
			tokens_per_minute = excluded.tokens_per_minute, updated_at = now()`,
		tenantID, changed.RequestsPerMinute, changed.TokensPerMinute); err != nil {
		return out, err
	}
	if err := tx.Commit(ctx); err != nil {
		return out, err
	}
	return changed, nil
}
