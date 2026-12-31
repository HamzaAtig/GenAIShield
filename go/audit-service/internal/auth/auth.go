// Package auth validates the Bearer token the audit endpoint requires, exactly as the Java
// resource server does: a token signed by the issuer, carrying the expected audience, the OPS
// role, and the tenant_id claim. The tenant and roles claim names match TokenActor in Java.
package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Claim names, kept identical to the Java TokenActor.
const (
	TenantClaim = "tenant_id"
	RolesClaim  = "roles"
)

// Actor is what a verified token says about the caller.
type Actor struct {
	Tenant string
	Roles  []string
}

// Verify checks a raw token and returns the caller. It returns an error when the token is missing,
// unreadable, or fails a check (signature, dates, issuer, audience).
type Verify func(ctx context.Context, rawToken string) (Actor, error)

type ctxKey int

const tenantKey ctxKey = 0

// ErrNoToken is returned when a request carries no Bearer token.
var ErrNoToken = errors.New("no bearer token")

// OIDC builds a Verify backed by the issuer's published keys. It reads the issuer configuration
// lazily, on the first request, and retries until the issuer answers, so this service may start
// before the issuer does. This matches the Java resource server, which reads the keys on the
// first request too.
func OIDC(issuer, audience string) Verify {
	l := &lazy{issuer: issuer, audience: audience}
	return l.verify
}

type lazy struct {
	issuer   string
	audience string
	mu       sync.Mutex
	verifier *oidc.IDTokenVerifier
}

func (l *lazy) verify(ctx context.Context, raw string) (Actor, error) {
	l.mu.Lock()
	if l.verifier == nil {
		provider, err := oidc.NewProvider(ctx, l.issuer)
		if err != nil {
			l.mu.Unlock()
			return Actor{}, err
		}
		l.verifier = provider.Verifier(&oidc.Config{ClientID: l.audience})
	}
	verifier := l.verifier
	l.mu.Unlock()

	token, err := verifier.Verify(ctx, raw)
	if err != nil {
		return Actor{}, err
	}
	var claims struct {
		Tenant string   `json:"tenant_id"`
		Roles  []string `json:"roles"`
	}
	if err := token.Claims(&claims); err != nil {
		return Actor{}, err
	}
	return Actor{Tenant: claims.Tenant, Roles: safeRoles(claims.Roles)}, nil
}

// Require guards a handler: a valid token is needed (else 401), and it must carry the role (else
// 403). The caller's tenant is placed in the context for the handler to scope its query.
func Require(verify Verify, role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := bearer(r)
		if raw == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		actor, err := verify(r.Context(), raw)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !has(actor.Roles, role) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		ctx := context.WithValue(r.Context(), tenantKey, actor.Tenant)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// Tenant reads the caller's tenant placed by Require. Empty when none was set.
func Tenant(ctx context.Context) string {
	if v, ok := ctx.Value(tenantKey).(string); ok {
		return v
	}
	return ""
}

// WithTenant is for tests: it returns a context carrying a tenant, as Require would.
func WithTenant(ctx context.Context, tenant string) context.Context {
	return context.WithValue(ctx, tenantKey, tenant)
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func has(roles []string, role string) bool {
	for _, r := range roles {
		if r == role {
			return true
		}
	}
	return false
}

// safeRoles drops a role of an unexpected form, giving the caller fewer rights and never more,
// like the Java SafeIdentifier filter.
func safeRoles(roles []string) []string {
	out := make([]string, 0, len(roles))
	for _, r := range roles {
		if isSafe(r) {
			out = append(out, r)
		}
	}
	return out
}

func isSafe(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		ok := c == '_' || c == '-' || c == '.' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !ok {
			return false
		}
	}
	return true
}
