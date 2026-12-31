// Package auth decides who the caller is, from the Bearer token and from nothing else. It mirrors
// the Java resource server (SecurityConfig, TokenIdentityValidator, TenantAllowlistValidator,
// TokenActor, ApiAuthenticationEntryPoint): same checks, same refusals, same answers.
package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
)

// Claim names, kept identical to the Java TokenActor.
const (
	TenantClaim = "tenant_id"
	RolesClaim  = "roles"
)

// Actor is what a verified token says about the caller.
type Actor struct {
	Subject string
	Tenant  string
	Roles   []string
}

// Account is the stable key of the authenticated account, as the Java TokenActor builds it. The
// detection scores an account under this key, wherever it connects from.
func (a Actor) Account() string {
	return "account:" + a.Tenant + "/" + a.Subject
}

// Has reports whether the actor carries the role.
func (a Actor) Has(role string) bool {
	for _, r := range a.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Verify checks a raw token and returns the caller. The error wraps ErrForged when the token is
// not one the issuer signed (unreadable, wrong algorithm, bad signature), which is an attack
// signal. An expired token or a missing claim is refused too, without that mark.
type Verify func(ctx context.Context, rawToken string) (Actor, error)

// ErrForged marks a token the issuer never signed.
var ErrForged = errors.New("token not signed by the issuer")

// ErrUnavailable marks a token that could not be checked: the issuer or its keys did not answer.
// It is an outage of ours, never an attack signal.
var ErrUnavailable = errors.New("issuer unavailable")

type ctxKey int

const actorKey ctxKey = 0

// Hooks lets the detection hear about refusals without this package knowing it.
type Hooks struct {
	// Forged is called when a request carries a token the issuer never signed.
	Forged func(r *http.Request)
	// Authenticated is called once a token is verified, before the request goes on.
	Authenticated func(r *http.Request, a Actor)
	// Unavailable is called when a token could not be checked because the issuer did not answer.
	Unavailable func(r *http.Request, err error)
}

// Authenticate reads the Bearer token. A valid one puts the actor in the context. No token passes
// through untouched: Require decides whether the route needs one. A token that fails is refused
// here with 401, like the Java BearerTokenAuthenticationFilter.
func Authenticate(verify Verify, hooks Hooks, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, present := bearer(r)
		if !present {
			next.ServeHTTP(w, r)
			return
		}
		actor, err := verify(r.Context(), raw)
		if err != nil {
			// "Bearer undefined" is a client bug. Three parts and a bad signature is not.
			if hooks.Forged != nil && errors.Is(err, ErrForged) && strings.Count(r.Header.Get("Authorization"), ".") == 2 {
				hooks.Forged(r)
			}
			if hooks.Unavailable != nil && errors.Is(err, ErrUnavailable) {
				hooks.Unavailable(r, err)
			}
			Unauthorized(w, r)
			return
		}
		if hooks.Authenticated != nil {
			hooks.Authenticated(r, actor)
		}
		next.ServeHTTP(w, r.WithContext(WithActor(r.Context(), actor)))
	})
}

// Require guards a handler behind Authenticate: no actor gives 401, an actor without the role
// gives 403. An empty role only asks for a valid token.
func Require(role string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		actor, ok := ActorFrom(r.Context())
		if !ok {
			Unauthorized(w, r)
			return
		}
		if role != "" && !actor.Has(role) {
			Forbidden(w)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// Unauthorized writes the one short answer every refusal gets: the reason would help someone who
// forges tokens. Same status, header and body as the Java ApiAuthenticationEntryPoint.
func Unauthorized(w http.ResponseWriter, r *http.Request) {
	challenge := "Bearer"
	if r.Header.Get("Authorization") != "" {
		challenge = `Bearer error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
}

// Forbidden writes the Java access-denied answer.
func Forbidden(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write([]byte(`{"error":"forbidden"}`))
}

// ActorFrom reads the actor placed by Authenticate.
func ActorFrom(ctx context.Context) (Actor, bool) {
	a, ok := ctx.Value(actorKey).(Actor)
	return a, ok
}

// WithActor returns a context carrying the actor, as Authenticate would.
func WithActor(ctx context.Context, a Actor) context.Context {
	return context.WithValue(ctx, actorKey, a)
}

// Tenant reads the caller's tenant. Empty when the request carries no valid token.
func Tenant(ctx context.Context) string {
	a, _ := ActorFrom(ctx)
	return a.Tenant
}

// WithTenant is for tests: a context carrying only a tenant.
func WithTenant(ctx context.Context, tenant string) context.Context {
	return WithActor(ctx, Actor{Subject: "test", Tenant: tenant})
}

// bearer returns the token and whether the request carries an Authorization header at all. A
// header that is not a Bearer token is present with an empty token, and fails verification.
func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if h == "" {
		return "", false
	}
	if len(h) > 7 && strings.EqualFold(h[:7], "Bearer ") {
		return strings.TrimSpace(h[7:]), true
	}
	return "", true
}
