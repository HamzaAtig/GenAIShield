package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/go-jose/go-jose/v4"

	"github.com/hat/genaishield/shield/internal/ident"
)

// ClockSkew is the tolerance on exp and nbf, the default of the Java JwtTimestampValidator.
const ClockSkew = 60 * time.Second

// discoveryTimeout bounds the read of the issuer configuration, so a silent issuer cannot hold
// every request.
const discoveryTimeout = 5 * time.Second

// Options says which tokens are accepted.
type Options struct {
	Issuer string
	// Audiences: the token must carry at least one.
	Audiences []string
	// AllowedTenants: when set, a token for any other tenant is refused, whatever the issuer signed.
	AllowedTenants []string
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
}

// OIDC builds a Verify backed by the issuer's published keys. The issuer configuration is read on
// the first request and retried until the issuer answers, so this service may start first, like
// the Java resource server.
//
// Every check is listed in verify, in the order Java applies them: algorithm and signature first,
// then dates, issuer, audience, subject and tenant, and the tenant allowlist.
func OIDC(o Options) (Verify, error) {
	if strings.TrimSpace(o.Issuer) == "" {
		return nil, errors.New("the token issuer is not set")
	}
	audiences := clean(o.Audiences)
	if len(audiences) == 0 {
		return nil, errors.New("the token audience is not set")
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	v := &verifier{issuer: o.Issuer, audiences: audiences, allowed: set(clean(o.AllowedTenants)), now: now}
	return v.verify, nil
}

type verifier struct {
	issuer    string
	audiences []string
	allowed   map[string]bool
	now       func() time.Time

	mu   sync.Mutex
	keys oidc.KeySet
}

func (v *verifier) keySet(ctx context.Context) (oidc.KeySet, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keys != nil {
		return v.keys, nil
	}
	ctx, cancel := context.WithTimeout(ctx, discoveryTimeout)
	defer cancel()
	provider, err := oidc.NewProvider(ctx, v.issuer)
	if err != nil {
		return nil, fmt.Errorf("%w: configuration: %v", ErrUnavailable, err)
	}
	var doc struct {
		JWKSURL string `json:"jwks_uri"`
	}
	if err := provider.Claims(&doc); err != nil || doc.JWKSURL == "" {
		return nil, fmt.Errorf("%w: configuration has no jwks_uri", ErrUnavailable)
	}
	// The key set outlives this request: it must not carry the request's cancellation.
	v.keys = oidc.NewRemoteKeySet(context.Background(), doc.JWKSURL)
	return v.keys, nil
}

type tokenClaims struct {
	Issuer  string          `json:"iss"`
	Subject string          `json:"sub"`
	Aud     json.RawMessage `json:"aud"`
	Exp     *float64        `json:"exp"`
	Nbf     *float64        `json:"nbf"`
	Tenant  any             `json:"tenant_id"`
	Roles   any             `json:"roles"`
}

func (v *verifier) verify(ctx context.Context, raw string) (Actor, error) {
	// Algorithm: RS256 only, like the Java decoder. A token that says "none" or HS256 stops here.
	if _, err := jose.ParseSignedCompact(raw, []jose.SignatureAlgorithm{jose.RS256}); err != nil {
		return Actor{}, fmt.Errorf("%w: %v", ErrForged, err)
	}
	keys, err := v.keySet(ctx)
	if err != nil {
		return Actor{}, err
	}
	payload, err := keys.VerifySignature(ctx, raw)
	if err != nil {
		// A key that cannot be fetched is an outage, not an attack.
		if strings.Contains(err.Error(), "fetching keys") {
			return Actor{}, fmt.Errorf("%w: keys: %v", ErrUnavailable, err)
		}
		return Actor{}, fmt.Errorf("%w: %v", ErrForged, err)
	}
	var c tokenClaims
	if err := json.Unmarshal(payload, &c); err != nil {
		return Actor{}, fmt.Errorf("%w: unreadable claims", ErrForged)
	}

	now := v.now()
	if c.Exp == nil {
		return Actor{}, errors.New("missing or invalid claim: exp")
	}
	if now.Add(-ClockSkew).After(unix(*c.Exp)) {
		return Actor{}, errors.New("token expired")
	}
	if c.Nbf != nil && now.Add(ClockSkew).Before(unix(*c.Nbf)) {
		return Actor{}, errors.New("token not valid yet")
	}
	if c.Issuer != v.issuer {
		return Actor{}, errors.New("wrong issuer")
	}
	if !anyOf(audience(c.Aud), v.audiences) {
		return Actor{}, errors.New("wrong audience")
	}
	if strings.TrimSpace(c.Subject) == "" {
		return Actor{}, errors.New("missing or invalid claim: sub")
	}
	tenant, ok := c.Tenant.(string)
	if !ok || !ident.Safe(tenant) {
		return Actor{}, errors.New("missing or invalid claim: " + TenantClaim)
	}
	if len(v.allowed) > 0 && !v.allowed[tenant] {
		return Actor{}, errors.New("tenant is not served by this deployment")
	}
	return Actor{Subject: c.Subject, Tenant: tenant, Roles: safeRoles(c.Roles)}, nil
}

func unix(seconds float64) time.Time {
	return time.Unix(0, int64(seconds*float64(time.Second)))
}

// audience reads the aud claim, which is a string or a list of strings.
func audience(raw json.RawMessage) []string {
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	var one string
	if json.Unmarshal(raw, &one) == nil && one != "" {
		return []string{one}
	}
	return nil
}

func anyOf(have, want []string) bool {
	for _, h := range have {
		for _, w := range want {
			if h == w {
				return true
			}
		}
	}
	return false
}

// safeRoles keeps the roles of the expected form. A role of another form is dropped: the caller
// gets fewer rights and never more, like the Java TokenActor.
func safeRoles(claim any) []string {
	values, _ := claim.([]any)
	out := make([]string, 0, len(values))
	for _, v := range values {
		if role, ok := v.(string); ok && ident.Safe(role) {
			out = append(out, role)
		}
	}
	return out
}

func clean(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if t := strings.TrimSpace(v); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func set(values []string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}
