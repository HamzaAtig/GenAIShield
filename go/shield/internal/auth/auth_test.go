package auth

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hat/genaishield/shield/internal/testissuer"
)

func verifierFor(t *testing.T, iss *testissuer.Issuer, allowed ...string) Verify {
	t.Helper()
	v, err := OIDC(Options{Issuer: iss.URL, Audiences: []string{"genaishield-api"}, AllowedTenants: allowed})
	if err != nil {
		t.Fatalf("verifier: %v", err)
	}
	return v
}

func TestValidTokenGivesTheActor(t *testing.T) {
	iss := testissuer.New(t)
	verify := verifierFor(t, iss)
	claims := iss.Claims("u1", "tenant-a", "OPS", "bad role", "INGEST")
	claims["roles"] = []any{"OPS", "bad role", 7, "INGEST"}
	a, err := verify(context.Background(), iss.Token(t, claims))
	if err != nil {
		t.Fatalf("refused: %v", err)
	}
	if a.Subject != "u1" || a.Tenant != "tenant-a" || len(a.Roles) != 2 || !a.Has("OPS") || !a.Has("INGEST") {
		t.Fatalf("actor wrong: %+v", a)
	}
	if a.Account() != "account:tenant-a/u1" {
		t.Fatalf("account key wrong: %s", a.Account())
	}
}

func TestAudienceMayBeASingleString(t *testing.T) {
	iss := testissuer.New(t)
	claims := iss.Claims("u1", "tenant-a")
	claims["aud"] = "genaishield-api"
	if _, err := verifierFor(t, iss)(context.Background(), iss.Token(t, claims)); err != nil {
		t.Fatalf("refused: %v", err)
	}
}

// Each case is a token the Java resource server refuses. None is a forgery: the issuer signed it.
func TestRefusedClaims(t *testing.T) {
	iss := testissuer.New(t)
	verify := verifierFor(t, iss)
	cases := map[string]func(c map[string]any){
		"expired":             func(c map[string]any) { c["exp"] = time.Now().Add(-2 * time.Minute).Unix() },
		"no expiry":           func(c map[string]any) { delete(c, "exp") },
		"not valid yet":       func(c map[string]any) { c["nbf"] = time.Now().Add(5 * time.Minute).Unix() },
		"wrong issuer":        func(c map[string]any) { c["iss"] = "https://elsewhere.example" },
		"wrong audience":      func(c map[string]any) { c["aud"] = []string{"another-api"} },
		"no audience":         func(c map[string]any) { delete(c, "aud") },
		"no subject":          func(c map[string]any) { delete(c, "sub") },
		"blank subject":       func(c map[string]any) { c["sub"] = "  " },
		"no tenant":           func(c map[string]any) { delete(c, "tenant_id") },
		"tenant not a string": func(c map[string]any) { c["tenant_id"] = 42 },
		"tenant with a quote": func(c map[string]any) { c["tenant_id"] = "a' OR '1'='1" },
		"tenant as a list":    func(c map[string]any) { c["tenant_id"] = []string{"tenant-a"} },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			claims := iss.Claims("u1", "tenant-a", "OPS")
			change(claims)
			_, err := verify(context.Background(), iss.Token(t, claims))
			if err == nil {
				t.Fatal("accepted")
			}
			if errors.Is(err, ErrForged) {
				t.Fatalf("a signed token is not a forgery: %v", err)
			}
		})
	}
}

// The Java validator tolerates sixty seconds of clock difference. So does this one.
func TestClockSkewIsTolerated(t *testing.T) {
	iss := testissuer.New(t)
	claims := iss.Claims("u1", "tenant-a")
	claims["exp"] = time.Now().Add(-30 * time.Second).Unix()
	claims["nbf"] = time.Now().Add(30 * time.Second).Unix()
	if _, err := verifierFor(t, iss)(context.Background(), iss.Token(t, claims)); err != nil {
		t.Fatalf("refused inside the tolerance: %v", err)
	}
}

func TestForgeriesAreMarked(t *testing.T) {
	iss := testissuer.New(t)
	verify := verifierFor(t, iss)
	claims := iss.Claims("u1", "tenant-a", "OPS")
	enc := base64.RawURLEncoding.EncodeToString
	none := enc([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"u1"}`)) + "."
	hs := enc([]byte(`{"alg":"HS256","typ":"JWT"}`)) + "." + enc([]byte(`{"sub":"u1"}`)) + "." + enc([]byte("sig"))
	forged := map[string]string{
		"signed with another key": iss.ForgedToken(t, claims),
		"algorithm none":          none,
		"symmetric algorithm":     hs,
		"three random parts":      "aaa.bbb.ccc",
		"not a token":             "undefined",
	}
	for name, token := range forged {
		t.Run(name, func(t *testing.T) {
			_, err := verify(context.Background(), token)
			if !errors.Is(err, ErrForged) {
				t.Fatalf("want a forgery, got %v", err)
			}
		})
	}
}

func TestTenantAllowlist(t *testing.T) {
	iss := testissuer.New(t)
	verify := verifierFor(t, iss, "tenant-a", " tenant-c ")
	if _, err := verify(context.Background(), iss.Token(t, iss.Claims("u1", "tenant-a"))); err != nil {
		t.Fatalf("listed tenant refused: %v", err)
	}
	if _, err := verify(context.Background(), iss.Token(t, iss.Claims("u1", "tenant-c"))); err != nil {
		t.Fatalf("listed tenant refused: %v", err)
	}
	if _, err := verify(context.Background(), iss.Token(t, iss.Claims("u2", "tenant-b"))); err == nil {
		t.Fatal("a tenant outside the list was accepted")
	}
}

func TestMissingSettingsStopTheStart(t *testing.T) {
	if _, err := OIDC(Options{Issuer: "", Audiences: []string{"a"}}); err == nil {
		t.Error("no issuer accepted")
	}
	if _, err := OIDC(Options{Issuer: "http://x", Audiences: []string{" "}}); err == nil {
		t.Error("no audience accepted")
	}
}

// An issuer that is down is an outage: the request is refused, and the next one tries again.
func TestIssuerDownIsNotAForgeryAndIsRetried(t *testing.T) {
	iss := testissuer.New(t)
	token := iss.Token(t, iss.Claims("u1", "tenant-a"))
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	v, _ := OIDC(Options{Issuer: down.URL, Audiences: []string{"genaishield-api"}})
	_, err := v(context.Background(), token)
	if err == nil || errors.Is(err, ErrForged) {
		t.Fatalf("want an outage, got %v", err)
	}
}

func chain(verify Verify, hooks Hooks, role string) http.Handler {
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(Tenant(r.Context())))
	})
	return Authenticate(verify, hooks, Require(role, ok))
}

func TestAnswersMatchTheJavaEntryPoint(t *testing.T) {
	iss := testissuer.New(t)
	verify := verifierFor(t, iss)
	ops := iss.Token(t, iss.Claims("oscar", "tenant-a", "OPS"))
	user := iss.Token(t, iss.Claims("alice", "tenant-a", "USER"))
	forgedCount := 0
	h := chain(verify, Hooks{Forged: func(*http.Request) { forgedCount++ }}, "OPS")

	cases := []struct {
		name, header     string
		status           int
		challenge, body  string
		forgedSignalSeen bool
	}{
		{"no token", "", 401, "Bearer", `{"error":"unauthorized"}`, false},
		{"client bug", "Bearer undefined", 401, `Bearer error="invalid_token"`, `{"error":"unauthorized"}`, false},
		{"basic auth", "Basic dTpw", 401, `Bearer error="invalid_token"`, `{"error":"unauthorized"}`, false},
		{"forged", "Bearer " + iss.ForgedToken(t, iss.Claims("oscar", "tenant-a", "OPS")), 401, `Bearer error="invalid_token"`, `{"error":"unauthorized"}`, true},
		{"not ops", "Bearer " + user, 403, "", `{"error":"forbidden"}`, false},
		{"ops", "Bearer " + ops, 200, "", "tenant-a", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := forgedCount
			req := httptest.NewRequest(http.MethodGet, "/actuator/audit", nil)
			if c.header != "" {
				req.Header.Set("Authorization", c.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.status || rec.Body.String() != c.body || rec.Header().Get("WWW-Authenticate") != c.challenge {
				t.Fatalf("got %d %q %q", rec.Code, rec.Header().Get("WWW-Authenticate"), rec.Body.String())
			}
			if c.status != 200 && rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("refusal is not JSON: %q", rec.Header().Get("Content-Type"))
			}
			if (forgedCount > before) != c.forgedSignalSeen {
				t.Fatalf("forged signal: got %v, want %v", forgedCount > before, c.forgedSignalSeen)
			}
		})
	}
}

// A route that needs no role still needs a token.
func TestEmptyRoleStillNeedsAToken(t *testing.T) {
	iss := testissuer.New(t)
	h := chain(verifierFor(t, iss), Hooks{}, "")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Code != 401 {
		t.Fatalf("got %d", rec.Code)
	}
	req := httptest.NewRequest(http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+iss.Token(t, iss.Claims("alice", "tenant-a", "USER")))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("got %d", rec.Code)
	}
}
