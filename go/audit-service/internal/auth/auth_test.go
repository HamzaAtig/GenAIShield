package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func fakeVerify(ctx context.Context, raw string) (Actor, error) {
	switch raw {
	case "ops":
		return Actor{Tenant: "t1", Roles: []string{"OPS"}}, nil
	case "noops":
		return Actor{Tenant: "t1", Roles: []string{"INGEST"}}, nil
	default:
		return Actor{}, errors.New("invalid")
	}
}

func guarded(t *testing.T, seenTenant *string) http.Handler {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*seenTenant = Tenant(r.Context())
		w.WriteHeader(http.StatusOK)
	})
	return Require(fakeVerify, "OPS", next)
}

func TestRequireStatuses(t *testing.T) {
	cases := []struct {
		name   string
		header string
		want   int
	}{
		{"no token", "", http.StatusUnauthorized},
		{"bad token", "Bearer nope", http.StatusUnauthorized},
		{"not ops", "Bearer noops", http.StatusForbidden},
		{"ops", "Bearer ops", http.StatusOK},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var seen string
			req := httptest.NewRequest(http.MethodGet, "/actuator/audit", nil)
			if c.header != "" {
				req.Header.Set("Authorization", c.header)
			}
			rec := httptest.NewRecorder()
			guarded(t, &seen).ServeHTTP(rec, req)
			if rec.Code != c.want {
				t.Fatalf("status %d, want %d", rec.Code, c.want)
			}
			if c.want == http.StatusOK && seen != "t1" {
				t.Fatalf("tenant not placed in context: %q", seen)
			}
		})
	}
}

func TestSafeRolesDropsOddValues(t *testing.T) {
	in := []string{"OPS", "bad role", "", "INGEST", "a;b"}
	out := safeRoles(in)
	if len(out) != 2 || out[0] != "OPS" || out[1] != "INGEST" {
		t.Fatalf("got %v", out)
	}
}
