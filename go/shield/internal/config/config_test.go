package config

import (
	"strings"
	"testing"
)

func TestDefaultsAreLoopbackAndPassTheGuard(t *testing.T) {
	c, err := Load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if c.Addr != "127.0.0.1:8090" || c.SentinelMode != "OBSERVE" || len(c.Audiences) != 1 {
		t.Fatalf("defaults wrong: %+v", c)
	}
	if err := c.Guard(); err != nil {
		t.Fatalf("loopback defaults refused: %v", err)
	}
}

// The cases follow the Java DeploymentGuard: off loopback, the development settings stop the start.
func TestGuard(t *testing.T) {
	secure := "postgres://app:S3cret-long@db:5432/genaishield"
	dev := "postgres://genaishield:genaishield@db:5432/genaishield"
	cases := []struct {
		name          string
		c             Config
		wantProblems  int
		wantInMessage string
	}{
		{"loopback with dev settings", Config{Addr: "127.0.0.1:8090", Issuer: "http://kc", DatabaseURL: dev}, 0, ""},
		{"localhost", Config{Addr: "localhost:8090", Issuer: "http://kc", DatabaseURL: dev}, 0, ""},
		{"every interface, all dev", Config{Addr: ":8090", Issuer: "http://kc", DatabaseURL: dev}, 2, "every interface"},
		{"exposed, https and real password", Config{Addr: "0.0.0.0:8090", Issuer: "https://kc", DatabaseURL: secure}, 0, ""},
		{"exposed, http issuer", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: secure}, 1, "issuer is not https"},
		{"exposed, http issuer allowed", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: secure, AllowInsecureIssuer: true}, 0, ""},
		{"the allowance never excuses the password", Config{Addr: "0.0.0.0:8090", Issuer: "http://kc", DatabaseURL: dev, AllowInsecureIssuer: true}, 1, "database password"},
		{"no password at all", Config{Addr: "10.0.0.5:8090", Issuer: "https://kc", DatabaseURL: "postgres://app@db/x"}, 1, "database password"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(tc.c.Problems()); got != tc.wantProblems {
				t.Fatalf("problems: got %d, want %d: %v", got, tc.wantProblems, tc.c.Problems())
			}
			err := tc.c.Guard()
			if (err != nil) != (tc.wantProblems > 0) {
				t.Fatalf("guard: %v", err)
			}
			if err != nil && !strings.Contains(err.Error(), tc.wantInMessage) {
				t.Fatalf("message %q lacks %q", err.Error(), tc.wantInMessage)
			}
		})
	}
}

func TestATypoStopsTheStart(t *testing.T) {
	t.Setenv("GENAISHIELD_QUOTA_REQUESTS_PER_MINUTE", "12O")
	t.Setenv("SENTINEL_MODE", "enforced")
	_, err := Load()
	if err == nil {
		t.Fatal("a bad value became a default")
	}
	for _, want := range []string{"GENAISHIELD_QUOTA_REQUESTS_PER_MINUTE", "SENTINEL_MODE"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not name %s: %v", want, err)
		}
	}
}

func TestRejectPoisonedReadsBothNames(t *testing.T) {
	t.Setenv("GENAISHIELD_REJECT_POISONED", "false")
	c, _ := Load()
	if c.PolicyRejectPoisoned {
		t.Error("GENAISHIELD_REJECT_POISONED ignored")
	}
	t.Setenv("GENAISHIELD_INGEST_REJECT_POISONED", "true")
	c, _ = Load()
	if !c.PolicyRejectPoisoned {
		t.Error("the derived name should win")
	}
}
