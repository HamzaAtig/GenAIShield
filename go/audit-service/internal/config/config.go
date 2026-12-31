// Package config reads the service settings from the environment, with development defaults that
// match the Java application.yml on a loopback machine.
package config

import (
	"os"
	"strconv"
)

// Config holds what the service needs to run.
type Config struct {
	Addr        string
	Issuer      string
	Audience    string
	DatabaseURL string

	// Defaults mirror the Java registry defaults. They must match the Java configuration so the
	// two services report the same baseline for a tenant without an override.
	PolicyModerationWarn   float64
	PolicyModerationBlock  float64
	PolicyRejectPoisoned   bool
	QuotaRequestsPerMinute int
	QuotaTokensPerMinute   int64
}

// Load reads the environment. The defaults point at the local compose stack and match the Java
// property defaults (genaishield.policy.*, genaishield.quota.*, genaishield.ingest.reject-poisoned).
func Load() Config {
	return Config{
		Addr:        env("AUDIT_ADDR", ":8090"),
		Issuer:      env("AUTH_ISSUER_URI", "http://localhost:8081/realms/genaishield"),
		Audience:    env("AUTH_AUDIENCE", "genaishield-api"),
		DatabaseURL: env("DATABASE_URL", "postgres://genaishield:genaishield@localhost:5432/genaishield"),

		PolicyModerationWarn:   envFloat("GENAISHIELD_POLICY_MODERATION_WARN", 2.0),
		PolicyModerationBlock:  envFloat("GENAISHIELD_POLICY_MODERATION_BLOCK", 4.0),
		PolicyRejectPoisoned:   envBool("GENAISHIELD_INGEST_REJECT_POISONED", true),
		QuotaRequestsPerMinute: int(envInt("GENAISHIELD_QUOTA_REQUESTS_PER_MINUTE", 120)),
		QuotaTokensPerMinute:   envInt("GENAISHIELD_QUOTA_TOKENS_PER_MINUTE", 100000),
	}
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envFloat(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func envInt(key string, def int64) int64 {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil {
			return n
		}
	}
	return def
}

func envBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			return b
		}
	}
	return def
}
