// Package config reads the service settings from the environment. The names and the defaults are
// the ones of the Java application.yml, so one environment configures either service. A value
// that cannot be read stops the start: a typo must never silently become a default.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// DevDBPassword is the database password shipped for local tests. It is public, so it is never
// acceptable once the service is reachable from another machine.
const DevDBPassword = "genaishield"

// Config holds what the service needs to run.
type Config struct {
	// Addr is the listen address. Loopback by default, like the Java service.
	Addr        string
	Issuer      string
	Audiences   []string
	DatabaseURL string
	// AllowedTenants: empty accepts every tenant the issuer signs.
	AllowedTenants []string
	// AllowInsecureIssuer accepts a plain http issuer off loopback, for an isolated lab network.
	AllowInsecureIssuer bool

	// SentinelMode is OFF, OBSERVE or ENFORCE.
	SentinelMode string
	// SentinelSecret signs the decoy keys. Set it to recognize stolen keys after a restart.
	SentinelSecret string
	// TrustedProxies are the reverse proxies whose X-Forwarded-For is believed. Empty: none.
	TrustedProxies []string
	// StateCache is how long a score read for a request is reused.
	StateCache time.Duration
	// AuditRetention: audit events older than this leave the database. Zero keeps them all.
	AuditRetention time.Duration

	// The baseline a tenant runs on without an override. It must match the Java configuration,
	// or the two services report different defaults during the migration.
	PolicyModerationWarn   float64
	PolicyModerationBlock  float64
	PolicyRejectPoisoned   bool
	QuotaRequestsPerMinute int
	QuotaTokensPerMinute   int64
}

// Load reads the environment.
func Load() (Config, error) {
	r := reader{}
	c := Config{
		Addr:                r.str("SHIELD_ADDR", "127.0.0.1:8090"),
		Issuer:              r.str("AUTH_ISSUER_URI", "http://localhost:8081/realms/genaishield"),
		Audiences:           list(r.str("AUTH_AUDIENCE", "genaishield-api")),
		DatabaseURL:         r.str("DATABASE_URL", "postgres://genaishield:genaishield@localhost:5432/genaishield"),
		AllowedTenants:      list(r.str("GENAISHIELD_ALLOWED_TENANTS", "")),
		AllowInsecureIssuer: r.boolean("GENAISHIELD_ALLOW_INSECURE_ISSUER", false),

		SentinelMode:   strings.ToUpper(r.str("SENTINEL_MODE", "observe")),
		SentinelSecret: r.str("SENTINEL_SECRET", ""),
		TrustedProxies: list(r.str("SHIELD_TRUSTED_PROXIES", "")),
		StateCache:     time.Duration(r.integer("GENAISHIELD_STATE_CACHE_SECONDS", 5)) * time.Second,
		AuditRetention: time.Duration(r.integer("GENAISHIELD_AUDIT_RETENTION_DAYS", 90)) * 24 * time.Hour,

		PolicyModerationWarn:  r.float("GENAISHIELD_POLICY_MODERATION_WARN", 2.0),
		PolicyModerationBlock: r.float("GENAISHIELD_POLICY_MODERATION_BLOCK", 4.0),
		// The documented name first, then the one Spring derives from the property path.
		PolicyRejectPoisoned: r.boolean("GENAISHIELD_INGEST_REJECT_POISONED",
			r.boolean("GENAISHIELD_REJECT_POISONED", true)),
		QuotaRequestsPerMinute: int(r.integer("GENAISHIELD_QUOTA_REQUESTS_PER_MINUTE", 120)),
		QuotaTokensPerMinute:   r.integer("GENAISHIELD_QUOTA_TOKENS_PER_MINUTE", 100000),
	}
	if c.StateCache < 0 {
		r.fail("GENAISHIELD_STATE_CACHE_SECONDS cannot be negative")
	}
	if c.AuditRetention < 0 {
		r.fail("GENAISHIELD_AUDIT_RETENTION_DAYS cannot be negative")
	}
	switch c.SentinelMode {
	case "OFF", "OBSERVE", "ENFORCE":
	default:
		r.fail("SENTINEL_MODE must be off, observe or enforce")
	}
	if len(r.problems) > 0 {
		return Config{}, errors.New("invalid settings: " + strings.Join(r.problems, "; "))
	}
	return c, nil
}

// Guard refuses a configuration that is unsafe to expose. The defaults are made for a loopback
// address: an issuer over plain http and a database password written in this repository. They
// are harmless while nothing listens outside the machine. Once the address is not loopback they
// are not, so the start stops and says why. It mirrors the Java DeploymentGuard.
func (c Config) Guard() error {
	problems := c.Problems()
	if len(problems) == 0 {
		return nil
	}
	host := listenHost(c.Addr)
	if host == "" {
		host = "every interface"
	}
	return fmt.Errorf("refusing to start on %s with development settings: %s", host, strings.Join(problems, "; "))
}

// Problems lists what makes this configuration unsafe to expose. Empty on a loopback address.
func (c Config) Problems() []string {
	var problems []string
	if IsLoopback(listenHost(c.Addr)) {
		return problems
	}
	issuer := strings.ToLower(strings.TrimSpace(c.Issuer))
	if !strings.HasPrefix(issuer, "https://") && !c.AllowInsecureIssuer {
		problems = append(problems, "the token issuer is not https (set AUTH_ISSUER_URI, or "+
			"GENAISHIELD_ALLOW_INSECURE_ISSUER=true on an isolated network)")
	}
	if password := dbPassword(c.DatabaseURL); strings.TrimSpace(password) == "" || password == DevDBPassword {
		problems = append(problems, "the database password is the development default (set DATABASE_URL)")
	}
	return problems
}

// IsLoopback reports a loopback listen host. An empty host means every interface, so it is not.
func IsLoopback(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "localhost" || h == "::1" || h == "[::1]" || strings.HasPrefix(h, "127.")
}

func listenHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return host
}

func dbPassword(dsn string) string {
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		return ""
	}
	password, _ := u.User.Password()
	return password
}

// reader reads typed values and gathers every problem, so one start reports them all.
type reader struct {
	problems []string
}

func (r *reader) fail(problem string) { r.problems = append(r.problems, problem) }

func (r *reader) str(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func (r *reader) float(key string, def float64) float64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	f, err := strconv.ParseFloat(v, 64)
	if err != nil {
		r.fail(key + " is not a number")
		return def
	}
	return f
}

func (r *reader) integer(key string, def int64) int64 {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		r.fail(key + " is not an integer")
		return def
	}
	return n
}

func (r *reader) boolean(key string, def bool) bool {
	v := os.Getenv(key)
	if v == "" {
		return def
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		r.fail(key + " is not true or false")
		return def
	}
	return b
}

// list splits a comma-separated value, dropping blanks.
func list(v string) []string {
	out := []string{}
	for _, p := range strings.Split(v, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}
