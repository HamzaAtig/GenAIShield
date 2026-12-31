// Command shieldd is the GenAIShield backend in Go. It grows one module at a time behind the
// reverse proxy, next to the Java service it replaces, on the same database and the same issuer.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hat/genaishield/shield/internal/audit"
	"github.com/hat/genaishield/shield/internal/auth"
	"github.com/hat/genaishield/shield/internal/config"
	"github.com/hat/genaishield/shield/internal/httpapi"
	"github.com/hat/genaishield/shield/internal/sentinel"
	"github.com/hat/genaishield/shield/internal/server"
	"github.com/hat/genaishield/shield/internal/store"
	"github.com/hat/genaishield/shield/internal/threat"
)

func main() {
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))
	if err := run(); err != nil {
		slog.Error("shieldd stopped", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	start := time.Now()
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.Guard(); err != nil {
		return err
	}
	if len(cfg.AllowedTenants) == 0 {
		slog.Warn("no tenant allowlist: every tenant the issuer signs is accepted, set GENAISHIELD_ALLOWED_TENANTS outside a development machine")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := store.InstallSchema(ctx, pool); err != nil {
		return errors.New("runtime state schema: " + err.Error())
	}
	go maintain(ctx, pool, cfg.AuditRetention)

	verify, err := auth.OIDC(auth.Options{Issuer: cfg.Issuer, Audiences: cfg.Audiences, AllowedTenants: cfg.AllowedTenants})
	if err != nil {
		return err
	}
	proxies, err := sentinel.ParseProxies(cfg.TrustedProxies)
	if err != nil {
		return errors.New("SHIELD_TRUSTED_PROXIES: " + err.Error())
	}
	mode, _ := sentinel.ParseMode(cfg.SentinelMode)

	audits := store.New(pool)
	tenants := store.NewTenant(pool)
	settings := threat.Defaults()
	monitor := threat.NewMonitor(settings, threat.NewFallback(store.NewThreat(pool), settings.MaxCallers), cfg.StateCache, nil)
	filter := &sentinel.Filter{
		Mode:        mode,
		Monitor:     monitor,
		Honeytokens: sentinel.NewHoneytokens(cfg.SentinelSecret),
		Audit:       audit.NewRecorder(os.Stdout, audits, nil),
		Proxies:     proxies,
		Headers:     server.SecurityHeaders,
	}

	policyDefaults := httpapi.PolicyDefaults{
		ModerationWarn: cfg.PolicyModerationWarn, ModerationBlock: cfg.PolicyModerationBlock, RejectPoisoned: cfg.PolicyRejectPoisoned}
	quotaDefaults := httpapi.QuotaDefaults{
		RequestsPerMinute: cfg.QuotaRequestsPerMinute, TokensPerMinute: cfg.QuotaTokensPerMinute}

	handler := server.New(server.Deps{
		Verify: verify,
		Filter: filter,
		Ready:  pool.Ping,
		Routes: server.Routes{
			Audit:           httpapi.NewAudit(audits),
			TenantPolicy:    httpapi.NewTenantPolicy(tenants, policyDefaults),
			TenantPolicySet: httpapi.NewTenantPolicyUpdate(tenants, policyDefaults),
			TenantQuota:     httpapi.NewTenantQuota(tenants, quotaDefaults),
			TenantQuotaSet:  httpapi.NewTenantQuotaUpdate(tenants, quotaDefaults),
			Sentinel:        httpapi.NewSentinel(monitor),
			SentinelRelease: httpapi.NewSentinelRelease(monitor),
		},
	})

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    8 << 10,
	}
	failed := make(chan error, 1)
	go func() {
		slog.Info("shieldd started", "after", time.Since(start).String(), "addr", cfg.Addr, "sentinel", cfg.SentinelMode)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			failed <- err
		}
	}()

	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	// Requests in flight get time to finish before the database pool closes.
	shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}

// maintain removes expired rows once at start, then once an hour, like the Java maintenance.
func maintain(ctx context.Context, pool *pgxpool.Pool, auditRetention time.Duration) {
	tick := time.NewTicker(time.Hour)
	defer tick.Stop()
	for {
		removed, err := store.Purge(ctx, pool, time.Now(), auditRetention)
		switch {
		case err != nil && ctx.Err() == nil:
			slog.Warn("runtime state: maintenance failed, it will run again", "error", err.Error())
		case removed > 0:
			slog.Info("runtime state: expired rows removed", "rows", removed)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}
