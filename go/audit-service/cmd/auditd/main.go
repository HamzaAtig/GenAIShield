// Command auditd serves the audit read endpoint in Go, as the first module of the strangler
// migration. It shares the Java service's Postgres table and issuer, and matches its contract:
// GET /actuator/audit, OPS role, scoped to the caller's tenant.
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/hat/genaishield/audit-service/internal/auth"
	"github.com/hat/genaishield/audit-service/internal/config"
	"github.com/hat/genaishield/audit-service/internal/httpapi"
	"github.com/hat/genaishield/audit-service/internal/store"
)

func main() {
	start := time.Now()
	cfg := config.Load()

	pool, err := pgxpool.New(context.Background(), cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("database pool: %v", err)
	}
	defer pool.Close()

	verify := auth.OIDC(cfg.Issuer, cfg.Audience)
	audit := httpapi.NewAudit(store.New(pool))
	tenant := store.NewTenant(pool)
	policyDefaults := httpapi.PolicyDefaults{
		ModerationWarn: cfg.PolicyModerationWarn, ModerationBlock: cfg.PolicyModerationBlock, RejectPoisoned: cfg.PolicyRejectPoisoned}
	quotaDefaults := httpapi.QuotaDefaults{
		RequestsPerMinute: cfg.QuotaRequestsPerMinute, TokensPerMinute: cfg.QuotaTokensPerMinute}
	policy := httpapi.NewTenantPolicy(tenant, policyDefaults)
	quota := httpapi.NewTenantQuota(tenant, quotaDefaults)
	policyUpdate := httpapi.NewTenantPolicyUpdate(tenant, policyDefaults)
	quotaUpdate := httpapi.NewTenantQuotaUpdate(tenant, quotaDefaults)
	threat := store.NewThreat(pool)
	sentinel := httpapi.NewSentinel(threat)
	sentinelRelease := httpapi.NewSentinelRelease(threat)

	mux := http.NewServeMux()
	mux.HandleFunc("GET /actuator/health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"UP"}`))
	})
	mux.Handle("GET /actuator/audit", auth.Require(verify, "OPS", audit))
	mux.Handle("GET /actuator/tenantpolicy", auth.Require(verify, "OPS", policy))
	mux.Handle("GET /actuator/tenantquota", auth.Require(verify, "OPS", quota))
	mux.Handle("POST /actuator/tenantpolicy/{tenantId}", auth.Require(verify, "OPS", policyUpdate))
	mux.Handle("POST /actuator/tenantquota/{tenantId}", auth.Require(verify, "OPS", quotaUpdate))
	mux.Handle("GET /actuator/sentinel", auth.Require(verify, "OPS", sentinel))
	mux.Handle("POST /actuator/sentinel/{caller}", auth.Require(verify, "OPS", sentinelRelease))

	srv := &http.Server{Addr: cfg.Addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}

	go func() {
		log.Printf("audit-service started in %s, listening on %s", time.Since(start), cfg.Addr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("server: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}
