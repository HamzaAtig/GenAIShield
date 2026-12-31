# audit-service (Go)

The migrated control plane of the strangler migration (ADR 0001). It serves the audit, tenant
policy, tenant quota and sentinel actuator endpoints in Go, sharing the Java service's Postgres and
OIDC issuer. No LLM, deterministic.

## Endpoints

All require a Bearer JWT signed by the issuer, audience `genaishield-api`, and the `OPS` role
(401 without a valid token, 403 without the role). Audit, policy and quota are scoped to the
caller's own tenant (`tenant_id` claim); sentinel is global, like the Java endpoints.

`GET /actuator/audit?eventType=&limit=` (Java `AuditEndpoint`)

- Reads `gs_audit_event`, newest first (`ORDER BY at DESC, id DESC`), limit default 100, cap 1000.
- Body: `{"count": N, "records": [{"at","tenantId","userId","roles","eventType","data"}]}`.
- Timestamps match Java `Instant.toString()` (`internal/httpapi/instant.go`), to the byte.

`GET /actuator/tenantpolicy` (Java `TenantPolicyEndpoint`, read side)

- Body: `{"defaults": {...}, "overrides": {<tenant>: {...}}}`, fields `moderationWarn`,
  `moderationBlock`, `rejectPoisonedDocuments`. Defaults from config, override from
  `gs_tenant_policy`. Doubles keep a trailing `.0` to match Java (`internal/httpapi/javadouble.go`).

`GET /actuator/tenantquota` (Java `TenantQuotaEndpoint`, read side)

- Body: `{"defaults": {...}, "overrides": {<tenant>: {...}}}`, fields `requestsPerMinute`,
  `tokensPerMinute`. Override from `gs_tenant_quota`.

`POST /actuator/tenantpolicy/{tenant}` and `POST /actuator/tenantquota/{tenant}` (write side)

- A partial update: a field left out keeps its current value, over the tenant's existing override
  or the defaults. Bounded to the caller's own tenant (403 otherwise). A refused value is 400 with
  the Java message, never silently replaced. Policy clamps `moderationWarn` to at most
  `moderationBlock`; a non-positive threshold is refused. Quota refuses a negative value, zero cuts
  the tenant off. Returns `{"tenantId", "policy"|"quota": {...}}`. Per-tenant advisory lock in the
  transaction, like the Java registry.

`GET /actuator/sentinel` and `POST /actuator/sentinel/{caller}` (Java `SentinelEndpoint`)

- Read: the current suspects, highest score first, each `{"caller","score","level",
  "quarantinedUntil","signals"}`. The score is decayed at read time (half-life 10 min) and the
  level uses the same thresholds as Java. Global, not per tenant.
- Write: clears a caller's score and quarantine, returns `{"caller","released": bool}`.

## Run

Needs the same Postgres and Keycloak as the Java service (see `docker/docker-compose.yml`).

```
AUDIT_ADDR=:8090 \
AUTH_ISSUER_URI=http://localhost:8081/realms/genaishield \
AUTH_AUDIENCE=genaishield-api \
DATABASE_URL=postgres://genaishield:genaishield@localhost:5432/genaishield \
go run ./cmd/auditd
```

The issuer and the database are read lazily, on the first request, so the service starts without
them, like the Java resource server.

## Test

```
go test ./...                                   # unit tests, offline
TEST_DATABASE_URL=postgres://genaishield:genaishield@localhost:5433/genaishield \
  go test ./internal/store -run Postgres        # integration test, needs Postgres
```

## Measured footprint (one dev machine)

| Metric | Java service | Go audit pilot |
|---|---|---|
| Startup | 2.25 s | 0.35 ms |
| Resident memory | 378 MB | 12 MB |
| Artifact | 43 MB jar (plus a JRE) | 15 MB static binary |

The Go number is the service idle, with the lazy database and issuer not yet connected. The Java
number is a full boot with the whole Spring AI context. It is service against service for what
serves this endpoint, not module against module.

## Parity (verified)

`scripts/parity.sh` runs both services against the same Postgres and Keycloak, calls them with the
same OPS token (user `oscar`, tenant `tenant-a`) on the same seeded data, and compares the JSON.
It exits non zero on any difference. Last run: all migrated endpoints match, reads and writes.

- `/actuator/audit`: same `count` and `records`, same order (newest first, `at DESC, id DESC`),
  timestamps byte for byte (`.500Z`, `.123456Z`, `03Z`). A `tenant-b` event is returned by neither.
- `/actuator/tenantpolicy`, `/actuator/tenantquota`: same `defaults` and the `tenant-a` override on
  read; on write, same effective result and status, including the clamp, the 400 on a refused value
  and the 403 on another tenant. Doubles byte for byte (the trailing `.0` is kept, see `javadouble.go`).
- `/actuator/sentinel`: same suspects (score, level, `quarantinedUntil`, signals, order); on
  release, same `released` flag and status for a present and a missing caller.

Only the JSON key order differs (Go sorts, Java keeps insertion order), which does not change the
meaning. The script re-runs to guard the contract as the pilot changes.

## Seam

`docker/edge/nginx.conf` is the strangler seam: one address in front, the migrated control-plane
endpoints (audit, tenantpolicy, tenantquota, sentinel, read and write) to the Go pilot, everything
else to Java. The pilot enforces the same `OPS` role the Java `/actuator/**` chain enforces, so
authorization is unchanged. `scripts/seam.sh` proves the routing.

## Detection write path

`internal/threat` is the detection domain ported from the Java `ThreatMonitor`: signal weights,
decay, levels, and `Record` (add a signal, cap at 100, start a quarantine that doubles and is
capped at a day, never extend one in force). `store.Threat.RecordSignal` persists it with the same
per-caller advisory lock and upsert as the Java store. The sentinel read uses the same package, so
the decay and thresholds have one source.

`Record` has no HTTP surface, so there is no live Java against Go comparison for it. Its reference
is the Java `ThreatMonitorTest`: `internal/threat/threat_test.go` replays the same vectors (same
clock, same signals, same expected levels and quarantine durations). It is not wired to requests
yet; that comes with the request filter. The per-instance window (`recordOnce`, `unknownPath`) is
not ported yet either.

## Still to do

- Confirm the Go database role under row-level security when `require-rls` is on.
- The data plane (`/api/v1` chat and ingest, and the per-request detection path) stays in Java.
  ADR 0001 defers it: it calls the LLM and the vector store and is the harder, riskier step.
