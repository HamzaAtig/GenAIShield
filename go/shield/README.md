# shield (Go)

The GenAIShield backend in Go. It replaces the Java service one module at a time (ADR 0002),
behind a reverse proxy, on the same Postgres and the same token issuer. No LLM in what is migrated
so far: every answer is deterministic and compared with the Java answer.

## What is migrated

| Java | Go | Proof |
|---|---|---|
| `SecurityConfig`, `TokenIdentityValidator`, `TenantAllowlistValidator`, `TokenActor`, `ApiAuthenticationEntryPoint` | `internal/auth` | unit tests on a throwaway issuer, parity on 401 and 403 |
| `SentinelFilter`, `CallerKey`, `Honeytokens`, `Decoys` | `internal/sentinel` | reference vectors, scenarios, parity on the decoys |
| `ThreatMonitor`, `InMemoryThreatStateStore`, `FallbackThreatStateStore` | `internal/threat` | the Java test vectors, replayed |
| `JdbcAuditLogAdapter`, `JsonAuditLogAdapter` | `internal/audit`, `internal/store` | Postgres integration tests, parity on the read |
| `JdbcTenantPolicyRegistry`, `JdbcTenantQuotaRegistry`, `JdbcThreatStateStore`, `RuntimeStateSchema` | `internal/store` | Postgres integration tests, parity |
| `AuditEndpoint`, `TenantPolicyEndpoint`, `TenantQuotaEndpoint`, `SentinelEndpoint` | `internal/httpapi` | parity, reads and writes |
| `ApiExceptionHandler`, `CorrelationIdFilter`, security headers | `internal/httpapi`, `internal/correlation`, `internal/server` | scenarios, parity on the headers |
| `DeploymentGuard`, `application.yml` | `internal/config` | unit tests |

Not migrated yet: per-address and per-account rate limits and the tenant quota filter (they only
apply to `/api/v1/`), tenant usage counters, canaries, the metrics endpoints, and the data plane
(ingest, chat, embeddings, vector store, antivirus). See ADR 0002 for the order.

## Layout

```
cmd/shieldd          the binary: reads the settings, wires the parts, serves
internal/config      settings from the environment, strict, and the deployment guard
internal/server      the request chain and the routes, in the order of the Java security chain
internal/auth        who the caller is, from the Bearer token and nothing else
internal/sentinel    the request filter: scoring, decoys, fake keys, quarantine
internal/threat      the detection domain: weights, decay, quarantine, monitor, store port
internal/audit       the audit recorder: structured log and database
internal/httpapi     the endpoint handlers and the JSON answers
internal/store       Postgres: audit events, tenant overrides, threat scores, schema
internal/correlation the request id
internal/ident       the allow-list an identifier must match
internal/testissuer  a throwaway token issuer for tests
```

`threat` and `ident` depend on nothing. `store` implements the port `threat` defines. The handlers
still use the `store` types for tenant policy and quota: that moves to a domain package with the
data plane, when the same rules are needed by the chat and ingest paths.

## Request chain

Every request goes through, in this order:

1. correlation id (`X-Correlation-Id`, kept or generated)
2. response headers (never cached, never framed, type never guessed)
3. sentinel: quarantine check, header inspection, decoys, scoring when the request is over
4. token: a token that fails is refused here with 401
5. account gate: a quarantined account is refused wherever it connects from
6. authorization on the path: health is open, `/actuator/**` needs `OPS`, `POST /api/v1/ingest`
   needs `INGEST`, the rest needs a valid token
7. route, with JSON answers for an unknown path or method

Authorization comes before the route lookup. Without a token every path answers the same 401,
known or not, so the answers do not map what exists.

## Endpoints

All but health need a Bearer JWT signed by the issuer (RS256), with one of the expected audiences,
a subject, an expiry, and a `tenant_id` of a safe form. Sixty seconds of clock difference are
tolerated, like Java. Audit, policy and quota are scoped to the caller's own tenant. Sentinel is
global, like the Java endpoint.

- `GET /actuator/health`: `{"status":"UP"}`, or 503 `{"status":"DOWN"}` when the database does
  not answer.
- `GET /actuator/audit?eventType=&limit=`: the caller tenant's events, newest first. Limit default
  100, cap 1000, a value that is not a 32-bit integer is a 400. Timestamps match Java
  `Instant.toString()` to the byte.
- `GET /actuator/tenantpolicy`, `GET /actuator/tenantquota`: the defaults, and the caller tenant's
  override.
- `POST /actuator/tenantpolicy/{tenant}`, `POST /actuator/tenantquota/{tenant}`: a partial update,
  bounded to the caller's own tenant (403 otherwise). A refused value is a 400 with its reason.
  Arguments are gathered like the Java actuator: the body, then the query, which wins. A number
  or a boolean may come as a string. A `tenantId` argument replaces the one of the path, and the
  tenant check is made on the value that is used.
- `GET /actuator/sentinel`: the suspects, highest score first.
- `POST /actuator/sentinel/{caller}`: clears a caller's score and quarantine.

## Settings

The names and defaults are the ones of the Java `application.yml`. A value that cannot be read
stops the start.

| Variable | Default | Meaning |
|---|---|---|
| `SHIELD_ADDR` | `127.0.0.1:8090` | listen address, loopback by default |
| `DATABASE_URL` | local development database | Postgres, shared with the Java service |
| `AUTH_ISSUER_URI` | local Keycloak realm | token issuer |
| `AUTH_AUDIENCE` | `genaishield-api` | accepted audiences, comma-separated |
| `GENAISHIELD_ALLOWED_TENANTS` | empty | tenants served; empty accepts all the issuer signs |
| `GENAISHIELD_ALLOW_INSECURE_ISSUER` | `false` | accept an http issuer off loopback (isolated lab) |
| `SENTINEL_MODE` | `observe` | `off`, `observe` or `enforce` |
| `SENTINEL_SECRET` | random | signs the decoy keys; set the same value on Java and Go |
| `SHIELD_TRUSTED_PROXIES` | empty | proxies whose `X-Forwarded-For` is believed |
| `GENAISHIELD_STATE_CACHE_SECONDS` | `5` | how long a score read for a request is reused |
| `GENAISHIELD_AUDIT_RETENTION_DAYS` | `90` | audit events kept in the database, 0 keeps all |

Off a loopback address the service refuses to start with an http issuer or the development
database password.

Behind the proxy, set `SHIELD_TRUSTED_PROXIES` to the proxy address. Without it every caller is
scored under the proxy address, and in `enforce` mode one scanner would quarantine everyone.

## Run

Needs the same Postgres and Keycloak as the Java service (see `docker/docker-compose.yml`).

```bash
go run ./cmd/shieldd
```

The tables are created at start (same DDL and same lock as the Java service). The issuer is read
on the first request, so the service may start before it.

## Test

```bash
go test -race ./...
```

Unit tests and scenarios run offline. The scenarios (`internal/server/scenario_test.go`) run the
whole chain against a throwaway token issuer: a token forger, a decoy thief, a taken-over account,
a path sweep, an operator crossing tenants, a caller behind the proxy.

The database tests need a throwaway Postgres. They empty tables, so they ask for a confirmation:

```bash
TEST_DATABASE_DISPOSABLE=yes \
TEST_DATABASE_URL=postgres://genaishield:genaishield@localhost:5433/genaishield \
  go test ./internal/store -run Postgres
```

## Parity with Java

`scripts/parity.sh` starts the Java service and this one on the same Postgres and Keycloak, sends
both the same requests, and compares the status, the headers a client can tell them apart by, and
the body. It exits non zero on any difference. It covers:

- the four endpoints, reads and writes, as an operator of `tenant-a`
- refused values, unreadable bodies, the other tenant
- argument binding, as the Java actuator does it: a number or a boolean as a string, over 32
  bits, a decimal, a null, a query parameter winning over the body, a path selector replaced by
  an argument of the same name
- refusals: no token, a plain user, a client bug, a forged token
- the three decoys, byte for byte, with the same key for the same caller

Logic with no HTTP surface is proven another way: the detection replays the Java
`ThreatMonitorTest` vectors, and the fake keys match values computed outside both code bases.

`scripts/seam.sh` proves the proxy routing with two stubs: which service gets each path, for reads
and writes, and that the proxy replaces a forwarded address written by the client.

## Known differences from Java

- The audit log line goes to the standard output, not to `logs/audit.log`. The field names are
  the ones of the Java Logstash encoder.
- Behind the proxy the Go service can read the client address from the proxy. The Java service
  never does.
- A write made here reaches the Java caches after at most `GENAISHIELD_STATE_CACHE_SECONDS`.
- The signal counter and the suspects gauges are not published yet (no metrics endpoint in Go).

## Measured footprint (one dev machine, control plane only)

| Metric | Java service | Go service |
|---|---|---|
| Startup | 2.25 s | under 30 ms |
| Resident memory | 378 MB | 12 MB |
| Artifact | 43 MB jar (plus a JRE) | 15 MB static binary |

The Java number is a full boot with the whole Spring AI context. It is service against service,
not module against module. The memory and artifact figures were taken before the sentinel port.
