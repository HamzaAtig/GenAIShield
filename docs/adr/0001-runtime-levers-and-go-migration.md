# ADR 0001: Runtime levers and a staged path to Go

Status: Proposed
Date: 2026-12-31
Deciders: architecture

## Context

Java is felt as heavy to launch, build and run. The question raised: should we plan a
migration to Go, module by module, not big bang? And can we improve the architecture now
to make that evolution cheaper?

Before deciding, we measured the real footprint on one developer machine (Apple Silicon,
24 GB, Docker Desktop 7.7 GB), with the current code at Spring Boot 3.5.16, Java 21.

### What we measured

Boot ran against the real infra (pgvector on Postgres, Keycloak issuer), application healthy.

| Metric | Value |
|---|---|
| JVM startup (to "Started", health UP) | 2.25 s |
| Resident memory after boot | 378 MB |
| Executable jar (`app-api-1.0.0-boot.jar`) | 43 MB |
| JVM OCI image (buildpack) | 584 MB |
| Clean build (`clean package`), warm cache | about 4 s |
| Incremental build | about 2.6 s |
| First ever build (cold) | dependency download, one time |

Native image was not measured. A first buildpack attempt produced a JVM image, not a
native one (the `BP_NATIVE_IMAGE` flag was not honored from the command line; the image
used the `jvm-vendors` and `executable-jar` buildpacks). A real native build needs the
GraalVM plugin and a 10 to 30 minute compile, at 7.7 GB Docker memory, with a real risk of
failure on Spring AI (`pgvector`, Mistral, Ollama), whose native support is fragile.

### What the data says

- The JVM starts in 2.25 s. That is not the pain.
- The pain "heavy to launch" is the required infra: the app needs Postgres and Keycloak up,
  because the OAuth2 issuer is read at boot and the vector store and state store are in
  Postgres (`modules/app-api/src/main/resources/application.yml`).
- A native image would cut startup (toward 0.1 to 0.3 s) and memory (toward 130 to 180 MB).
  Real, but modest for a service that starts once. It does not remove the infra dependency.

## Decision

### 1. Attack the launch pain with runtime and dev levers, not a language change

- One command to run: a `scripts/dev-up.sh` and a dev `.env` default, on top of the existing
  `docker/docker-compose.yml` (pgvector, Keycloak, realm, extensions already there).
- Spring Boot dev services: add `spring-boot-docker-compose` (dev scope) so `./mvnw
  spring-boot:run` starts the compose stack, waits, then boots the app.
- Testcontainers: a dev launcher and tests with pgvector and Keycloak as `@ServiceConnection`,
  so infra is throwaway and nothing is started by hand.
- Native image is deferred. It is low leverage here and complicated by Spring AI.

### 2. If Go is pursued, go module by module (strangler), control plane first

Grounded in the code (`modules/app-core/src/main/java/org/hat/genaishield/core/ports`):

- Small HTTP surface: two business endpoints, `ChatController` (`/api/v1/chat`) and
  `IngestController` (`/api/v1/ingest`), plus four management endpoints under
  `modules/app-api/.../api/sentinel/` (TenantPolicy, TenantQuota, Audit, Sentinel).
- Clean hexagonal core: `ports/in` (2 use cases), `ports/out` (16 ports), domain free of the
  framework. See `docs/hexagonal-architecture-and-extensibility.md`.
- Two halves in the outbound ports:
  - AI data plane: `AiGenerationPort`, `EmbeddingPort`, `VectorStorePort`,
    `PromptTemplatePort`, `TextSplitterPort`, `AntivirusScannerPort`. Spring AI adapters.
  - Governance control plane: `TenantPolicyRegistry`, `TenantQuotaRegistry`, `AuditQueryPort`,
    `AuditLogPort`, `ThreatSignalPort`, `CanaryRegistry`, `TenantUsagePort`. Postgres state
    adapters (`modules/app-infra/.../adapters/out/state`), no LLM.

Order that follows from this:

- Chat and ingest are the worst pilots. They depend on the whole Spring AI ecosystem, which a
  Go service would have to reimplement (LLM clients, pgvector access).
- The control plane is the right pilot. Deterministic, backed by Postgres, no LLM.

The seam (strangler):

- A reverse proxy in front, routing by path. Every endpoint is a Bearer JWT.
- A Go service validates the same JWT (Keycloak JWKS) and shares the same Postgres under the
  ordinary role (row-level security).
- Pilot: audit read (`AuditEndpoint` plus `AuditQueryPort`), read only, lowest risk. Then
  tenant policy and quota.

## Readiness steps, useful whatever we decide

- Freeze explicit contracts for the `sentinel/` endpoints in OpenAPI, with contract tests.
- Document the control plane Postgres schema (tables, RLS policy) so a Go service can read and
  write under the same ordinary role.
- Keep the state ports free of Spring AI types (already the case).
- Standardize JWT validation (issuer, JWKS, audience, tenant claim) as one shared config.
- Put the reverse proxy in front, even if it routes 100 percent to Java today.

## Risks to verify

- Shared database, two writers: needs clear schema ownership, migrations, and RLS that holds
  for the Go role. Verify `genaishield.isolation.require-rls`.
- Cross cutting transactions: is audit written in the same transaction as the chat or ingest
  flow, or through `AuditLogPort` on its own? If separate, it is cleanly separable. Confirm in
  the code before the pilot.
- Auth parity: tenant allow list, audience, rate limit (bucket4j). The Go service replicates
  these or sits behind a proxy that enforces them.
- Cache staleness: `genaishield.state.cache-seconds` is per instance. Two services double the
  staleness window. Manageable, to note.

## Go / no-go criteria, measured on the pilot

- Pilot effort in person-days for one control plane endpoint in Go, versus its Java footprint.
- Startup and memory of the Go pilot versus the Java equivalent, if the ops gain matters.
- Cost of running two stacks during the transition: Go skills, CI, deployment.
- Does the pilot reduce the launch pain? It does not remove Postgres and Keycloak, but it can
  run without the full Spring AI stack.

## Not decided here

- Whether to adopt Go at all. This ADR frames the path and the measurements, it does not commit
  to the migration.
- The real driver (ops footprint, performance, team and ecosystem, long term product target).
  The driver should be stated before the pilot starts.
