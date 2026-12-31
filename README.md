# GenAIShield

GenAIShield is a security-by-design GenAI backend for regulated environments (banking, finance, enterprise systems).

## What it provides

- Multi-provider routing (Mistral, Ollama)
- RAG over PostgreSQL + PGVector
- Tenant-isolated retrieval boundaries
- Chat endpoint with citations
- Document ingestion endpoint (chunking + embeddings + vector upsert)
- Extensible server-side AI policy engine
- Local moderation (no external moderation model call)
- Signed tokens (OpenID Connect) for every request, local Keycloak included
- Rate limiting per account and per address
- Structured JSON audit logging to dedicated files
- Correlation ID propagation (`X-Correlation-Id`) with MDC logging
- Privacy/anonymization layer on DTO inputs + free-text patterns
- End-to-end integration tests with Testcontainers (PGVector + attack scenarios)
- Hexagonal architecture (core decoupled from Spring AI and storage)

## Architecture

- `modules/app-core`: domain, ports, policies, use cases
- `modules/app-infra`: provider adapters, vector store adapter, infra wiring
- `modules/app-api`: REST controllers, DTOs, runtime configuration
- `modules/app-tests`: test module (reserved for broader integration/security tests)

Core rule: business logic depends on ports only, not on provider SDKs.

## Main APIs

- `POST /api/v1/chat`
- `POST /api/v1/ingest` (`multipart/form-data`, file upload)
- `GET /actuator/health`

## Security highlights

- Tenant, role and classification filter enforced at vector query level, then checked again on the rows returned
- Server-owned metadata cannot be set through ingest attributes
- Prompt-injection hardening (retrieved context treated as untrusted)
- Exfiltration blocking (system prompt/secrets extraction attempts)
- Local moderation scoring integrated in policy decisions
- Default sanitization path for retrieved context
- Request throttling with Bucket4j
- Audit trail as structured JSON logs (`logs/audit.log`)
- Correlation ID echo in responses + MDC enrichment in logs
- Annotation-driven and regex-based input anonymization, for questions and ingested documents
- Model answers checked before they are returned
- Detection of autonomous attack agents: per-caller threat score, decoys, honeytokens, optional quarantine

## Security posture and switches

The default profile is hardened but prudent. The deterministic controls are on. The heuristic ones stay in observe or flag until their thresholds are tuned. The ones that need external setup are off. Every switch lives in `application.yml` under `genaishield:` (and `security.sentinel`), each with an environment override, so an operator can see what is on and what is not.

| Control | Default | Env override | Note |
|---|---|---|---|
| Auto-classification at ingest | on | `GENAISHIELD_AUTO_CLASSIFY` | Classifies by content, and never lowers the declared level |
| Reject poisoned documents | on | `GENAISHIELD_REJECT_POISONED` | Prompt injection and poisoning are refused, not only flagged |
| Classification as access control | on (built in) | - | Roles clear a level: baseline INTERNAL, HR up to CONFIDENTIAL, OPS up to RESTRICTED |
| Ingestion role | on (built in) | - | `POST /api/v1/ingest` needs the INGEST role |
| Grounding | flag | `GENAISHIELD_GROUNDING_MODE` | Lexical check; tune `GENAISHIELD_GROUNDING_MIN_COVERAGE` before `enforce` |
| Sentinel | observe | `SENTINEL_MODE` | `enforce` also refuses a quarantined caller |
| Canary documents | off | `GENAISHIELD_CANARY_ENABLED` | Needs `GENAISHIELD_CANARY_TENANTS`; measure `GENAISHIELD_CANARY_MIN_SCORE` (0.5) on your embedding model |
| Antivirus | noop | `GENAISHIELD_ANTIVIRUS_PROVIDER` | Set `clamav` with a reachable clamd. An unknown value stops the start |
| One DLP engine on every path | on (built in) | - | Question, attributes, documents, context and answer. Secrets are masked one way |
| Tenant allowlist | open | `GENAISHIELD_ALLOWED_TENANTS` | When set, a token for any other tenant is refused |
| Row-level security in PostgreSQL | installed | `GENAISHIELD_REQUIRE_RLS` | Binds an ordinary database role only. `true` refuses to start as a superuser |
| Runtime state in PostgreSQL | jdbc | `GENAISHIELD_STATE_STORE` | Policy and quota overrides, audit events, sentinel scores, canaries and quota counters outlive a restart and are shared by every instance. `memory` is for development only. An unknown value stops the start |
| Exposure guard | on (built in) | `GENAISHIELD_ALLOW_INSECURE_ISSUER` | No start on a non-loopback address with a plain http issuer or the default database password |

OPS is a platform role, bounded to its own tenant on the audit, policy and quota actuator endpoints.

A configuration value the service cannot read stops the start: it never falls back to a weaker setting in silence. A quota of zero cuts a tenant off; a negative one is refused.

Known limits: names and postal addresses are not detected by the DLP engine, and moderation reads the prompt only.

Runtime state: a change made on one instance reaches the others within `GENAISHIELD_STATE_CACHE_SECONDS` (5 by default). Audit events stay in the database for `GENAISHIELD_AUDIT_RETENTION_DAYS` (90 by default, 0 keeps them all); the structured log is not touched. When the database does not answer, scores and quota are counted by each instance alone until it is back, and settings are served from the last copy read. The state tables carry no row-level security: the API reads them with a tenant filter. The per-caller rate limit is still counted by each instance.

## Quickstart

### 1) Start PGVector

```bash
docker compose -f docker/docker-compose.yml up -d
```

### 2) Build modules

```bash
./mvnw -pl modules/app-api -am install -DskipTests
```

### 3) Run API

```bash
./mvnw spring-boot:run
```

### 4) Health check

```bash
curl http://localhost:8080/actuator/health
```

### 5) Provider mode (Mistral-only example)

```bash
export MISTRAL_API_KEY="YOUR_KEY"
export GENAISHIELD_PRIMARY_EMBEDDING=MISTRAL
export MISTRAL_CHAT_ENABLED=true
export MISTRAL_EMBEDDING_ENABLED=true
export OLLAMA_CHAT_ENABLED=false
export OLLAMA_EMBEDDING_ENABLED=false
```

Important:
- In IntelliJ, set these in `Environment variables` (not VM options).
- Use one variable per entry (`KEY=value`), not Java args.

### 6) E2E Tests (Testcontainers)

```bash
./mvnw -pl modules/app-tests -am -Dtest=ApiE2EIT,AgentCampaignIT,KeycloakIT,OllamaWiringIT -Dsurefire.failIfNoSpecifiedTests=false test
```

Coverage includes:
- health and PGVector extension checks
- chat and ingest happy paths
- rate-limiting behavior (`429`)
- exfiltration and moderation attack attempts
- RAG poisoning scenario
- filter injection, metadata poisoning, role enforcement, document anonymization
- French and disguised payloads

## Documentation

- Getting Started: `docs/getting-started.md`
- IntelliJ Setup: `docs/intellij-setup.md`
- Curl Test Cases: `docs/curl-test-cases.md`
- Privacy Anonymization: `docs/privacy-anonymization.md`
- Security Controls: `docs/security-controls.md`
- Hexagonal Architecture & Extensibility: `docs/hexagonal-architecture-and-extensibility.md`
- Threat Model: `docs/threat-model.md`
- Authentication: `docs/authentication.md`
- Agent Detection: `docs/agent-detection.md`
