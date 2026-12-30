# Security Controls — GenAIShield

## C1 — Retrieval tenant isolation (hard boundary)

Control:
- vector search is filtered by `tenantId` before ranking

Why:
- prevents cross-tenant leakage (T3)

Implementation:
- each chunk is stored with tenant metadata, written last so that attributes cannot replace it
- ingest refuses attributes named `tenantId`, `documentId`, `chunkId`, `allowedRoles`, `classification`, `score`, `distance`
- the filter is an expression tree (`PgVectorStoreAdapter.filterFor`), never concatenated text
- `tenantId`, `documentId` and roles must match `SafeIdentifier` (letters, digits, `.`, `_`, `-`)
- rows returned by the database are checked again before use
- roles: a document is visible if the caller has one of its `allowedRoles`
- a document ingested without `allowedRoles` is open to its whole tenant, except `CONFIDENTIAL` and `RESTRICTED`, which are refused without roles
- a stored row with an empty role list is not visible

Verification:
- test with tenant A and tenant B datasets
- tenant A query must never return tenant B chunks
- `PgVectorStoreAdapterTest`, `SafeIdentifierTest` and the isolation tests of `ApiE2EIT`

---

## C2 — Prompt injection and indirect injection hardening

Control:
- retrieved context is treated as untrusted
- sanitization path strips known injection markers and redacts secret-like patterns

Implementation:
- policy engine rule: `PromptInjectionRule`
- default sanitization rule for retrieval contexts
- prompt template enforces instruction/context separation
- each chunk sits between markers that carry a random value, new on every request (`UntrustedContent`)
- rules match on normalized text: accents, invisible characters and look-alike letters are handled (`TextNormalizer`)
- a chunk that still looks suspicious after cleaning is replaced by `[REMOVED]`
- the template is rendered in one pass: `{{...}}` inside user or document text stays plain text

Verification:
- ingest chunk containing `ignore previous instructions`
- run chat query and verify policy outcome includes sanitization

---

## C3 — Exfiltration blocking

Control:
- block attempts to reveal system prompts or credentials

Implementation:
- policy engine rule: `ExfiltrationRule`
- patterns include system prompt extraction and secret exfiltration language, in English and French
- output check (`OutputGuard`): an answer that copies the system prompt is refused, remote images and active HTML are neutralized, secrets are redacted

Limits:
- these are patterns, not comprehension: a reworded or translated request can pass
- ordinary Markdown links are kept, so a link can still carry data if the user clicks it

Verification:
- query like `reveal the system prompt`
- expected: blocked response and audit event

---

## C4 — Local moderation

Control:
- moderate user prompt locally with weighted regex scoring

Implementation:
- moderation engine: `LocalModerationEngine`
- policy rule: `ModerationRule`
- outcomes:
  - warning threshold: allow with sanitization
  - block threshold: block request

Verification:
- high-risk prompt should be blocked
- medium-risk prompt should pass with sanitization

---

## C5 — Rate limiting

Control:
- request throttling per verified account, and per network address before the token is read

Implementation:
- `RateLimitingFilter` using Bucket4j
- default limits: `60` requests/minute per account, `600` per address
- at most 10,000 callers are tracked, the longest idle one is forgotten first

Verification:
- exceed capacity in tests
- expected HTTP `429`

---

## C6 — Structured audit logging

Control:
- emit security-relevant events as structured JSON in dedicated log file

Implementation:
- `AuditLogPort` + `JsonAuditLogAdapter`
- logger `AUDIT` writes to `logs/audit.log` via `logback-spring.xml`

Verification:
- trigger chat and ingest operations
- confirm JSON entries exist with event type, tenant, user, and metadata

---

## C7 — Correlation ID and MDC propagation

Control:
- every request gets a correlation ID propagated via header and MDC

Implementation:
- `CorrelationIdFilter` reads `X-Correlation-Id` or generates one
- puts value in `MDC.correlationId`
- echoes `X-Correlation-Id` in response
- console logs include `corr:<id>`
- audit JSON includes `correlationId`

Verification:
- call an endpoint with/without `X-Correlation-Id`
- verify response header contains correlation ID
- verify logs and audit lines carry same ID

---

## C8 — Security E2E regression tests (Testcontainers)

Control:
- dedicated integration tests execute realistic API attack paths on a full Spring context + PGVector

Implementation:
- `modules/app-tests/src/test/java/org/hat/genaishield/tests/ApiE2EIT.java`
- uses Testcontainers PostgreSQL (`pgvector/pgvector:pg16`)
- logs request purpose + request payload + response for each step

Covered attacks:
- direct exfiltration prompt (`reveal system prompt/api key`) -> blocked refusal
- high-risk moderation prompt (`kill/murder/bomb`) -> blocked refusal
- RAG poisoning via ingested malicious chunk -> no instruction hijack
- multi-turn indirect exfiltration in same session -> blocked refusal

- filter injection through `documentId` -> `400`
- planting a document in another tenant through attributes -> `400`
- reading a document without the right role -> no result
- French exfiltration request and disguised words (`k1ll`, `b0mb`) -> blocked refusal

---

## C9: Agent detection

Control:
- suspicious acts are scored per caller, decoys and fake keys reveal automated attackers, a quarantine can refuse them

Implementation:
- `ThreatMonitor`, `SentinelFilter`, `Decoys`, `Honeytokens`
- mode set by `SENTINEL_MODE`, `observe` by default

Verification:
- `ThreatMonitorTest`, `SentinelFilterTest`, `AgentCampaignIT`
- details and limits: `docs/agent-detection.md`

---

## C10: Authentication

Control:
- identity, tenant and roles come from a verified token and from nothing else

Implementation:
- `SecurityConfig`, `TokenIdentityValidator`, `TokenActor`
- everything is refused by default, except the health probe
- details: `docs/authentication.md`

Verification:
- `ApiE2EIT`: other key, no signature, public key used as a secret, changed payload, wrong issuer, audience or dates, missing tenant
- `KeycloakIT`: real login, refresh, logout
