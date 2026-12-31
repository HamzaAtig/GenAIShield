# ADR 0002: Migrate the whole backend to Go

Status: Accepted
Date: 2026-12-31
Follows: ADR 0001 (runtime levers and the Go control-plane pilot)

## Context

ADR 0001 moved the control plane to a Go pilot and proved it at parity: audit, tenant
policy, tenant quota and sentinel now run in Go behind a seam, byte for byte or
semantically identical with Java. The decision now is to migrate the whole backend to
Go and keep nothing in Java. The data plane is the bulk of the application (about 8000
lines of Java) and the harder part: it calls the LLM and the vector store.

## Decision

1. Continue the strangler pattern, module by module, not a big bang. Java keeps serving
   what is not yet migrated, behind the seam, until each module is cut over. The last
   step retires Java.
2. Every module ships with its test and a parity check before the next one starts.
3. Replace Spring AI with our own minimal Go, sized for our use case, not a framework.
   Thin HTTP clients to Mistral and Ollama (chat and embeddings), pgvector through pgx
   with raw SQL, server-sent events through the standard library, a small per-key token
   bucket for rate limiting. An equivalent library is used only where it is small and
   does one thing.

## Order

Tier 1, cross-cutting and state, deterministic, parity is easy:
- done: the detection write path (`ThreatMonitor`: decay, quarantine escalation, signals, the
  locked upsert, the per-instance window and cache, the fallback when the database is down).
- done: the request chain (token checks, sentinel filter, decoys, fake keys, account gate,
  path authorization), the audit write, the error-handler shape, the correlation id, the
  response headers, the deployment guard, the schema and its purge.
- left: the per-address and per-account rate limits, the tenant quota filter and its usage
  counters, the canary registry, the metrics endpoints.

Tier 2, the AI bricks, our own minimal versions:
- pgvector access (store, query, row-level security), the embedding client, the chat
  client with streaming, the text splitter, the prompt templates, the antivirus scan.

Tier 3, the endpoints, last, on top of tiers 1 and 2:
- ingest (`/api/v1/ingest`), then chat (`/api/v1/chat` and `/stream`).
- then the seam routes everything to Go, and Java is removed.

## Parity bar

Provable, byte or semantic: authentication, rate-limit decisions, validation, error
shapes, retrieval SQL and row-level security, chunking and embedding request shapes,
moderation and grounding decisions, detection scoring, signals, prompt assembly.

Not provable: the text the LLM generates, which is not deterministic. There, parity
means the same request to the provider and the same logic around it, with the provider
mocked for the test. The LLM output itself is out of scope for byte parity.

## Consequences

- Weeks of work, incremental, each increment pushed. The data plane is the product core.
- Risk: the chat and ingest orchestration leans on a non-deterministic LLM, so its parity
  is partial by nature. Mitigated by mocking the provider and asserting decisions.
- Open: confirm the Go database role under row-level security when `require-rls` is on.
- One Go service grows to hold the whole backend; the pilot's module layout scales to it.

## Progress

The Go service lives in `go/shield` (binary `shieldd`). Its README lists what is migrated, the
proof for each part, and the known differences from Java.

A review of the first modules (2026-12-31) found that the Go service checked less than the Java
chain it stood behind: no subject, tenant or allowlist check on the token, no sentinel filter on
its routes, text answers for 401 and 403. All of it is fixed, and the parity harness now compares
status, headers and body on refusals, edge cases and decoys, so this class of gap fails the run.

The rule that follows: a route moves to Go with the whole chain in front of it, never the
handler alone.
