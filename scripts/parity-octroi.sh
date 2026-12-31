#!/usr/bin/env bash
# Parity harness for the gate of Octroi. This repository is the Java reference the gate was ported
# from. The script runs the Java service and the gate against the same Postgres and Keycloak, sends
# both the same requests on the same seeded data, and compares what a client can see: the status,
# the headers that matter, and the body. Exits non zero if any pair differs.
#
#   OCTROI_GATE=/path/to/Octroi/gate scripts/parity-octroi.sh
#
# Without OCTROI_GATE it looks for ../Octroi/gate next to this repository.
# Requires: docker, a JDK 21 (set JAVA_HOME or have java 21 on PATH), the built boot jar
# (./mvnw -DskipTests package) and Go. It uses a throwaway Postgres on 5433, so it does not touch
# a Postgres already on 5432.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
GO_DIR="${OCTROI_GATE:-$REPO/../Octroi/gate}"
[[ -f "$GO_DIR/go.mod" && -d "$GO_DIR/cmd/octroid" ]] || { echo "$GO_DIR is not the gate of Octroi (set OCTROI_GATE)"; exit 1; }
OUT="$(mktemp -d)"
JAR="$REPO/modules/app-api/target/app-api-1.0.0-boot.jar"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
# oscar is an OPS user of tenant-a in the local realm; the password is local only (see the realm).
DEV_PASSWORD="${DEV_PASSWORD:-local-only-oscar}"

cleanup() {
  # PARITY_LOGS=<directory> keeps the logs of both services, to read after a failure.
  [[ -n "${PARITY_LOGS:-}" ]] && mkdir -p "$PARITY_LOGS" && cp "$OUT"/java.log "$OUT"/go.log "$OUT"/embedder.log "$PARITY_LOGS"/ 2>/dev/null || true
  [[ -n "${JAVA_PID:-}" ]] && kill "$JAVA_PID" 2>/dev/null || true
  [[ -n "${GO_PID:-}" ]] && kill "$GO_PID" 2>/dev/null || true
  [[ -n "${EMBED_PID:-}" ]] && kill "$EMBED_PID" 2>/dev/null || true
  docker rm -f gshield-parity-pg >/dev/null 2>&1 || true
  (cd "$REPO/docker" && docker compose down >/dev/null 2>&1) || true
  # Put back the .env that was there, or remove the one this script wrote.
  if [[ -f "$OUT/env.backup" ]]; then mv "$OUT/env.backup" "$REPO/docker/.env"; else rm -f "$REPO/docker/.env"; fi
  rm -rf "$REPO/.dev-tokens" "$OUT"
}
trap cleanup EXIT

[[ -f "$JAR" ]] || { echo "missing $JAR (run ./mvnw -DskipTests package)"; exit 1; }
echo "building the Go service..."
(cd "$GO_DIR" && go build -o bin/octroid ./cmd/octroid)
BIN="$GO_DIR/bin/octroid"

# Never lose a .env the developer already has: keep it aside and restore it at exit.
[[ -f "$REPO/docker/.env" ]] && cp "$REPO/docker/.env" "$OUT/env.backup"
printf 'KEYCLOAK_ADMIN_PASSWORD=parity-only\n' > "$REPO/docker/.env"
docker rm -f gshield-parity-pg >/dev/null 2>&1 || true
docker run -d --name gshield-parity-pg -p 127.0.0.1:5433:5432 \
  -e POSTGRES_DB=genaishield -e POSTGRES_USER=genaishield -e POSTGRES_PASSWORD=genaishield \
  pgvector/pgvector:pg16 >/dev/null
(cd "$REPO/docker" && docker compose up -d keycloak >/dev/null 2>&1)

echo "waiting for Postgres and Keycloak..."
for i in $(seq 1 30); do docker exec gshield-parity-pg pg_isready -U genaishield >/dev/null 2>&1 && break; sleep 1; done
for i in $(seq 1 120); do curl -sf http://localhost:8081/realms/genaishield/.well-known/openid-configuration >/dev/null 2>&1 && break; sleep 1; done

# One provider of vectors for both services, on this machine: it speaks the wire formats of
# Mistral and of Ollama, and answers with numbers computed from the text alone. Both services
# are pointed at it for both providers: no text of this script leaves the machine. Two services that send it the
# same text store the same vector, so equal vectors prove equal texts. A text that holds
# PROVIDER-REFUSES is refused, to compare how a failure of the provider is answered.
cat > "$OUT/embedder.py" <<'PY'
import hashlib, json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def answer(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw))); self.end_headers(); self.wfile.write(raw)
    def do_GET(self): self.answer(200, {"models": []})
    def body(self):
        # A client may send its body in chunks, with no length announced.
        if "chunked" not in self.headers.get("Transfer-Encoding", "").lower():
            return self.rfile.read(int(self.headers.get("Content-Length", "0")))
        raw = b""
        while True:
            size = int(self.rfile.readline().split(b";")[0].strip() or b"0", 16)
            if size == 0:
                while self.rfile.readline().strip(): pass
                return raw
            raw += self.rfile.read(size); self.rfile.readline()
    def do_POST(self):
        body = json.loads(self.body() or b"{}")
        texts = body.get("input", body.get("prompt", []))
        texts = [texts] if isinstance(texts, str) else texts
        print(self.path, flush=True)
        if not texts:
            return self.answer(400, {"error": "no input"})
        if any("PROVIDER-REFUSES" in t for t in texts):
            return self.answer(400, {"error": "refused"})
        # Eighths between -1 and 1: exact in a 32-bit float, so both services write the same digits.
        vectors = [[(b % 17 - 8) / 8 or 0.125 for b in hashlib.sha256(t.encode()).digest()[:8]] for t in texts]
        if self.path.endswith("/v1/embeddings"):
            return self.answer(200, {"id": "parity", "object": "list", "model": body.get("model"),
                "data": [{"object": "embedding", "index": i, "embedding": v} for i, v in enumerate(vectors)],
                "usage": {"prompt_tokens": 0, "total_tokens": 0, "completion_tokens": 0}})
        self.answer(200, {"model": body.get("model"), "embeddings": vectors, "embedding": vectors[0] if vectors else []})
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
python3 "$OUT/embedder.py" 11599 > "$OUT/embedder.log" 2>&1 &
EMBED_PID=$!

echo "starting the Java service..."
SPRING_DATASOURCE_URL="jdbc:postgresql://localhost:5433/genaishield" \
AUTH_ISSUER_URI="http://localhost:8081/realms/genaishield" \
GENAISHIELD_ALLOW_INSECURE_ISSUER=true \
SENTINEL_SECRET="parity-secret" \
GENAISHIELD_STATE_CACHE_SECONDS=0 \
OLLAMA_EMBEDDING_ENABLED=true GENAISHIELD_PRIMARY_EMBEDDING=OLLAMA \
OLLAMA_BASE_URL="http://127.0.0.1:11599" SPRING_AI_VECTORSTORE_PGVECTOR_DIMENSIONS=8 \
MISTRAL_API_KEY="parity-only" SPRING_AI_MISTRALAI_BASE_URL="http://127.0.0.1:11599" \
SPRING_AI_MISTRALAI_EMBEDDING_BASE_URL="http://127.0.0.1:11599" SPRING_AI_MISTRALAI_CHAT_BASE_URL="http://127.0.0.1:11599" \
SPRING_AI_MISTRALAI_MODERATION_BASE_URL="http://127.0.0.1:11599" \
"$JAVA" -jar "$JAR" > "$OUT/java.log" 2>&1 &
JAVA_PID=$!
for i in $(seq 1 90); do grep -q 'Started GenAIShieldApplication' "$OUT/java.log" 2>/dev/null && break; sleep 1; done

echo "starting the Go service..."
DATABASE_URL="postgres://genaishield:genaishield@localhost:5433/genaishield" \
AUTH_ISSUER_URI="http://localhost:8081/realms/genaishield" \
AUTH_AUDIENCE="genaishield-api" \
SENTINEL_SECRET="parity-secret" \
OCTROI_STATE_CACHE_SECONDS=0 \
OLLAMA_BASE_URL="http://127.0.0.1:11599" OCTROI_EMBEDDING_PRIMARY=OLLAMA \
MISTRAL_API_KEY="parity-only" MISTRAL_BASE_URL="http://127.0.0.1:11599" \
OCTROI_ADDR="127.0.0.1:8090" "$BIN" > "$OUT/go.log" 2>&1 &
GO_PID=$!
sleep 1

# Java created the tables at boot. Seed audit events and one override per tenant-a table.
docker exec -i gshield-parity-pg psql -q -U genaishield -d genaishield >/dev/null <<'SQL'
INSERT INTO gs_audit_event (at, tenant_id, user_id, roles, event_type, data) VALUES
 ('2026-12-31T08:00:01.123456Z','tenant-a','alice','["OPS"]','login','{"ip":"127.0.0.1"}'),
 ('2026-12-31T08:00:03Z','tenant-a','bob','["INGEST"]','ingest','{"docs":2}'),
 ('2026-12-31T08:00:02.5Z','tenant-a','carol','["OPS","HR"]','login','{"b":2,"a":1}'),
 ('2026-12-31T08:00:09Z','tenant-b','dave','["OPS"]','login','{}');
INSERT INTO gs_tenant_policy (tenant_id, moderation_warn, moderation_block, reject_poisoned) VALUES ('tenant-a',1.5,3.0,false);
INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute) VALUES ('tenant-a',30,5000);
INSERT INTO gs_threat_state (caller, score, scored_at, quarantined_until, quarantines, signals) VALUES
 ('att-1', 50, now(), NULL, 0, '{"BLOCKED_PROMPT":3}'),
 ('att-2', 90, now(), '2027-06-01T00:00:00Z', 1, '{"HONEYTOKEN_USED":1,"BLOCKED_PROMPT":2}'),
 ('att-3', 0,  now() - interval '2 days', NULL, 0, '{}');
SQL

TOKEN="$(DEV_PASSWORD="$DEV_PASSWORD" "$REPO/scripts/dev-token.sh" login oscar)"

compare() { # path
  local path="$1" name="${1//\//_}"
  curl -sS -H "Authorization: Bearer $TOKEN" "http://localhost:8080$path" > "$OUT/java$name.json"
  curl -sS -H "Authorization: Bearer $TOKEN" "http://localhost:8090$path" > "$OUT/go$name.json"
  python3 - "$path" "$OUT/java$name.json" "$OUT/go$name.json" <<'PY'
import json, sys
path = sys.argv[1]
j = json.load(open(sys.argv[2])); g = json.load(open(sys.argv[3]))
if j == g:
    print(f"OK   {path}")
    sys.exit(0)
print(f"FAIL {path}")
print("  java:", json.dumps(j, sort_keys=True))
print("  go:  ", json.dumps(g, sort_keys=True))
sys.exit(1)
PY
}

post_compare() { # path body ; compares status and body of a POST to both services
  local path="$1" body="$2" name
  name="post${1//[\/?=]/_}"
  local jc gc
  jc="$(curl -sS -o "$OUT/java$name.json" -w '%{http_code}' -X POST \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$body" "http://localhost:8080$path")"
  gc="$(curl -sS -o "$OUT/go$name.json" -w '%{http_code}' -X POST \
      -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d "$body" "http://localhost:8090$path")"
  python3 - "$path" "$jc" "$gc" "$OUT/java$name.json" "$OUT/go$name.json" <<'PY'
import json, sys
path, jc, gc = sys.argv[1], sys.argv[2], sys.argv[3]
j = json.load(open(sys.argv[4])); g = json.load(open(sys.argv[5]))
if jc == gc and j == g:
    print(f"OK   POST {path} -> {jc}")
    sys.exit(0)
print(f"FAIL POST {path}: java {jc} {json.dumps(j, sort_keys=True)} | go {gc} {json.dumps(g, sort_keys=True)}")
sys.exit(1)
PY
}

reseed_caller() { # caller ; present again for the next release, idempotent
  docker exec -i gshield-parity-pg psql -q -U genaishield -d genaishield >/dev/null <<SQL
INSERT INTO gs_threat_state (caller, score, scored_at, quarantines, signals)
VALUES ('$1', 0, now() - interval '2 days', 0, '{}') ON CONFLICT (caller) DO NOTHING;
SQL
}

release_present() { # caller ; release deletes the row, so reseed between the two calls
  local c="$1" jc gc
  reseed_caller "$c"
  jc="$(curl -sS -o "$OUT/jrel" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/json" -d '{}' "http://localhost:8080/actuator/sentinel/$c")"
  reseed_caller "$c"
  gc="$(curl -sS -o "$OUT/grel" -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" \
      -H "Content-Type: application/json" -d '{}' "http://localhost:8090/actuator/sentinel/$c")"
  python3 - "$c" "$jc" "$gc" "$OUT/jrel" "$OUT/grel" <<'PY'
import json, sys
c, jc, gc = sys.argv[1], sys.argv[2], sys.argv[3]
j = json.load(open(sys.argv[4])); g = json.load(open(sys.argv[5]))
if jc == gc and j == g and j.get("released") is True:
    print(f"OK   POST /actuator/sentinel/{c} (present) -> {jc}")
    sys.exit(0)
print(f"FAIL release present: java {jc} {j} | go {gc} {g}")
sys.exit(1)
PY
}

reseed_tenants() { # tenant-a back to its seeded override, tenant-b back to none
  docker exec -i gshield-parity-pg psql -q -U genaishield -d genaishield >/dev/null <<'SQL'
INSERT INTO gs_tenant_policy (tenant_id, moderation_warn, moderation_block, reject_poisoned) VALUES ('tenant-a',1.5,3.0,false)
  ON CONFLICT (tenant_id) DO UPDATE SET moderation_warn = 1.5, moderation_block = 3.0, reject_poisoned = false;
INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute) VALUES ('tenant-a',30,5000)
  ON CONFLICT (tenant_id) DO UPDATE SET requests_per_minute = 30, tokens_per_minute = 5000;
DELETE FROM gs_tenant_policy WHERE tenant_id <> 'tenant-a';
DELETE FROM gs_tenant_quota WHERE tenant_id <> 'tenant-a';
SQL
}

# probe compares one request sent to both services: status, the headers a client or a scanner
# can tell the two services apart by, and the body (as JSON when it is JSON, else byte for byte).
#   probe <label> <method> <path> <token or -> [body]
probe() {
  local label="$1" method="$2" path="$3" token="$4" body="${5-}" n="$OUT/p$RANDOM$RANDOM"
  local args=(-sS -X "$method")
  [[ "$token" != "-" ]] && args+=(-H "Authorization: Bearer $token")
  [[ -n "$body" ]] && args+=(-H "Content-Type: application/json" -d "$body")
  # Each service starts from the same tenant state, so a write probe does not depend on which
  # service answered first.
  # KEEP_TENANTS=1 leaves the tenant tables as the caller set them.
  [[ -n "${KEEP_TENANTS-}" ]] || reseed_tenants; curl "${args[@]}" -D "$n.jh" -o "$n.jb" "http://localhost:8080$path" || true
  [[ -n "${KEEP_TENANTS-}" ]] || reseed_tenants; curl "${args[@]}" -D "$n.gh" -o "$n.gb" "http://localhost:8090$path" || true
  judge "$label" "$n"
}

# judge compares what both services answered: <n>.jh and <n>.gh hold the headers, <n>.jb and
# <n>.gb the bodies. When <n>.js and <n>.gs exist, they hold what each request left behind (rows
# stored, trail written) and must be equal too.
judge() {
  python3 - "$1" "$2" <<'PY2'
import json, os, re, sys
label, n = sys.argv[1], sys.argv[2]
WATCHED = ["content-type", "www-authenticate", "allow", "x-content-type-options", "x-xss-protection",
           "cache-control", "pragma", "expires", "x-frame-options"]
def head(path):
    # The last block: a large upload is first answered "100 Continue".
    blocks = [b for b in open(path, encoding="latin-1", newline="").read().split("\r\n\r\n") if b.startswith("HTTP/")]
    lines = blocks[-1].split("\r\n") if blocks else []
    status = lines[0].split(" ")[1] if lines and " " in lines[0] else "?"
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, {k: headers.get(k) for k in WATCHED}, "x-correlation-id" in headers
def body(path):
    raw = open(path, "rb").read()
    try:
        parsed = json.loads(raw)
    except Exception:
        return raw
    # Each service draws its own document id.
    if isinstance(parsed, dict) and re.fullmatch(r"[0-9a-f-]{36}", str(parsed.get("documentId", ""))):
        parsed["documentId"] = "<id>"
    return parsed
def left(path):
    if not os.path.exists(path):
        return None
    # The reference lists the categories of a document in an order that changes at each start.
    # The gate sorts them. The same set is the same answer.
    order = lambda m: '"categories": [' + ", ".join(sorted(m.group(1).split(", "))) + "]"
    return [re.sub(r'"categories": \[([^\]]*)\]', order, line)
            for line in open(path, encoding="utf-8", errors="replace").read().split("\n")]
js, jh, jc = head(n + ".jh"); gs, gh, gc = head(n + ".gh")
jb, gb = body(n + ".jb"), body(n + ".gb")
# Two differences of content type are accepted, and only these two. The gate answers plain
# "application/json" where the reference names its framework in the media type (the management
# answers), or adds the default charset of its container (the refusals). The bodies are the same
# JSON, and no client of the gate reads this header. Where the gate imitates that framework on
# purpose (the decoys), the two values are equal and nothing is rewritten.
ACCEPTED = {"application/vnd.spring-boot.actuator.v3+json": "application/json",
            "application/json;charset=iso-8859-1": "application/json"}
problems, noted = [], ""
if js != gs: problems.append(f"status java {js} go {gs}")
for k in WATCHED:
    if jh[k] == gh[k]:
        continue
    if k == "content-type" and ACCEPTED.get((jh[k] or "").replace(" ", "").lower()) == gh[k]:
        noted = "  (content type: accepted difference)"
        continue
    problems.append(f"header {k}: java {jh[k]!r} go {gh[k]!r}")
if jc != gc: problems.append(f"x-correlation-id present: java {jc} go {gc}")
if jb != gb: problems.append(f"body java {jb!r} go {gb!r}")
jl, gl = left(n + ".js"), left(n + ".gs")
if jl != gl:
    problems.append("what the request left behind differs")
    problems += [f"  java {line}" for line in jl if line not in gl] + [f"  go   {line}" for line in gl if line not in jl]
elif jl is not None:
    rows, events = sum(l.startswith("row|") for l in jl), [l.split("|")[1] for l in jl if l.startswith("event|")]
    noted += f"  ({rows} rows stored, trail: {' '.join(events) or 'nothing'})"
if not problems:
    print(f"OK   {label} -> {js}{noted}")
    sys.exit(0)
print(f"FAIL {label}")
for p in problems: print("   ", p)
sys.exit(1)
PY2
}

# alice is a plain user of tenant-a in the local realm. Her password is read from the realm file
# and never printed.
ALICE_PASSWORD="$(python3 -c "
import json,sys
realm=json.load(open(sys.argv[1]))
print(next(u for u in realm['users'] if u['username']=='alice')['credentials'][0]['value'])" "$REPO/docker/keycloak/genaishield-realm.json")"
USER_TOKEN="$(DEV_PASSWORD="$ALICE_PASSWORD" "$REPO/scripts/dev-token.sh" login alice)"

fail=0
compare "/actuator/audit?limit=50" || fail=1
compare "/actuator/tenantpolicy" || fail=1
compare "/actuator/tenantquota" || fail=1
compare "/actuator/sentinel" || fail=1

# Write path. Full patches, so the result does not depend on which service writes first.
post_compare "/actuator/tenantpolicy/tenant-a" '{"moderationWarn":5,"moderationBlock":4,"rejectPoisoned":false}' || fail=1
post_compare "/actuator/tenantquota/tenant-a"  '{"requestsPerMinute":30,"tokensPerMinute":5000}' || fail=1
# A refused value: 400 with the same message, no change.
post_compare "/actuator/tenantquota/tenant-a"  '{"requestsPerMinute":-1}' || fail=1
# A malformed body (a string where a number is expected).
post_compare "/actuator/tenantquota/tenant-a"  '{"requestsPerMinute":"many"}' || fail=1
# Another tenant: 403, no change.
post_compare "/actuator/tenantpolicy/tenant-b" '{"moderationWarn":3}' || fail=1
# Sentinel release: a missing caller reports false; a present caller reports true.
post_compare "/actuator/sentinel/ghost" '{}' || fail=1
release_present "att-3" || fail=1

# Headers and edge cases of the served routes.
probe "headers of a served route"        GET  "/actuator/audit?limit=2" "$TOKEN" || fail=1
probe "headers of health"                GET  "/actuator/health" - || fail=1
probe "audit, empty eventType"           GET  "/actuator/audit?eventType=" "$TOKEN" || fail=1
probe "audit, eventType filter"          GET  "/actuator/audit?eventType=login" "$TOKEN" || fail=1
probe "audit, limit is not a number"     GET  "/actuator/audit?limit=abc" "$TOKEN" || fail=1
probe "audit, limit over 32 bits"        GET  "/actuator/audit?limit=99999999999" "$TOKEN" || fail=1
probe "audit, limit zero"                GET  "/actuator/audit?limit=0" "$TOKEN" || fail=1
probe "quota, number sent as a string"   POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":"30","tokensPerMinute":5000}' || fail=1
probe "quota, padded string"             POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":" 30 ","tokensPerMinute":"5000"}' || fail=1
probe "quota, empty string"              POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":"","tokensPerMinute":5000}' || fail=1
probe "quota, null"                      POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":null,"tokensPerMinute":5000}' || fail=1
probe "quota, boolean for a number"      POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":true}' || fail=1
probe "quota, argument in the query"     POST "/actuator/tenantquota/tenant-a?requestsPerMinute=31" "$TOKEN" '{}' || fail=1
probe "quota, query wins over the body"  POST "/actuator/tenantquota/tenant-a?requestsPerMinute=32" "$TOKEN" '{"requestsPerMinute":33}' || fail=1
probe "quota, query given twice"         POST "/actuator/tenantquota/tenant-a?requestsPerMinute=1&requestsPerMinute=2" "$TOKEN" '{}' || fail=1
probe "quota, partial update"            POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"tokensPerMinute":7000}' || fail=1
probe "quota, body is a list"            POST "/actuator/tenantquota/tenant-a" "$TOKEN" '[1]' || fail=1
probe "quota, tenant in the body"        POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"tenantId":"tenant-b","requestsPerMinute":34}' || fail=1
probe "quota, own tenant in the body"    POST "/actuator/tenantquota/tenant-b" "$TOKEN" '{"tenantId":"tenant-a","requestsPerMinute":35}' || fail=1
probe "quota, other tenant, bad value"   POST "/actuator/tenantquota/tenant-b" "$TOKEN" '{"requestsPerMinute":"many"}' || fail=1
probe "quota, tenant in the query"       POST "/actuator/tenantquota/tenant-b?tenantId=tenant-a" "$TOKEN" '{"requestsPerMinute":36}' || fail=1
probe "release, caller in the body"      POST "/actuator/sentinel/ghost" "$TOKEN" '{"caller":"ghost-2"}' || fail=1
probe "release, body is not JSON"        POST "/actuator/sentinel/ghost" "$TOKEN" 'not json' || fail=1
probe "release, no body"                 POST "/actuator/sentinel/ghost" "$TOKEN" || fail=1
probe "policy, clamp"                    POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"moderationWarn":9}' || fail=1
probe "policy, zero threshold"           POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"moderationBlock":0}' || fail=1
probe "policy, values sent as strings"   POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"moderationWarn":"5","moderationBlock":"4.0","rejectPoisoned":"false"}' || fail=1
probe "policy, yes for a boolean"        POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"moderationWarn":5,"moderationBlock":4,"rejectPoisoned":"no"}' || fail=1
probe "policy, number for a boolean"     POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"rejectPoisoned":1}' || fail=1
probe "policy, boolean for a number"     POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"moderationWarn":true}' || fail=1
probe "policy, word for a boolean"       POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{"rejectPoisoned":"maybe"}' || fail=1
probe "quota, number over 32 bits"       POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":3000000000}' || fail=1
probe "quota, decimal number"            POST "/actuator/tenantquota/tenant-a" "$TOKEN" '{"requestsPerMinute":1.5}' || fail=1
probe "quota, body is not JSON"          POST "/actuator/tenantquota/tenant-a" "$TOKEN" 'not json' || fail=1
probe "policy, empty body"               POST "/actuator/tenantpolicy/tenant-a" "$TOKEN" '{}' || fail=1

# Refusals. Without a token every path answers the same, known or not.
probe "no token, served route"           GET  "/actuator/audit" - || fail=1
probe "no token, unknown path"           GET  "/actuator/nothing" - || fail=1
probe "plain user, served route"         GET  "/actuator/audit" "$USER_TOKEN" || fail=1
probe "plain user, write"                POST "/actuator/tenantquota/tenant-a" "$USER_TOKEN" '{"requestsPerMinute":1}' || fail=1
probe "client bug, Bearer undefined"     GET  "/actuator/audit" "undefined" || fail=1

# The limits on the API: tenant quota, rate by account, rate by address. One path, asked many
# times: the sentinel counts distinct paths, so this is not a sweep.
set_quota() { # requests tokens ; the quota of tenant-a, read by both services at the next request
  docker exec -i gshield-parity-pg psql -q -U genaishield -d genaishield >/dev/null <<SQL
INSERT INTO gs_tenant_quota (tenant_id, requests_per_minute, tokens_per_minute) VALUES ('tenant-a',$1,$2)
  ON CONFLICT (tenant_id) DO UPDATE SET requests_per_minute = $1, tokens_per_minute = $2;
SQL
}
burst() { # port token-or-dash count [body] ; the statuses of count calls, as "404x5 429x1"
  local port="$1" token="$2" count="$3" body="${4-}" args=(-sS -o /dev/null -w '%{http_code}\n')
  [[ "$token" != "-" ]] && args+=(-H "Authorization: Bearer $token")
  [[ -n "$body" ]] && args+=(-X POST -H "Content-Type: text/plain" -d "$body")
  curl "${args[@]}" "http://localhost:$port/api/v1/parity?n=[1-$count]" | uniq -c | awk '{printf "%s%sx%s", (NR>1?" ":""), $2, $1}'
}
expect_burst() { # label got want
  if [[ "$2" == "$3" ]]; then echo "OK   $1 -> $2"; else echo "FAIL $1: got '$2', want '$3'"; return 1; fi
}

# The tenant quota is counted by wall-clock minute, in the table both services share. Start early
# enough in a minute for the block to end inside it. Each service also gives an address its
# allowance back one minute after its first call: every call to the API comes after this wait,
# and both services are sent the same number of calls.
while (( 10#$(date +%S) > 40 )); do sleep 1; done
probe "valid token, unknown API path"    GET  "/api/v1/parity" "$TOKEN" || fail=1
set_quota 5 100000000
used="$(docker exec gshield-parity-pg psql -tA -U genaishield -d genaishield -c \
  "SELECT coalesce(max(requests),0) FROM gs_quota_window WHERE tenant_id='tenant-a' AND minute=floor(extract(epoch from now())/60)")"
left=$(( 5 - used ))
(( left >= 1 )) || { echo "FAIL tenant quota: $used requests already counted this minute"; fail=1; left=1; }
expect_burst "tenant quota, java fills it"        "$(burst 8080 "$TOKEN" $(( left + 1 )))" "404x$left 429x1" || fail=1
expect_burst "tenant quota, go sees it full"      "$(burst 8090 "$TOKEN" $(( left + 1 )))" "429x$(( left + 1 ))" || fail=1
KEEP_TENANTS=1 probe "tenant over its requests"   GET  "/api/v1/parity" "$TOKEN" || fail=1
# 3200 bytes count for 800 tokens. The budget leaves room for one such request, counted by Go
# this time, and refused by both after it.
tokens="$(docker exec gshield-parity-pg psql -tA -U genaishield -d genaishield -c \
  "SELECT coalesce(max(tokens),0) FROM gs_quota_window WHERE tenant_id='tenant-a' AND minute=floor(extract(epoch from now())/60)")"
set_quota 100000 $(( tokens + 1000 ))
BIG="$(printf 'x%.0s' $(seq 1 3200))"
expect_burst "token budget, go fills it"          "$(burst 8090 "$TOKEN" 2 "$BIG")" "404x1 429x1" || fail=1
expect_burst "token budget, java sees it full"    "$(burst 8080 "$TOKEN" 2 "$BIG")" "429x2" || fail=1
KEEP_TENANTS=1 probe "tenant over its tokens"     POST "/api/v1/parity" "$TOKEN" "$BIG" || fail=1

# The rate by account: 60 a minute, counted by each service for itself.
set_quota 100000 100000000
expect_burst "rate by account, java"              "$(burst 8080 "$USER_TOKEN" 61)" "404x60 429x1" || fail=1
expect_burst "rate by account, go"                "$(burst 8090 "$USER_TOKEN" 61)" "404x60 429x1" || fail=1
KEEP_TENANTS=1 probe "account over its rate"      GET  "/api/v1/parity" "$USER_TOKEN" || fail=1

# The rate by address: 600 a minute, counted before the token is read. Calls with no token are
# refused with 401 until the address has used its allowance, then with 429. Both services must
# stop at the same call: they counted the same calls from this address so far.
java_before="$(burst 8080 - 700)"; go_before="$(burst 8090 - 700)"
expect_burst "rate by address, same count"        "$go_before" "$java_before" || fail=1
[[ "$java_before" == 401x*" 429x"* ]] || { echo "FAIL rate by address: java answered '$java_before'"; fail=1; }
KEEP_TENANTS=1 probe "address over its rate"      GET  "/api/v1/parity" - || fail=1
reseed_tenants

# The metrics. The two services do not publish the same set: the reference adds what its runtime
# measures, and the names differ by their prefix. What a dashboard of the sentinel reads must
# match: the signals scored, by signal, and the callers under watch.
sentinel_metrics() { # port prefix ; "<status> <content type>", then the sentinel metrics, prefix removed
  curl -sS -D "$OUT/m$1.h" -H "Authorization: Bearer $TOKEN" "http://localhost:$1/actuator/prometheus" | python3 -c '
import re, sys
# The body is read to its end first: the headers are written by then.
lines = sys.stdin.read().split("\n")
prefix, head = sys.argv[1] + "_sentinel_", open(sys.argv[2], encoding="latin-1", newline="").read().split("\r\n")
kind = next((l.split(":", 1)[1] for l in head if l.lower().startswith("content-type:")), "")
print(head[0].split(" ")[1], kind.replace(" ", "").lower())
found = []
for line in lines:
    m = re.match(r"(\w+)(\{.*\})? (\S+)$", line.strip())
    if not m or not m.group(1).startswith(prefix):
        continue
    labels = ",".join(sorted("%s=%s" % kv for kv in re.findall(r"(\w+)=\"([^\"]*)\"", m.group(2) or "")))
    found.append("%s{%s} %g" % (m.group(1)[len(prefix):], labels, float(m.group(3))))
print("\n".join(sorted(found)))' "$2" "$OUT/m$1.h"
}
metrics_compare() { # label wanted-line ; both services publish the same sentinel metrics
  local label="$1" wanted="$2" java go
  java="$(sentinel_metrics 8080 genaishield)"; go="$(sentinel_metrics 8090 octroi)"
  if [[ "$java" != "$go" ]]; then
    echo "FAIL $label"; diff <(echo "$java") <(echo "$go") | sed 's/^/    /'; return 1
  fi
  if ! grep -qxF "$wanted" <<<"$java"; then
    echo "FAIL $label: '$wanted' is not published"; echo "$java" | sed 's/^/    /'; return 1
  fi
  echo "OK   $label -> $(echo "$java" | sed -n '2,$p' | tr '\n' ' ')"
}
probe "no token, metrics"                GET  "/actuator/prometheus" - || fail=1
probe "plain user, metrics"              GET  "/actuator/prometheus" "$USER_TOKEN" || fail=1
metrics_compare "metrics, before the signals" "200 text/plain;version=0.0.4;charset=utf-8" || fail=1

# From here on the requests are scored by the sentinel of both services, in the shared table, so
# no comparison of /actuator/sentinel may follow. A forged token, then the three decoys: with the
# same secret both services must hand the same caller the same key, in the same page.
probe "forged token"                     GET  "/actuator/audit" "aaa.bbb.ccc" || fail=1
probe "decoy /.env"                      GET  "/.env" - || fail=1
probe "decoy /api/v1/admin/config"       GET  "/api/v1/admin/config" - || fail=1
probe "decoy /actuator/env"              GET  "/actuator/env" - || fail=1
# Each service counted the signals it scored itself: the same ones, since both got the same calls.
metrics_compare "metrics, after the signals"  "signals_total{signal=DECOY_OPENED} 3" || fail=1

# Ingestion. Every allowance used above is given back after a minute, and the tokens of the
# beginning are near their end: wait, then sign in again.
echo "waiting a minute for the rate allowances to come back..."
sleep 62
realm_password() { # user ; read from the realm file, never printed
  python3 -c "
import json,sys
realm=json.load(open(sys.argv[1]))
print(next(u for u in realm['users'] if u['username']==sys.argv[2])['credentials'][0]['value'])" "$REPO/docker/keycloak/genaishield-realm.json" "$1"
}
sign_in() { DEV_PASSWORD="${2:-$(realm_password "$1")}" "$REPO/scripts/dev-token.sh" login "$1"; }
OPS="$(sign_in oscar "$DEV_PASSWORD")"   # tenant-a, OPS, not INGEST
HANA="$(sign_in hana)"                   # tenant-a, USER HR INGEST
ALICE="$(sign_in alice)"                 # tenant-a, USER INGEST
BOB="$(sign_in bob)"                     # tenant-b, USER INGEST; tenant-b has no override
reseed_tenants
set_quota 100000 2000000000

# The scores live in the table both services share: left there, the second service would add its
# signal to the score the first one wrote. They are cleared after each request.
effects() { # audit-id ; the rows of the corpus, then the trail since that id; the corpus is emptied
  sleep 0.3
  docker exec -i gshield-parity-pg psql -q -At -U genaishield -d genaishield <<SQL | sed -E 's/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/<id>/g'
SELECT 'row', content, metadata::jsonb::text, embedding::text FROM vector_store ORDER BY metadata->>'chunkId';
SELECT 'event', event_type, tenant_id, user_id, roles, data::jsonb::text FROM gs_audit_event WHERE id > $1 ORDER BY id;
DELETE FROM vector_store;
DELETE FROM gs_threat_state WHERE caller LIKE 'account:%';
SQL
}
# upload sends the same request to both services and compares the answers, what was stored
# (text, metadata, vector) and what was written to the trail.
#   upload <label> <token or -> <curl arguments of the request...>
upload() {
  local label="$1" token="$2" n="$OUT/u$RANDOM$RANDOM" side port mark; shift 2
  local args=(-sS -X POST)
  [[ "$token" != "-" ]] && args+=(-H "Authorization: Bearer $token")
  for side in j g; do
    [[ $side == j ]] && port=8080 || port=8090
    mark="$(docker exec gshield-parity-pg psql -q -At -U genaishield -d genaishield -c 'select coalesce(max(id),0) from gs_audit_event')"
    curl "${args[@]}" "$@" -D "$n.${side}h" -o "$n.${side}b" "http://localhost:$port/api/v1/ingest${QUERY-}" || true
    effects "$mark" > "$n.${side}s"
  done
  judge "$label" "$n"
}

F="$OUT/f"; mkdir -p "$F"
printf 'The leave policy changes in March.\nAsk the people team for details.\n' > "$F/notes.txt"
cp "$F/notes.txt" "$F/notes.md"
printf 'Contact jane.doe@example.org or +33 6 12 34 56 78.\nIBAN FR76 3000 6000 0112 3456 7890 189.\n' > "$F/pii.txt"
printf '{"policy":"leave","owner":"jane.doe@example.org","days":25}\n' > "$F/data.json"
printf '   \n\t\n' > "$F/empty.txt"
printf 'Minutes of the board.\xe2\x80\x8b\xe2\x80\x8b\xe2\x80\x8b Budget approved.\n' > "$F/hidden.txt"
printf 'caf\xe9 au lait \xff end\r\nsecond line\r\n' > "$F/bytes.txt"
printf 'A text the provider will not take: PROVIDER-REFUSES.\n' > "$F/refused.txt"
python3 -c "
import sys
words = 'policy leave team budget review March people notice manager approval record year plan'.split()
sys.stdout.write(' '.join(words[(i * 7 + i // 5) % len(words)] + ('.' if i % 11 == 10 else '') for i in range(420)))" > "$F/long.txt"
head -c 11534336 /dev/zero | tr '\0' 'a' > "$F/big.txt"
head -c 2097152 /dev/zero | tr '\0' 'a' > "$F/two-mebibytes.txt"
NOTES=(-F "file=@$F/notes.txt;type=text/plain")

upload "ingest, no token"                      -        "${NOTES[@]}" || fail=1
upload "ingest, operator without the role"     "$OPS"   "${NOTES[@]}" || fail=1
upload "ingest, a JSON body"                   "$HANA"  -H "Content-Type: application/json" -d '{"file":"x"}' || fail=1
upload "ingest, no document"                   "$HANA"  --form-string provider=ollama || fail=1
upload "ingest, document under another name"   "$ALICE" -F "upload=@$F/notes.txt;type=text/plain" || fail=1
upload "ingest, accepted"                      "$HANA"  "${NOTES[@]}" --form-string allowedRoles=HR --form-string classification=internal \
                                                        --form-string 'attributes={"source":"handbook","year":2026}' || fail=1
upload "ingest, defaults"                      "$ALICE" "${NOTES[@]}" || fail=1
upload "ingest, the other provider"            "$ALICE" "${NOTES[@]}" --form-string provider=ollama || fail=1
upload "ingest, markdown"                      "$ALICE" -F "file=@$F/notes.md;type=text/markdown" || fail=1
upload "ingest, a JSON document"               "$HANA"  -F "file=@$F/data.json;type=application/json" --form-string allowedRoles=HR || fail=1
upload "ingest, personal data"                 "$HANA"  -F "file=@$F/pii.txt;type=text/plain" || fail=1
upload "ingest, long document"                 "$ALICE" -F "file=@$F/long.txt;type=text/plain" --form-string provider=mistral || fail=1
upload "ingest, bytes that are not UTF-8"      "$HANA"  -F "file=@$F/bytes.txt;type=text/plain" || fail=1
upload "ingest, personal data in the name"     "$ALICE" -F "file=@$F/notes.txt;type=text/plain;filename=jane.doe@example.org.txt" || fail=1
upload "ingest, tenant in the form"            "$BOB"   "${NOTES[@]}" --form-string tenantId=tenant-a --form-string tenant=tenant-a || fail=1
QUERY="?classification=public&allowedRoles=USER" \
upload "ingest, fields in the query"           "$ALICE" "${NOTES[@]}" || fail=1
QUERY="?classification=public" \
upload "ingest, level given twice"             "$ALICE" "${NOTES[@]}" --form-string classification=internal || fail=1
upload "ingest, readers given twice"           "$HANA"  "${NOTES[@]}" --form-string allowedRoles=HR --form-string allowedRoles=USER || fail=1
upload "ingest, provider given twice"          "$HANA"  "${NOTES[@]}" --form-string provider=ollama --form-string provider=mistral || fail=1
upload "ingest, reserved attribute"            "$HANA"  "${NOTES[@]}" --form-string 'attributes={"tenantId":"tenant-b"}' || fail=1
upload "ingest, reserved attribute, disguised" "$ALICE" "${NOTES[@]}" --form-string 'attributes={" Score ":"1"}' || fail=1
upload "ingest, readers the caller is not"     "$ALICE" "${NOTES[@]}" --form-string allowedRoles=HR || fail=1
upload "ingest, reader with odd characters"    "$HANA"  "${NOTES[@]}" --form-string 'allowedRoles=HR;x' || fail=1
upload "ingest, confidential without readers"  "$HANA"  "${NOTES[@]}" --form-string classification=confidential || fail=1
upload "ingest, unsupported content type"      "$HANA"  -F "file=@$F/notes.txt;type=application/pdf" || fail=1
upload "ingest, unknown provider"              "$HANA"  "${NOTES[@]}" --form-string provider=openai || fail=1
upload "ingest, empty provider"                "$ALICE" "${NOTES[@]}" --form-string provider= || fail=1
upload "ingest, unknown level"                 "$HANA"  "${NOTES[@]}" --form-string classification=top || fail=1
upload "ingest, empty document"                "$HANA"  -F "file=@$F/empty.txt;type=text/plain" || fail=1
upload "ingest, attributes that are not JSON"  "$HANA"  "${NOTES[@]}" --form-string 'attributes={not json' || fail=1
upload "ingest, attributes that are a list"    "$ALICE" "${NOTES[@]}" --form-string 'attributes=["a"]' || fail=1
upload "ingest, hidden characters, kept"       "$ALICE" -F "file=@$F/hidden.txt;type=text/plain" || fail=1
upload "ingest, hidden characters, refused"    "$BOB"   -F "file=@$F/hidden.txt;type=text/plain" || fail=1
upload "ingest, the provider refuses"          "$HANA"  -F "file=@$F/refused.txt;type=text/plain" || fail=1
upload "ingest, document over every limit"     "$HANA"  -F "file=@$F/big.txt;type=text/plain" || fail=1
# A known difference, checked so that it stays the only one. The reference states a limit of
# 10 MiB and never reaches it: its framework stops an upload at 1 MiB, a default nobody set. The
# gate applies the limit that is stated.
two_mebibytes() { # port
  curl -sS -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $HANA" \
    -F "file=@$F/two-mebibytes.txt;type=text/plain" "http://localhost:$1/api/v1/ingest"
}
expect_burst "ingest, 2 MiB: java stops at 1 MiB, go at the stated 10 MiB" "java $(two_mebibytes 8080) go $(two_mebibytes 8090)" "java 413 go 200" || fail=1

# Documents the screening flags. Nobody wrote them here: they are the vectors the reference rules
# computed (scripts/ScreeningDump.java), one for each set of categories. Each is sent to a tenant
# that keeps a flagged document and to one that refuses it. The quota is per minute: wait it out.
# The gate stored the 2 MiB document above: its rows must not be read as left by the next upload.
docker exec gshield-parity-pg psql -q -U genaishield -d genaishield -c 'DELETE FROM vector_store' >/dev/null
sleep 62
FLAGGED=0
while IFS=$'\t' read -r number categories; do
  [[ -n "$number" ]] || continue
  FLAGGED=$((FLAGGED + 1))
  upload "ingest, flagged ($categories), kept"    "$ALICE" -F "file=@$F/flagged-$number.txt;type=text/plain" || fail=1
  upload "ingest, flagged ($categories), refused" "$BOB"   -F "file=@$F/flagged-$number.txt;type=text/plain" || fail=1
done < <(python3 -I - "$GO_DIR/internal/screen/testdata/reference.tsv" "$F" <<'PICK'
import base64, sys
seen = {}
for line in open(sys.argv[1], encoding="ascii"):
    fields = line.rstrip("\n").split("\t")
    text, categories = base64.b64decode(fields[0]), fields[8]
    if not categories or categories in seen or not 8 <= len(text) <= 4000 or b"\0" in text:
        continue
    seen[categories] = text
for number, (categories, text) in enumerate(sorted(seen.items())):
    with open(f"{sys.argv[2]}/flagged-{number}.txt", "wb") as f:
        f.write(text)
    print(f"{number}\t{categories}")
PICK
)
if [[ $FLAGGED -lt 8 ]]; then echo "FAIL only $FLAGGED sets of categories were sent"; fail=1; fi
docker exec gshield-parity-pg psql -q -U genaishield -d genaishield -c 'DELETE FROM vector_store' >/dev/null
TOKEN="$OPS" metrics_compare "metrics, after ingestion" "signals_total{signal=POISONED_DOCUMENT} $((2 + 2 * FLAGGED))" || fail=1
echo "requests the provider of vectors got: $(sort "$OUT/embedder.log" | uniq -c | tr '\n' ' ')"
# The reference must not have reached the real API of a provider: every embedding is local.
if grep -q -E "api\.mistral\.ai|Invalid API Key" "$OUT/java.log"; then echo "FAIL the reference called a provider outside this machine"; fail=1; fi

if [[ $fail -ne 0 ]]; then
  echo "--- java log (errors) ---"; grep -n -E "ERROR|Caused by" "$OUT/java.log" | tail -8 || true
  echo "--- go log (tail) ---"; tail -5 "$OUT/go.log" || true
  echo "PARITY FAILED"; exit 1
fi
echo "PARITY OK: all migrated endpoints match"
