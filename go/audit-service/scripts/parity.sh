#!/usr/bin/env bash
# Parity harness: run the Java service and the Go pilot against the same Postgres and Keycloak,
# call the migrated read endpoints with the same OPS token on the same seeded data, and compare
# the JSON. Exits non zero if any pair differs.
#
#   go/audit-service/scripts/parity.sh
#
# Requires: docker, a JDK 21 (set JAVA_HOME or have java 21 on PATH), the built boot jar
# (./mvnw -DskipTests package), and Go (to build the pilot). It uses a throwaway Postgres on 5433,
# so it does not touch a Postgres already on 5432.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
GO_DIR="$REPO/go/audit-service"
OUT="$(mktemp -d)"
JAR="$REPO/modules/app-api/target/app-api-1.0.0-boot.jar"
JAVA="${JAVA_HOME:+$JAVA_HOME/bin/}java"
# oscar is an OPS user of tenant-a in the local realm; the password is local only (see the realm).
DEV_PASSWORD="${DEV_PASSWORD:-local-only-oscar}"

cleanup() {
  [[ -n "${JAVA_PID:-}" ]] && kill "$JAVA_PID" 2>/dev/null || true
  [[ -n "${GO_PID:-}" ]] && kill "$GO_PID" 2>/dev/null || true
  docker rm -f gshield-parity-pg >/dev/null 2>&1 || true
  (cd "$REPO/docker" && docker compose down >/dev/null 2>&1) || true
  rm -f "$REPO/docker/.env"
  rm -rf "$REPO/.dev-tokens" "$OUT"
}
trap cleanup EXIT

[[ -f "$JAR" ]] || { echo "missing $JAR (run ./mvnw -DskipTests package)"; exit 1; }
echo "building the Go pilot..."
(cd "$GO_DIR" && go build -o bin/auditd ./cmd/auditd)
BIN="$GO_DIR/bin/auditd"

printf 'KEYCLOAK_ADMIN_PASSWORD=parity-only\n' > "$REPO/docker/.env"
docker rm -f gshield-parity-pg >/dev/null 2>&1 || true
docker run -d --name gshield-parity-pg -p 127.0.0.1:5433:5432 \
  -e POSTGRES_DB=genaishield -e POSTGRES_USER=genaishield -e POSTGRES_PASSWORD=genaishield \
  pgvector/pgvector:pg16 >/dev/null
(cd "$REPO/docker" && docker compose up -d keycloak >/dev/null 2>&1)

echo "waiting for Postgres and Keycloak..."
for i in $(seq 1 30); do docker exec gshield-parity-pg pg_isready -U genaishield >/dev/null 2>&1 && break; sleep 1; done
for i in $(seq 1 120); do curl -sf http://localhost:8081/realms/genaishield/.well-known/openid-configuration >/dev/null 2>&1 && break; sleep 1; done

echo "starting the Java service..."
SPRING_DATASOURCE_URL="jdbc:postgresql://localhost:5433/genaishield" \
AUTH_ISSUER_URI="http://localhost:8081/realms/genaishield" \
GENAISHIELD_ALLOW_INSECURE_ISSUER=true \
"$JAVA" -jar "$JAR" > "$OUT/java.log" 2>&1 &
JAVA_PID=$!
for i in $(seq 1 90); do grep -q 'Started GenAIShieldApplication' "$OUT/java.log" 2>/dev/null && break; sleep 1; done

echo "starting the Go pilot..."
DATABASE_URL="postgres://genaishield:genaishield@localhost:5433/genaishield" \
AUTH_ISSUER_URI="http://localhost:8081/realms/genaishield" \
AUDIT_ADDR=":8090" "$BIN" > "$OUT/go.log" 2>&1 &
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

[[ $fail -eq 0 ]] && echo "PARITY OK: all migrated endpoints match" || { echo "PARITY FAILED"; exit 1; }
