#!/usr/bin/env bash
# Seam routing test. It does not boot the real services: it proves the proxy routing only. Two
# stubs stand in for Java (8080) and Go (8090). The nginx seam listens on 8088 and must send
# the migrated endpoints to the Go stub and everything else to the Java stub, for reads and writes,
# with the token, and with the address of the connection in place of whatever the client claimed.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../../.." && pwd)"
CONF="$REPO/docker/edge/nginx.conf"
OUT="$(mktemp -d)"

cleanup() {
  [[ -n "${JAVA_PID:-}" ]] && kill "$JAVA_PID" 2>/dev/null || true
  [[ -n "${GO_PID:-}" ]] && kill "$GO_PID" 2>/dev/null || true
  docker rm -f gshield-edge >/dev/null 2>&1 || true
  rm -rf "$OUT"
}
trap cleanup EXIT

cat > "$OUT/stub.py" <<'PY'
import sys, json
from http.server import BaseHTTPRequestHandler, HTTPServer
who = sys.argv[1]; port = int(sys.argv[2])
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def answer(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"who": who, "method": self.command, "path": self.path, "body": body,
            "authorization": self.headers.get("Authorization"), "forwarded": self.headers.get("X-Forwarded-For"),
            "correlation": self.headers.get("X-Correlation-Id")}).encode())
    do_GET = answer
    do_POST = answer
HTTPServer(("127.0.0.1", port), H).serve_forever()
PY

python3 "$OUT/stub.py" java 8080 & JAVA_PID=$!
python3 "$OUT/stub.py" go 8090 & GO_PID=$!
sleep 1

docker rm -f gshield-edge >/dev/null 2>&1 || true
docker run -d --name gshield-edge -p 127.0.0.1:8088:8088 \
  -v "$CONF:/etc/nginx/nginx.conf:ro" nginx:alpine >/dev/null
for i in $(seq 1 20); do curl -sf http://localhost:8088/ >/dev/null 2>&1 && break; sleep 1; done

fail=0
check() { # method path expected_who
  got="$(curl -sS -X "$1" -d '{"k":1}' -H 'Content-Type: application/json' "http://localhost:8088$2" \
        | python3 -c 'import sys,json;d=json.load(sys.stdin);print(d["who"], d["method"], d["body"])')"
  if [[ "$got" == "$3 $1 {\"k\":1}" ]]; then echo "OK   $1 $2 -> $3"; else echo "FAIL $1 $2 -> $got (want $3)"; fail=1; fi
}
check GET  "/actuator/audit?limit=50" go
check GET  "/actuator/tenantpolicy" go
check POST "/actuator/tenantpolicy/tenant-a" go
check GET  "/actuator/tenantquota" go
check POST "/actuator/tenantquota/tenant-a" go
check GET  "/actuator/sentinel" go
check POST "/actuator/sentinel/agent-9" go
check GET  "/actuator/health" java
check POST "/api/v1/chat" java
check POST "/api/v1/ingest" java
check GET  "/actuator/metrics" java
check GET  "/actuator/prometheus" java
check GET  "/actuator/env" java
check GET  "/.env" java
# A path that only looks like a migrated one stays with Java.
check GET  "/actuator/auditx" java
check GET  "/actuator/sentinels" java

# What the upstream receives: the token and the correlation id as sent, and the address of the
# connection in place of the X-Forwarded-For the client wrote.
for path in "/actuator/audit" "/api/v1/chat"; do
  got="$(curl -sS -H 'Authorization: Bearer abc.def.ghi' -H 'X-Correlation-Id: seam-1' -H 'X-Forwarded-For: 6.6.6.6' \
        "http://localhost:8088$path" | python3 -c '
import sys,json
d=json.load(sys.stdin)
ok = d["authorization"]=="Bearer abc.def.ghi" and d["correlation"]=="seam-1" and d["forwarded"] and "6.6.6.6" not in d["forwarded"] and "," not in d["forwarded"]
print("ok" if ok else d)')"
  if [[ "$got" == "ok" ]]; then echo "OK   headers passed to the upstream of $path"; else echo "FAIL headers of $path: $got"; fail=1; fi
done

[[ $fail -eq 0 ]] && echo "SEAM OK: routing is correct" || { echo "SEAM FAILED"; exit 1; }
