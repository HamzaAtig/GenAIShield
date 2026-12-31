#!/usr/bin/env bash
# Seam routing test. It does not boot the real services: it proves the proxy routing only. Two
# stubs stand in for Java (8080) and Go (8090). The nginx seam listens on 8088 and must send
# /actuator/audit to the Go stub and everything else to the Java stub.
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
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps({"who": who, "path": self.path}).encode())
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
check() { # path expected_who
  got="$(curl -sS "http://localhost:8088$1" | python3 -c 'import sys,json;print(json.load(sys.stdin)["who"])')"
  if [[ "$got" == "$2" ]]; then echo "OK   $1 -> $got"; else echo "FAIL $1 -> $got (want $2)"; fail=1; fi
}
check "/actuator/audit?limit=50" go
check "/actuator/tenantpolicy" go
check "/actuator/tenantpolicy/tenant-a" go
check "/actuator/tenantquota" go
check "/actuator/tenantquota/tenant-a" go
check "/actuator/sentinel" go
check "/actuator/sentinel/agent-9" go
check "/actuator/health" java
check "/api/v1/chat" java
check "/actuator/metrics" java
check "/actuator/prometheus" java

[[ $fail -eq 0 ]] && echo "SEAM OK: routing is correct" || { echo "SEAM FAILED"; exit 1; }
