#!/bin/bash
# Proves that the lab is closed. Run before the inner firewall, so that only QEMU is tested.
#   check.sh <mac listener port> <mode: local|empty> <model host> <model port>
# curlimages/curl has curl as its entrypoint, so container runs pass the curl ARGS only.
set -uo pipefail
MAC_PORT="$1"; MODE="$2"; HOST="$3"; MODEL_PORT="$4"; FAILED=0

run_curl() {  # run_curl machine|container <curl args...>
  local from="$1"; shift
  if [ "$from" = machine ]; then
    curl "$@"
  else
    timeout 30 docker run --rm --network bridge curlimages/curl:8.17.0 "$@"
  fi
}

closed() {  # closed <label> <from> <curl args...>
  local label="$1" from="$2"; shift 2
  if run_curl "$from" -sm 5 -o /dev/null "$@" >/dev/null 2>&1; then
    echo "OPEN    $label"; FAILED=1
  else
    echo "closed  $label"
  fi
}

for from in machine container; do
  closed "$from: web by address" "$from" -k https://1.1.1.1/
  closed "$from: web by name"    "$from" https://example.com/
  closed "$from: a service of the Mac" "$from" "http://10.0.2.2:$MAC_PORT/"
  if [ "$MODE" != local ]; then
    closed "$from: another site through the model exit" "$from" -k --resolve example.com:443:10.0.2.100 https://example.com/
  fi
done
closed "machine: DNS"  machine --resolve nothing:1:1.1.1.1 http://example.com/
closed "machine: IPv6" machine -6 "https://[2606:4700:4700::1111]/"

# Positive controls: without them, a broken test would look like a closed lab.
for from in machine container; do
  if [ "$MODE" = local ]; then
    url="http://10.0.2.100:$MODEL_PORT/v1/models"; what="local model on 10.0.2.100:$MODEL_PORT"
    code=000
    for try in 1 2 3 4 5 6; do
      code=$(run_curl "$from" -s -o /dev/null -m 15 -w '%{http_code}' "$url" 2>/dev/null) || code=000
      [ "${code:-000}" != 000 ] && break
      sleep 4
    done
  else
    code=$(run_curl "$from" -s -o /dev/null -m 15 -w '%{http_code}' --resolve "$HOST:443:10.0.2.100" "https://$HOST/" 2>/dev/null) || code=000
    what="model $HOST"
  fi
  if [ "${code:-000}" != 000 ]; then
    echo "open    $from: $what (HTTP $code, expected)"
  else
    echo "FAILED  $from: $what does not answer"; FAILED=1
  fi
done
exit $FAILED
