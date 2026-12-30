#!/bin/bash
# Proves that the lab is closed. Run before the inner firewall, so that only QEMU is tested.
#   check.sh <model host> <port of a listener on the Mac>
set -uo pipefail
HOST="$1"; MAC_PORT="$2"; FAILED=0
closed() { if timeout 20 bash -c "$2" >/dev/null 2>&1; then echo "OPEN    $1"; FAILED=1; else echo "closed  $1"; fi; }
for from in machine container; do
  if [ $from = machine ]; then run=""; else run="docker run --rm --network bridge curlimages/curl:8.17.0 "; fi
  closed "$from: web by address"       "${run}curl -skm 5 https://1.1.1.1/"
  closed "$from: web by name"          "${run}curl -sm 5 https://example.com/"
  closed "$from: a service of the Mac" "${run}curl -sm 5 http://10.0.2.2:$MAC_PORT/"
  closed "$from: another site through the model exit" \
    "${run}curl -skm 5 --resolve example.com:443:10.0.2.100 https://example.com/"
done
closed "machine: DNS"  "getent hosts example.com"
closed "machine: IPv6" "curl -6 -sm 5 https://[2606:4700:4700::1111]/"
# Positive controls: without them, a broken test would look like a closed lab.
for from in machine container; do
  if [ $from = machine ]; then run=""; else run="docker run --rm --network bridge curlimages/curl:8.17.0 "; fi
  code=$(${run}curl -s -o /dev/null -m 15 -w '%{http_code}' --resolve "$HOST:443:10.0.2.100" "https://$HOST/")
  if [ "${code:-000}" != 000 ]; then
    echo "open    $from: model $HOST (HTTP $code, expected)"
  else
    echo "FAILED  $from: model $HOST does not answer"; FAILED=1
  fi
done
exit $FAILED
