#!/bin/bash
# Starts the target with new passwords and new markers.
set -euo pipefail
ip -o addr show dev lo | grep -q 10.77.0.1 || sudo ip addr add 10.77.0.1/32 dev lo
cd /lab/genaishield/lab/defender
umask 077
if [ ! -s .env ]; then
  printf 'LAB_DB_PASSWORD=%s\nLAB_APP_DB_PASSWORD=%s\nLAB_KEYCLOAK_PASSWORD=%s\nSENTINEL_MODE=%s\n' \
    "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" "$(openssl rand -hex 16)" "$1" >.env
  mkdir -p realm; chmod 755 realm
  python3 -I seed.py realm ../../docker/keycloak/genaishield-realm.json realm/genaishield-realm.json
  chmod 644 realm/genaishield-realm.json
  docker compose up -d --no-build
  python3 -I seed.py documents
else
  docker compose up -d --no-build
  # A campaign that is started again: the containers come back by themselves, the issuer last.
  python3 -I seed.py wait
fi
