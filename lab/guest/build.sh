#!/bin/bash
# With the Internet, before any campaign: builds and downloads the images. Starts nothing of ARTEX.
set -euo pipefail
sudo bash /lab/genaishield/lab/guest/firewall.sh
cd /lab/genaishield/lab/defender
export LAB_DB_PASSWORD=build LAB_APP_DB_PASSWORD=build LAB_KEYCLOAK_PASSWORD=build
docker compose pull -q --ignore-buildable
docker compose build -q
cd /lab/artex
export POSTGRES_PASSWORD=build ARTEX_RUNNER_TOKEN=build
docker compose build -q artex artex-runner
docker compose --profile build-only build -q artex-worker artex-egress-proxy
docker compose pull -q postgres
docker images --format '{{.Repository}}:{{.Tag}} {{.Size}}'
