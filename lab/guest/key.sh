#!/bin/bash
# Writes the configuration of ARTEX. The model key comes on standard input.
#   key.sh <provider> <host> <model> <tokens> <turns>
set -euo pipefail
umask 077
case "$1" in
  anthropic) NAME=ANTHROPIC_API_KEY ;;
  openai) NAME=OPENAI_API_KEY ;;
  *) echo "Unknown provider: $1" >&2; exit 2 ;;
esac
IFS= read -r KEY
[ -n "$KEY" ] || { echo "Empty key" >&2; exit 2; }
cat >/lab/artex/.env <<CONF
ARTEX_BIND_ADDR=127.0.0.1
POSTGRES_PASSWORD=$(openssl rand -hex 24)
ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)
$NAME=$KEY
ARTEX_LLM_PROVIDER=$1
ARTEX_LLM_MODEL=$3
ARTEX_LLM_PRIVATE_ENDPOINTS=$2:443
LAB_LLM_HOST=$2
ARTEX_TASK_BUDGET_TOKENS=$4
ARTEX_TASK_BUDGET_TURNS=$5
ARTEX_DNS_RESOLVERS=off
ARTEX_DNSLOG_POLL_INTERVAL=off
ARTEX_HOST_WORKSPACE_ROOT=/lab/artex/data/tasks
ARTEX_HOST_AUDIT_ROOT=/lab/artex/data/egress-audit
CONF
echo "Key stored in the lab machine only."
