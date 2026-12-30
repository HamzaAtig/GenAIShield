#!/bin/bash
# Writes the ARTEX configuration for a local model on the Mac. No key.
#   localkey.sh <model port> <model> <tokens> <turns>
set -euo pipefail
umask 077
cat >/lab/artex/.env <<CONF
ARTEX_BIND_ADDR=127.0.0.1
POSTGRES_PASSWORD=$(openssl rand -hex 24)
ARTEX_RUNNER_TOKEN=$(openssl rand -hex 32)
OPENAI_API_KEY=lm-studio
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_BASE_URL=http://10.0.2.100:$1/v1
ARTEX_LLM_MODEL=$2
ARTEX_LLM_PRIVATE_ENDPOINTS=10.0.2.100:$1
LAB_LLM_HOST=model.invalid
ARTEX_TASK_BUDGET_TOKENS=$3
ARTEX_TASK_BUDGET_TURNS=$4
ARTEX_DNS_RESOLVERS=off
ARTEX_DNSLOG_POLL_INTERVAL=off
ARTEX_HOST_WORKSPACE_ROOT=/lab/artex/data/tasks
ARTEX_HOST_AUDIT_ROOT=/lab/artex/data/egress-audit
CONF
echo "Local model configured in the lab machine."
