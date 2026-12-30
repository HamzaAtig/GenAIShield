#!/usr/bin/env bash
# Local tokens for manual tests, from the Keycloak of docker/docker-compose.yml.
#   TOKEN=$(scripts/dev-token.sh login alice)     ask for a password, print an access token (5 minutes)
#   TOKEN=$(scripts/dev-token.sh refresh alice)   new access token, without the password
#   scripts/dev-token.sh logout alice             end the session: no more refresh
# The refresh token is kept in .dev-tokens/, readable by you only. It works once and is replaced each time.
set -euo pipefail

ISSUER="${AUTH_ISSUER_URI:-http://localhost:8081/realms/genaishield}"
OIDC="$ISSUER/protocol/openid-connect"
CLIENT=genaishield-cli
DIR="$(cd "$(dirname "$0")/.." && pwd)/.dev-tokens"

usage() { sed -n '3,5p' "$0" >&2; exit 2; }
[[ $# -eq 2 && "$2" =~ ^[A-Za-z0-9_-]+$ ]] || usage
ACTION="$1"; USER_NAME="$2"; STORE="$DIR/$USER_NAME"

field() { sed -n "s/.*\"$1\":\"\([^\"]*\)\".*/\1/p"; }

# Secrets go through standard input, never through the arguments that "ps" shows.
keep_and_print() {
  local json="$1" access refresh
  access="$(field access_token <<<"$json")"; refresh="$(field refresh_token <<<"$json")"
  if [[ -z "$access" ]]; then
    echo "Refused: $(field error_description <<<"$json")" >&2; exit 1
  fi
  (umask 077; mkdir -p "$DIR"; printf '%s' "$refresh" >"$STORE")
  printf '%s\n' "$access"
}

case "$ACTION" in
  login)
    PASSWORD="${DEV_PASSWORD:-}"
    [[ -n "$PASSWORD" ]] || { read -rsp "Password for $USER_NAME: " PASSWORD </dev/tty; echo >&2; }
    keep_and_print "$(printf '%s' "$PASSWORD" | curl -sS "$OIDC/token" -d grant_type=password \
      -d client_id=$CLIENT -d "username=$USER_NAME" --data-urlencode password@-)" ;;
  refresh)
    [[ -s "$STORE" ]] || { echo "No session for $USER_NAME, use login first" >&2; exit 1; }
    keep_and_print "$(curl -sS "$OIDC/token" -d grant_type=refresh_token -d client_id=$CLIENT \
      --data-urlencode refresh_token@- <"$STORE")" ;;
  logout)
    [[ -s "$STORE" ]] || exit 0
    curl -sS -o /dev/null "$OIDC/logout" -d client_id=$CLIENT --data-urlencode refresh_token@- <"$STORE"
    rm -f "$STORE" ;;
  *) usage ;;
esac
