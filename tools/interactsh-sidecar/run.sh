#!/bin/bash
# Supervises interactsh-client + the JSONL bridge and keeps settings.oob_public_url
# in sync with the rotating interactsh domain. Run under launchd (KeepAlive).
#
# Everything deployment-specific is env-configurable (IN-25); defaults preserve
# the original single-operator layout:
#   INTERACTSH_CLIENT_BIN   interactsh-client binary (default: pdtm path below)
#   INTERACTSH_JSONL        client JSONL output (default /tmp/interactsh.jsonl)
#   INTERACTSH_CLIENT_LOG   client log (default /tmp/interactsh.log)
#   INTERACTSH_PROXY        proxy for the client (default http://127.0.0.1:18080)
#   OBSIDRA_PG_CONTAINER    postgres container (default obsidra-postgres-1)
#   OBSIDRA_PG_USER         postgres user (default obsidra)
#   OBSIDRA_PG_DB           postgres database (default obsidra)
set -u
umask 077
ROOT="$(cd "$(dirname "$0")" && pwd)"
CLIENT="${INTERACTSH_CLIENT_BIN:-/Users/bugdotexe/.pdtm/go/bin/interactsh-client}"
JSONL="${INTERACTSH_JSONL:-/tmp/interactsh.jsonl}"
CLIENT_LOG="${INTERACTSH_CLIENT_LOG:-/tmp/interactsh.log}"
PROXY="${INTERACTSH_PROXY:-http://127.0.0.1:18080}"
PG_CONTAINER="${OBSIDRA_PG_CONTAINER:-obsidra-postgres-1}"
PG_USER="${OBSIDRA_PG_USER:-obsidra}"
PG_DB="${OBSIDRA_PG_DB:-obsidra}"
PSQL=(docker exec "$PG_CONTAINER" psql -U "$PG_USER" -d "$PG_DB" -At)

ensure_client() {
  # IN-25: the pattern must match the ACTUAL spawn cmdline below
  # ("$CLIENT" -json -o "$JSONL" ...), or a duplicate client spawns every cycle.
  pgrep -f "$CLIENT .* -o $JSONL" >/dev/null && return
  HTTPS_PROXY="$PROXY" HTTP_PROXY="$PROXY" ALL_PROXY="$PROXY" \
    nohup "$CLIENT" -json -o "$JSONL" -duc -v -auth=false >>"$CLIENT_LOG" 2>&1 &
}

ensure_bridge() {
  # IN-25: spawn is `python3 -u "$ROOT/bridge.py"`, so match "$ROOT/bridge.py".
  # (The old pattern '\.obsidra/interactsh/bridge.py' never matched and spawned
  # a duplicate bridge every 5s.)
  pgrep -f "$ROOT/bridge.py" >/dev/null && return
  INTERACTSH_JSONL="$JSONL" INTERACTSH_PG_CONTAINER="$PG_CONTAINER" \
  INTERACTSH_PG_USER="$PG_USER" INTERACTSH_PG_DB="$PG_DB" \
    nohup python3 -u "$ROOT/bridge.py" >/tmp/interactsh_bridge.out 2>&1 &
}

sync_domain() {
  local domain current desired
  domain=$(grep -Eo '[a-z0-9]{20,}\.oast\.(fun|pro|site|live|online|me)' "$CLIENT_LOG" 2>/dev/null | tail -1)
  [ -z "$domain" ] && return
  desired="https://$domain"
  current=$("${PSQL[@]}" -c "SELECT value FROM settings WHERE key='oob_public_url'" 2>/dev/null)
  if [ "$current" != "$desired" ]; then
    # IN-25: psql variable (:'desired' is safely quoted by psql) instead of
    # string-interpolating the value into SQL.
    "${PSQL[@]}" -v desired="$desired" -c "UPDATE settings SET value=:'desired' WHERE key='oob_public_url'" >/dev/null 2>&1 && \
      echo "$(date -u +%FT%TZ) oob domain -> $desired"
  fi
}

while true; do
  ensure_client
  ensure_bridge
  sync_domain
  sleep 5
done
