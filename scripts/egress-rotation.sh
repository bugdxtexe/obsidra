#!/usr/bin/env bash
# egress-rotation.sh - one rotating egress pool for Obsidra.
#
# Obsidra sends every target request through its capture proxy; the capture proxy's
# upstream is the `global_proxy` setting. Pointing that at egressgw makes Bash, the
# browser and WebFetch rotate over a pool of exits instead of pinning one IP, and a
# dead/blocked exit is retried on another upstream inside the same request.
#
# Usage: ./scripts/egress-rotation.sh start|stop|status
#
# Env:
#   OBSIDRA_EGRESS_TUNNELS    port:ssh-host pairs; each becomes a SOCKS exit (1081 is the
#                             long-lived AWS tunnel started outside this script)
#   OBSIDRA_EGRESS_SOCKS      extra upstreams already listening (default: 1081)
#   OBSIDRA_EGRESS_GATEWAY    gateway listen port (default 18080)
#   OBSIDRA_EGRESS_COOLDOWN   skip seconds after an upstream failure (default 30)
#   EGRESS_AUTH_TOKEN         REQUIRED (egressgw refuses to start without it):
#                             the proxy password clients must present
set -euo pipefail

cd "$(cd "$(dirname "$0")/.." && pwd)"

TUNNELS="${OBSIDRA_EGRESS_TUNNELS:-1082:vps,1083:research}"
SOCKS="${OBSIDRA_EGRESS_SOCKS:-1081}"
GATEWAY_PORT="${OBSIDRA_EGRESS_GATEWAY:-18080}"
COOLDOWN="${OBSIDRA_EGRESS_COOLDOWN:-30}"
CANARY_URL="${OBSIDRA_EGRESS_CANARY:-https://api.ipify.org}"
CANARY_INTERVAL="${OBSIDRA_EGRESS_CANARY_INTERVAL:-60}"
RUN_DIR="${TMPDIR:-/tmp}/obsidra-egress"
BIN="$RUN_DIR/egressgw"
PIDFILE="$RUN_DIR/egressgw.pid"

upstreams() {
  local list=""
  for port in ${SOCKS//,/ }; do list+="socks5://127.0.0.1:${port},"; done
  for pair in ${TUNNELS//,/ }; do list+="socks5://127.0.0.1:${pair%%:*}, "; done
  printf '%s' "${list%, }"
}

start() {
  if [ -z "${EGRESS_AUTH_TOKEN:-}" ]; then
    echo "EGRESS_AUTH_TOKEN is required (egressgw refuses to start without it); export a >=32-char token first" >&2
    exit 1
  fi
  mkdir -p "$RUN_DIR"
  for pair in ${TUNNELS//,/ }; do
    local port="${pair%%:*}" host="${pair#*:}"
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
      echo "tunnel :$port already listening ($host)"
      continue
    fi
    ssh -f -N -D "127.0.0.1:$port" -o BatchMode=yes -o ConnectTimeout=8 \
      -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
      -o StrictHostKeyChecking=accept-new "$host"
    echo "tunnel :$port -> $host started"
  done
  if lsof -nP -iTCP:"$GATEWAY_PORT" -sTCP:LISTEN >/dev/null 2>&1; then
    echo "egressgw already listening on :$GATEWAY_PORT (pid $(lsof -nP -iTCP:"$GATEWAY_PORT" -sTCP:LISTEN -t | head -1))"
  else
    (cd "$(pwd)" && go build -o "$BIN" ./cmd/egressgw)
    EGRESS_UPSTREAMS="$(upstreams)" EGRESS_LISTEN="127.0.0.1:$GATEWAY_PORT" \
      EGRESS_AUTH_TOKEN="$EGRESS_AUTH_TOKEN" \
      EGRESS_COOLDOWN="$COOLDOWN" EGRESS_CANARY_URL="$CANARY_URL" \
      EGRESS_CANARY_INTERVAL="$CANARY_INTERVAL" nohup "$BIN" >"$RUN_DIR/egressgw.log" 2>&1 &
    echo $! >"$PIDFILE"
    sleep 1
    echo "egressgw pid $(cat "$PIDFILE") on 127.0.0.1:$GATEWAY_PORT"
  fi
  echo "wire it: settings global_proxy = http://obsidra:$EGRESS_AUTH_TOKEN@host.docker.internal:$GATEWAY_PORT"
}

stop() {
  if [ -f "$PIDFILE" ]; then kill "$(cat "$PIDFILE")" 2>/dev/null || true; rm -f "$PIDFILE"; fi
  pkill -f "/egressgw" 2>/dev/null || true
  for pair in ${TUNNELS//,/ }; do
    local port="${pair%%:*}"
    local pid
    pid=$(lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null | head -1 || true)
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  echo "stopped"
}

status() {
  echo "gateway: $(lsof -nP -iTCP:"$GATEWAY_PORT" -sTCP:LISTEN 2>/dev/null | tail -1 || echo down)"
  echo "upstreams: $(upstreams)"
  echo "last canary: $(grep -i 'egressgw canary' "$RUN_DIR/egressgw.log" 2>/dev/null | tail -1 || echo 'n/a')"
  echo "exit IPs seen through the gateway:"
  for _ in 1 2 3 4 5 6; do
    curl -s -m 8 -x "http://127.0.0.1:$GATEWAY_PORT" --proxy-user "obsidra:${EGRESS_AUTH_TOKEN:-}" https://api.ipify.org || true
    printf ' '
  done
  echo
}

case "${1:-status}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
