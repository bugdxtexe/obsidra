#!/usr/bin/env bash
# Deploy a locally built linux/amd64 binary into the research Docker server.
#
# Usage:
#   ./scripts/deploy-remote.sh [path-to-binary]
#
# Safety: refuses while any non-terminal task exists in the live DB (baseline
# or A/B run in progress). Override only on purpose with FORCE=1.
# It backs up the running binary on the host, swaps /app/obsidra, restarts the
# container, waits for health, and verifies the running sha256.
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

BIN="${1:-dist/obsidra-linux-amd64/obsidra}"
SSH_HOST="${OBSIDRA_DEPLOY_HOST:-research}"
CONTAINER="${OBSIDRA_CONTAINER:-obsidra-obsidra-1}"
REMOTE_DIR="${OBSIDRA_REMOTE_DIR:-/home/research/obsidra-incoming}"
REMOTE_COMPOSE="${OBSIDRA_REMOTE_COMPOSE:-/home/research/obsidra/docker-compose.yml}"
PSQL="docker compose -f $REMOTE_COMPOSE exec -T postgres psql -U obsidra -d obsidra -t -A"

[ -f "$BIN" ] || { echo "binary not found: $BIN" >&2; exit 1; }
LOCAL_SHA=$(shasum -a 256 "$BIN" | awk '{print $1}')
HEAD_SHA=$(git rev-parse --short HEAD)
echo "[*] local binary: $BIN ($(stat -f%z "$BIN" 2>/dev/null || stat -c%s "$BIN") bytes) sha256=$LOCAL_SHA HEAD=$HEAD_SHA"

ACTIVE=$(ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "$PSQL" <<'SQL'
SELECT COALESCE(string_agg(id::text || ':' || status, ','), '')
FROM tasks WHERE deleted_at IS NULL AND status NOT IN ('done','failed','timeout')
  AND COALESCE(paused, false) = false;
SQL
)
if [ -n "$ACTIVE" ] && [ "${FORCE:-0}" != "1" ]; then
  echo "refusing to deploy: non-terminal task(s) exist ($ACTIVE); wait for the baseline/A-B run to finish (or FORCE=1)" >&2
  exit 2
fi

TS=$(date -u +%Y%m%dT%H%M%SZ)
REMOTE_NEW="$REMOTE_DIR/obsidra-$HEAD_SHA-$TS"
REMOTE_BAK="$REMOTE_DIR/obsidra.backup-$TS"
echo "[*] copying to $SSH_HOST:$REMOTE_NEW"
scp -q "$BIN" "$SSH_HOST:$REMOTE_NEW"

echo "[*] backing up schema and /app/obsidra, swapping binary, restarting $CONTAINER"
ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "set -e
  docker compose -f $REMOTE_COMPOSE exec -T postgres pg_dump -U obsidra -d obsidra --schema-only > $REMOTE_DIR/schema-before-$TS.sql
  docker cp $CONTAINER:/app/obsidra $REMOTE_BAK
  docker cp $REMOTE_NEW $CONTAINER:/app/obsidra
  docker restart $CONTAINER >/dev/null
"

echo "[*] waiting for health"
ok=0
for i in $(seq 1 60); do
  if ssh -o ConnectTimeout=10 -o BatchMode=yes "$SSH_HOST" "curl -fsS -m 3 http://127.0.0.1:9087/api/health >/dev/null 2>&1"; then
    ok=1
    break
  fi
  sleep 2
done
if [ "$ok" != "1" ]; then
  echo "[x] health did not return 200 within 120s; check: ssh $SSH_HOST 'docker logs --tail 100 $CONTAINER'" >&2
  exit 1
fi

RUN_SHA=$(ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "docker exec $CONTAINER sha256sum /app/obsidra | awk '{print \$1}'")
if [ "$RUN_SHA" != "$LOCAL_SHA" ]; then
  echo "[x] binary hash drift: running=$RUN_SHA local=$LOCAL_SHA" >&2
  exit 1
fi
echo "[+] deployed: running sha256=$RUN_SHA (matches local), backup=$REMOTE_BAK, health 200"
