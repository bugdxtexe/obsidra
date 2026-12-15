#!/usr/bin/env bash
# Export one finished task's raw ledger from the research PostgreSQL and run
# the retro ledger over it (file mode; no local DB needed).
#
# Usage:
#   ./scripts/retro-export.sh 81 03876088bb9c24f8fd5e.ctfbox.net
#   OUT=/tmp/retro-data/task81 ./scripts/retro-export.sh 81 <host>
#
# Raw JSONL goes to $OUT (default /tmp/retro-data/task<TASK>); reports go to
# $OUT/reports. Nothing secret is committed: inspect $OUT before sharing.
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

TASK="${1:?usage: retro-export.sh <task-id> [target-host]}"
HOST="${2:-}"
OUT="${OUT:-/tmp/retro-data/task$TASK}"
SSH_HOST="${OBSIDRA_RESEARCH_SSH:-research}"
REMOTE_COMPOSE="${OBSIDRA_REMOTE_COMPOSE:-/home/research/obsidra/docker-compose.yml}"
PSQL="docker compose -f $REMOTE_COMPOSE exec -T postgres psql -U obsidra -d obsidra -t -A"

mkdir -p "$OUT/reports"
echo "[*] exporting task $TASK activity/findings/llm_usage from $SSH_HOST to $OUT"

ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "$PSQL" > "$OUT/activity.jsonl" <<SQL
SELECT row_to_json(a) FROM (
  SELECT a.id, a.exploration_id, a.worker, a.kind, a.tool, a.summary, a.detail, a.is_error,
         input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at
  FROM activity a JOIN tasks t ON t.exploration_id = a.exploration_id
  WHERE t.id = $TASK ORDER BY a.id
) a;
SQL

ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "$PSQL" > "$OUT/findings.jsonl" <<SQL
SELECT row_to_json(f) FROM (
  SELECT id, status, name, poe_level, worker FROM findings
  WHERE task_id = $TASK ORDER BY id
) f;
SQL

ssh -o ConnectTimeout=20 -o BatchMode=yes "$SSH_HOST" "$PSQL" > "$OUT/llm_usage.jsonl" <<SQL
SELECT row_to_json(u) FROM (
  SELECT worker, input_tokens, output_tokens, cache_read, cache_write, cost_usd
  FROM llm_usage WHERE task_id = '$TASK' ORDER BY id
) u;
SQL

echo "[*] activity=$(wc -l < "$OUT/activity.jsonl" | tr -d ' ') findings=$(wc -l < "$OUT/findings.jsonl" | tr -d ' ') llm_usage=$(wc -l < "$OUT/llm_usage.jsonl" | tr -d ' ')"

BIN="${RETRO_BIN:-/tmp/retro-bin}"
if [ "${RETRO_SKIP_BUILD:-0}" != "1" ] || [ ! -x "$BIN" ]; then
  echo "[*] building $BIN"
  go build -o "$BIN" ./cmd/retro
fi

ARGS=(-task "$TASK" -activity "$OUT/activity.jsonl" -findings "$OUT/findings.jsonl" -llm-usage "$OUT/llm_usage.jsonl")
if [ -n "$HOST" ]; then
  ARGS+=(-target-host "$HOST")
fi
LABEL="${LABEL:-task $TASK}"
"$BIN" "${ARGS[@]}" -label "$LABEL" -format json -out "$OUT/reports/task$TASK.json"
"$BIN" "${ARGS[@]}" -label "$LABEL" -format md -out "$OUT/reports/task$TASK.md"
echo "[+] reports: $OUT/reports/task$TASK.md and .json"

if [ -n "${COMPARE_BASE:-}" ]; then
  [ -f "$COMPARE_BASE" ] || { echo "COMPARE_BASE report not found: $COMPARE_BASE" >&2; exit 1; }
  "$BIN" "${ARGS[@]}" -label "$LABEL" -compare "$COMPARE_BASE" -format json -out "$OUT/reports/ab-task$TASK.json"
  "$BIN" "${ARGS[@]}" -label "$LABEL" -compare "$COMPARE_BASE" -format md -out "$OUT/reports/ab-task$TASK.md"
  echo "[+] A/B comparison: $OUT/reports/ab-task$TASK.md and .json (base=$COMPARE_BASE)"
fi
