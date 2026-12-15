# Phase 5 — deploy + A/B after the native baseline

**Hard rule**: do not deploy or restart the live server, migrate the live DB,
or change live skills/settings while task 81 is running. This plan starts only
after task 81 reaches a terminal state and the baseline driver has exited.

## Native baseline (already recorded)

| Field | Value |
|---|---|
| Challenge | BlackboxArena Hard — Tarnbuckle (lab id 26) |
| Version label | `hard-off-r1` |
| Task id | `81` |
| Start | 2026-12-14 23:12:13 UTC |
| Window | `--max-minutes 180 --grace-minutes 60` (soft 02:12 UTC / hard 03:12 UTC) |
| Pin at start | `e7599cd` (Dreamer disabled for this task; live binary `d3a7411`) |
| Bench file | `bench/results/blackboxarena-hard-off-r1-20261214T231213Z.jsonl` |
| Retro file | `/tmp/retro-data/task81/` (refresh after completion) |

## Deploy sequence (after baseline terminal)

1. Confirm baseline: task 81 terminal in DB, bench driver exited, bench JSONL
   final, `docker ps` shows no running task on lab 26.
2. Refresh retro (raw evidence) from the live DB while it is still on the old
   build:
   `OUT=/tmp/retro-data/task81 ./scripts/retro-export.sh 81 <task81-host>`
   (host from the task description; script exports activity/findings/llm_usage
   and writes `reports/task81.{md,json}`).
3. Capture pre-deploy live state: running binary hash, git label/feature
   markers, task/finding/activity/llm_usage counts, schema version, settings
   relevant to A/B (Dreamer, traffic capture, insight config, triager
   trigger), and a schema/list of tables `finding_cold_reviews`,
   `finding_receipts`, `working_controls`.
   Also record the live skill tree (`/home/research/obsidra/skills` is a bind
   mount, currently 167 dirs including an extra `scopesentry`; 166 match the
   repo's kept corpus, and live files still carry old `depends_on` metadata).
   **Do not sync skills during deploy**: the repo's `b7f5185` prune is
   metadata-only for the build audit; keeping the live skill corpus identical
   keeps the A/B factor on the binary (skill content unchanged from baseline).
4. Build the release from the committed tree (`ff55879` or later), including
   frontend assets:
   `./build.sh --target linux/amd64`
   Verify `dist/obsidra-linux-amd64/obsidra` exists and record its sha256.
   **Build candidate ready**: `b7f5185` (includes cold acceptance gate
   `ff55879`, Phase 4 `4a0e61f`, and the `depends_on` cleanup that makes the
   skill audit pass again); local `dist/obsidra-linux-amd64/obsidra`
   sha256 `147e56d71f43881a320c96520cc8b654c52e0125765f8c670dbc94028bd112e6`
   built with `OBSIDRA_SKIP_FRONTEND=1` from the existing
   `server/webui/dist`. A clean full build (with frontend) should be run before
   deploy if `web/` changed.
5. Swap only the server binary and restart the container (remote is
   x86_64 Docker, `obsidra:local`, `/app/obsidra`; do **not** pull an unrelated
   image). `scripts/deploy-remote.sh` does this with a non-terminal-task guard,
   host backup, health wait and running-sha verification:
   `./scripts/deploy-remote.sh dist/obsidra-linux-amd64/obsidra`
   (the script refuses while any non-terminal task exists; override only with
   FORCE=1). Record time, old/new sha256, backup path, and that `/proc` args/env
   stayed the same.
6. Verify migration + health before any hunting:
   - health 200 on `http://127.0.0.1:9087/api/health` and remote 8787;
   - `schema_version` = 59; `working_controls` exists; `exploration_nodes.expires_at`
     exists; `finding_cold_reviews`/`finding_receipts` still empty until used;
   - binary markers for new code (`record_second_account_replay`,
     `cold review veto`, `MarkStuckPendingFindingNeedsReview` string,
     `insightSeatCooldown` behavior);
   - Dreamer default on for a new task (schema 57), traffic capture unchanged;
   - no baseline task 81 data mutated by migration except the intended hint
     expiry backfill (expected).
7. Update the A/B version label to the deployed commit (`ff55879`/later), run
   the A/B task on a **fresh Tarnbuckle instance**, same Hard parameters:
   `python3 bench/blackboxarena_eval.py run --lab-id <fresh> --lab-name Tarnbuckle \
      --obsidra http://127.0.0.1:9087 --max-minutes 180 --grace-minutes 60 \
      --version-label hard-on-r1`
   The new task must not inherit task 81's captured flags/decoy state.
8. While the A/B runs, do not change the live binary again; monitor with raw
   DB reads only. When it ends, run `./scripts/retro-export.sh <ab-task>` and
   `python3 bench/blackboxarena_eval.py compare <baseline.jsonl> <ab.jsonl>`.
   For the retro-ledger A/B table, pass the finished baseline report:
   `COMPARE_BASE=/tmp/retro-data/task81/reports/task81.json \
    OUT=/tmp/retro-data/task<ab> ./scripts/retro-export.sh <ab-task> <ab-host>`
   which writes `reports/ab-task<ab>.{md,json}` with cost, tokens, cache,
   context, target-touch, findings and per-worker/category deltas.

## A/B questions and raw metrics

Compare `hard-off-r1` (task 81) vs `hard-on-r1`:

- **Outcome**: flags captured/proven, confirmed findings, submissions; bench
  `compare`; raw `prove_goal`/findings rows (do not trust driver extraction alone).
- **Cost**: total USD, total input/output tokens, cache-read share,
  cost per confirmed finding, cost per proven flag.
- **Context**: avg/max context per call, cache-read/write, steps and commands.
- **Target touch vs analysis/paperwork/wait** from the retro ledger.
- **New-feature usage/effect**:
  - `working_controls` rows captured/expired/contradicted; recall injections;
  - `finding_cold_reviews` rows and `cold_validator`/`cold_owner` LLM lanes,
    acceptance vetoes vs accepts, accepted findings without cold review;
  - `finding_receipts` rows from `second_account_replay` and replay verdicts;
  - `triage` latencies, pending-at-end count, recovery/exhaustion escalations;
  - duplicate dispositions including cross-class duplicates;
  - `hunt-board` call/error counts; `capture` drop log line count (expect one
    aggregated line per 10s instead of per exchange);
  - task `status='running'` while active and terminal at end.

## Guardrails

- No raw flags, cookies, passwords, or account secrets in reports/commits/tool
  output; use markers/digests.
- Keep phase-4 / cold-gate / memory behavior fixed between deploy and A/B run;
  record any setting changed.
- If the A/B run fails for infrastructure reasons, record it, restore the
  prior binary, and do not compare an invalid run as an outcome.

## Actual execution log (2026-12-15 UTC)

- 03:13:19 — task 81 terminal `timeout` (budget); baseline bench
  `run_summary` at 02:29:42: solved 1/4, submissions 1, wall 11,849s,
  grace used.
- 03:14:57 — final task 81 retro exported before deploy (25,525 activity /
  2 findings / 4,774 llm_usage; 478.13M input, $11.56, 96.0% cache, target
  touch 23.4%/27.1%, 1 confirmed).
- 03:16:27 — deployed `f3452da` linux/amd64 sha
  `60fdffb9e5ae7b7de06598a247fccb7981b0f0013298da2f8444ef1ad459c218` via
  `scripts/deploy-remote.sh`; schema-only backup
  `/home/research/obsidra-incoming/schema-before-20261215T031627Z.sql`; binary
  backup `/home/research/obsidra-incoming/obsidra.backup-20261215T031627Z`;
  healthy 200; running sha matched.
- 03:17:27 — schema **59** applied; `working_controls`, `expires_at`,
  cold/receipt tables verified; 5,973 existing hints have expiry; task 81 row
  unchanged (`timeout`, `budget`).
- 03:21:50 — baseline Tarnbuckle instance had expired at 02:42:30; fresh
  instance `2315a2f587d37a38fdd7` started for the A/B run.
- 03:23:17 — A/B task **82** (`hard-on-r1`) created on
  `https://2315a2f587d37a38fdd7.ctfbox.net/`; DB status `running` at
  03:23:29 (`first_run_at` set). Bench file:
  `bench/results/blackboxarena-hard-on-r1-20261215T032317Z.jsonl`.
  A local SSH tunnel (`-L 127.0.0.1:9087:127.0.0.1:9087 research`) is required
  for the driver; it died after the container restart and was re-opened before
  the task was created.
