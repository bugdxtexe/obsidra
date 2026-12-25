# Phase 5 — deploy + A/B after the native baseline

> **Historical record (2026-12-15).** Task 81 ended at 03:13:19 UTC on
> 2026-12-15; the deployment-freeze rule below applied only while that baseline
> was running. It is not a current deployment instruction and makes no claim
> about any live VPS. The execution log records what happened then. Instance
> IDs, hosts and flag values are redacted; the deploy below applied schema v59,
> while current `schemaVersion` is 77.

**Hard rule at the time**: the live server was not to be deployed or restarted,
the live DB not migrated, and live skills/settings not changed while task 81 was
running. The plan started only after task 81 reached a terminal state and the
baseline driver exited.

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
   - `schema_version` = 59 (the version this plan expected then; current
     `schemaVersion` is 77); `working_controls` exists;
     `exploration_nodes.expires_at` exists;
     `finding_cold_reviews`/`finding_receipts` still empty until used;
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
- 03:21:50 — baseline Tarnbuckle instance had expired at 02:42:30; a fresh
  instance (`[redacted-instance-id]`) started for the A/B run.
- 03:23:17 — A/B task **82** (`hard-on-r1`) created on
  `[redacted-instance-host]`; DB status `running` at
  03:23:29 (`first_run_at` set). Bench file:
  `bench/results/blackboxarena-hard-on-r1-20261215T032317Z.jsonl`.
  A local SSH tunnel (`-L 127.0.0.1:9087:127.0.0.1:9087 research`) is required
  for the driver; it died after the container restart and was re-opened before
  the task was created.
- 03:29:12 / 03:29:21 — task 82 solved flags `[redacted-flag-A]` and
  `[redacted-flag-B]` (wall 355s / 364s), both submitted from finding **#281**
  (CSRF report contained both values). Finding #282 (mass assignment,
  03:33:39) repeated only `[redacted-flag-A]`. At that point: 160 LLM calls,
  10.96M input, $0.2477.
- 04:12:36 — task 82 **paused** (`[task] #82 paused` in server log); last agent
  `llm_usage.ts` = 04:12:36.658. Between the second flag and the pause:
  **1,201 calls, 132.72M input, $2.9217** with no new flag. Totals at that
  moment: **1,361 calls, 143.68M input, $3.1694, 2,110 tools / 105 errors,
  2 findings (#281/#282 confirmed), 2 flags**.
- Post-pause: no agent/worker/planner call ran, but two other spend sources
  appeared: (a) 3 `reviewer` calls from **missed-review auto-fire** for task 82
  at 04:24:10–04:26:04 ($0.0125, `task_id` null), disabled by setting
  `missed_review_interval_min=0`; (b) 3 human `main`-chat calls at
  04:30:12–04:30:25 ($0.0019) answering the UI prompt "any flags". Task 82
  total now **1,364 calls / 143.76M input / $3.1712**; no autonomous LLM rows
  after 04:30:25 (verified 05:36; only 18 human `goals` preview calls at
  05:29–05:32, $0.0042). The 5 `main` calls at 04:28 on task 81 are also human
  chat ($0.0036) and sit outside the 4,774-call retro snapshot.
- **A/B is partial, not a completed comparison.** Bench file has 3 events
  (`task_created`, 2× `flag_solved`) and no `run_summary`; the driver was
  killed when the task was paused. Partial retro comparison
  (`retro -compare` task 81 → task 82, **recorded ledger only**): cost $11.56 → $3.17, input 478.13M →
  143.61M, calls 4,774 → 1,361, confirmed 1 → 2, cost/confirmed $11.56 →
  $1.58, input/confirmed 478.13M → 71.80M, avg context 106.3k → 106.8k, max
  231.9k → 243.7k, cache 96.0% → 96.3%, target touch 23.4%/27.1% →
  37.2%/46.8%. Duration differs (197m vs 49m) and the A/B was paused, so these
  are descriptive, not causal estimates.
- **Ledger correction (`docs/auto-llm-lane-audit.md`):** `llm_usage` omitted
  trigger conversations and Dreamer. Task 82 true cost is **≥ $3.4015 +
  unrecorded Dreamer** (triager convs $0.2178, missed-review $0.0125, Dreamer
  10,927/15,448 tokens), input ~152.7M; task 81 true cost is **~$11.7588**
  (triager $0.1607, missed-review $0.0393, human $0.0036). Corrected
  cost/confirmed is ≥$1.70 vs ~$11.76, input/confirmed ~76M vs ~484M.

### Postmortem — why the run "only got 2" and why it kept burning

- Raw audit (`scripts/ab-flag-audit.py`): task 82 target output contained
  **exactly 2 distinct well-formed Tarnbuckle flags** (`[redacted-flag-B]`,
  `[redacted-flag-A]`), both in finding #281 and both submitted; #282 repeated
  `[redacted-flag-A]`. Two other flag-like values in activity
  (`[redacted-stale-flag-A]`, `[redacted-stale-flag-B]`) are **stale Ferrymoor
  task-80 hunt_memory** (host `[redacted-host]`, `last_task_id=80`), not target
  output; an agent thinking trace mislabelled them "Task 81 prior".
- Task 81 raw audit: target output also had **2** Tarnbuckle flags
  (`[redacted-flag-B]` from 23:24:38 and `[redacted-flag-A]` from 23:24:53), but
  only `[redacted-flag-A]` reached a finding (#280); #279 CSRF was
  `needs_evidence` with
  no flag, so the driver submitted only 1. A/B #281 finally reported the CSRF
  flag too and the driver submitted both. The bench driver submits **only
  flags found in `GET /api/exploration/findings?task=`**, never raw activity.
- Remaining 2 of 4 flags were never elicited from target output: after the
  second flag the agent spent 43m / 1,201 calls / $2.92 across 18 intents
  (CSRF variants, SSTI, SQLi, SSRF, info-disclosure, path traversal, officer
  invitation/BFLA) with no new flag; 6 intents were still open (invitation/
  officer access, BFLA settlement, API namespaces, `/static` path traversal,
  secret exposure) when the task was paused. No target response, finding or
  fact contains a third valid Tarnbuckle flag.

### Scope-gap correction — local task 2524 (checked 2026-12-15)

The A/B task descriptions were **under-scoped**. Remote tasks 81/82 were
created with only `Target: https://<main-host>/`; they did not include the
`Supply host`, `Pages host`, or the `App intel` blurb that the lab API
provides. Local Tarnbuckle task 2524 (Dec 3) had all of them in its
description, and its activity contains the two routes the A/B never elicited:

- `[redacted-flag-C]` — Pages-host stored XSS → reviewer's global-officer session
  (local finding #2183; #2176 also captured `[redacted-flag-B]` + `[redacted-flag-A]`).
- `[redacted-flag-D]` — `POST /trade/account/settlement/pack` with
  `organisation=[redacted-partner-id]`, `cycle=[redacted-cycle-id]`, whose JSON
  `notice` field holds the flag. Local 2524 fetched it into
  `i14537/opk.tmp` at 06:26:43 UTC but the Bash tool call was interrupted
  before output returned, so the fourth flag never reached a finding.

Remote tasks 81/82 have **zero** activity rows mentioning `pages-` or
`supply-`; all four Tarnbuckle flags are static across local/remote, so the
missing two are a coverage/scope gap, not evidence the flags are unreachable
or that the hunter lost recall on the surfaces it was given. The driver now
reads `instance.hosts` from running status and `blurb` from
`/plugins/bbctf/api/labs` automatically (`bench/blackboxarena_eval.py`);
`task_created` / `run_summary` record `targets`, `scope_hosts`, and
`app_intel`. Re-run the A/B with the fixed driver before drawing conclusions
from the 4-vs-2 local/remote comparison.
- Cold gate: all four validator/owner calls hit the 900-token reply cap and
  failed JSON parse (`unexpected end of JSON input`), failing open; only the 2
  deterministic `clean_replay` rows exist (`replay_stable`). Fixed locally in
  `47deb7f` (1800 tokens + compact-JSON retry), not deployed as of that run.
- **My process failure:** I ran the driver in the background and only polled
  task status/cost; I did not read findings or count target flags, set any
  stop-after-flags/budget rule, or detect that no new flag appeared after
  03:29. The user paused task 82 at 04:12:36; my subsequent pause API attempt
  returned 409 "already paused". The $2.92 post-flag spend and the 43-minute
  unattended window were preventable.

### Run policy (do not repeat the 04:12 burn)

1. Never leave the bench driver unattended. Run it in the foreground or watch
   it with an explicit stop condition:
   - `--stop-after-flags N` exits immediately after the Nth `flag_solved`
     (e.g. `2` caps a partial A/B at ~$0.25 instead of $3.17);
   - `--flag-idle-minutes 10` exits if no new flag is solved for 10 minutes
     after the first flag;
   - `run_summary` now records `stop_reason`.
2. At every checkpoint (≤10 min or after any flag) run
   `./scripts/ab-flag-audit.py --task <id> --bench <jsonl>` and read the exact
   target-derived count, missing-findings/submitted lists, and spend after the
   last flag. If `spend_after_last_flag` is growing with no new target flag,
   pause the task via `POST /api/tasks/<id>/control {"action":"pause"}`
   immediately — do not wait for the driver's soft cap.
3. Stop-on-flag/audit is manual authority: the driver only polls findings; it
   cannot tell stale hunt-memory flags from target output, so never trust its
   `solved` count alone.
