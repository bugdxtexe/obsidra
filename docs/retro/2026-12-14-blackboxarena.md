# Step/cost retro — BB Arena runs, 2026-12-14

> **Historical retro (2026-12-14/15).** This records past arena runs. Instance
> IDs, hosts and flag values are redacted; measured counts and lessons are
> unchanged. It is not a current deployment instruction or a statement about any
> live deployment.

Generated with `cmd/retro` from raw `activity`, `findings` and `llm_usage` rows
(raw exports stay outside the repo; the CLI can also query Postgres directly
with `-task <id>` when a DSN is configured).

## Scoreboard

| Run | Task | Model setup | Commands | Tool errors | LLM calls (activity / llm_usage) | Input tokens | Output tokens | Cache-read | Avg / max context per call | Cost | Target touch (cmds / input) | Analysis input | Paperwork input | Confirmed findings | Input tokens / confirmed | Cost / confirmed |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S- r2 | 78 | native, 167 skills | 504 | 6.75% | 359 / 360 | 23.59M | 0.43M | 21.32M (90.4%) | 65,700 / 114,895 | $0.62 | 37.5% / 43.6% | 34.7% | 21.6% | 1 of 2 | 23.59M | $0.62 |
| S+ r2 | 79 | 420 skills, bench artifact 1/4 | 281 | 3.56% | 201 / 209 | 14.91M | 0.22M | 14.11M (94.7%) | 74,170 / 142,516 | $0.39 | 47.0% / 55.7% | 30.3% | 14.0% | 1 of 1 | 14.91M | $0.39 |
| S- r3 | 80 | native, 167 skills, 4/4 submitted | 439 | 4.10% | 289 / 294 | 23.02M | 0.37M | 21.97M (95.4%) | 79,669 / 201,891 | $0.58 | 35.1% / 41.0% | 44.0% | 15.0% | 2 of 2 | 11.51M | $0.29 |
| Tarnbuckle Hard **final** | 81 | native, 167 skills, Dreamer off | 7,727 | 2.59% | 4,500 / 4,774 | 478.13M | 6.20M | 459.20M (96.0%) | 106,252 / 231,927 | $11.56 | 23.4% / 27.1% | 60.0% | 10.1% | 1 of 2 | 478.13M | $11.56 |

Task 81 finished **timeout (budget)** at 2026-12-15 03:13:19 UTC; the bench
driver had exited at 02:29:42 UTC (`run_summary`: **solved 1/4**, submissions 1,
wall 11,849s, grace used, `poisoned_suspect=false`; flag solved at 01:02:35 UTC).
Findings: **#280 `confirmed` POE 4** (work#2, 01:02:31 UTC) and **#279
`needs_evidence`** (work#3, 23:50:28 UTC). The live server binary stayed
`d3a7411` for the whole baseline; the driver's `git_sha` field tracks repo HEAD
at event time, not the running binary. Activity-delta input reconciles with
`llm_usage` input at ratios 1.000–1.002 on all four tasks, so the attribution
windows are sound (Tarnbuckle final ratio 1.002).

## Every command and every step

`retro.BuildReport` produces two machine-readable ledgers in addition to the
summary:

- `commands` — one row per `tool_use` command: worker, tool, category
  (`target` / `analysis` / `paperwork` / `wait`), step id, its share of the
  step's input/output tokens, and `is_error`. No summaries/details, so the
  ledger carries no flags or target secrets.
- `steps` — one row per LLM call window (cumulative `activity.usage` delta):
  context tokens (input = context per call), output, cache-read/write,
  non-cached input, category, commands/tools, and allocated cost. `top_steps`
  is the 15 most expensive calls for the markdown report.

Classification is conservative: explicit target tools and network/execution
Bash commands are `target`; recording/proof/dispatch tools are `paperwork`;
local read-only Bash and trace/memory reads are `analysis`; sleep/wait calls are
`wait`. Shell scripts that reach the target through a file or variable without a
network token in the visible command can be counted as analysis (notably on
Tarnbuckle, where workers run scripts from per-intent workdirs), so treat
target-touch as a relative metric and inspect the ledger before changing policy.

## What costs the tokens

1. **Context re-reads dominate.** 90–96% of input tokens are cache reads, and
   the average call carries 66k–95k context tokens; the planner peaks at 202k
   (task 80) and 232k (task 81). A 20% reduction in average context per call
   saves 20% of input tokens across every category.
2. **Analysis, not target work, is the largest bucket in most runs.** It is
   60.0% of input on Tarnbuckle final (67.8% of commands) and 44.0% on task 80.
   On Tarnbuckle the target bucket is only 27.1% of input (1,811 commands).
   Trace/memory reads are the biggest identifiable block:
   - task 80: `get_worker_trace` 1.5M + `traffic_search` 1.2M + `traffic_get`
     1.06M + `search_all_worker_traces` 0.94M + `node_detail` 0.58M +
     `list_findings` 0.52M + `list_assets` 0.44M = **6.2M (27% of input)**;
   - Tarnbuckle final: `get_worker_trace` 18.7M + `search_all_worker_traces`
     15.8M + `node_detail` 31.4M + `traffic_search` 23.3M + `traffic_get`
     15.6M + `list_facts` 17.9M + `list_assets` 6.9M = **129.6M (27.1% of
     input)**. `Bash` analysis adds 95.0M and target 84.0M; `http_request`
     33.6M.
3. **Paperwork is a heavy side-channel.** 21.6% of input on task 78
   (`insert_assets` 1.63M, `add_hint` 1.42M, `record_fact` 1.37M), 15.0% on
   task 80, **10.1% (48.1M)** on Tarnbuckle final (`record_fact` 22.0M,
   `add_hint` 10.1M, `record_coverage` 6.0M). Each write is a full-context call.
4. **Planner calls are expensive analysts.** Planner spent 4.1M input on task
   80 (17.8%; 107 commands, only 3 target) and **113.4M on Tarnbuckle final
   (23.7% of input; avg 110,574, max 231,927; $2.77 by step allocation; 2,451
   commands, only 47 target)**. In the authoritative `llm_usage` lanes,
   Tarnbuckle final is $8.22 worker, $3.13 planner, $0.20 compactor, $0.01
   unattributed ($11.56 total); 224 compactor calls are background cold-node
   work outside the agent steps.

## Path to −20% tokens (to be A/B-tested, not assumed)

The ledger gives three measurable levers, all of which must preserve evidence:

- **Compact context / keep one action per step** so average context per call
  falls ~20%; a controlled 10% context cut alone saves 10% across all
  categories.
- **Stop re-reading full traces**: cap or summarize `get_worker_trace`,
  `search_all_worker_traces`, `node_detail`, `traffic_*`; return evidence
  pointers and the relevant excerpt, not the whole trace. Cutting these reads
  by 50% saves ~13% on task 80 and ~12% on Tarnbuckle.
- **Batch paperwork**: consolidate `record_fact`/`add_hint`/`insert_assets`
  calls (e.g. one batch per round). Halving paperwork saves ~7–11% on tasks
  78/80/Tarnbuckle.

Example arithmetic for task 80 (23.02M input): analysis trace reads cut 50%
(−3.1M, 13.5%) + context cut 10% (−2.3M, 10%) = **−23.5%**; task 78: paperwork
cut 50% (−2.6M, 10.8%) + trace cut 50% (−1.3M, 5.5%) + context 5% (−1.2M) =
**−21%**. These are hypotheses; only an A/B run with the same live behavior and
the same retro will show whether confirmed findings hold.

## Baseline outcome and post-run deployment (2026-12-15 UTC)

- **Task 81 outcome:** terminal `timeout` (budget) at 03:13:19 UTC. Bench
  `run_summary`: **solved 1/4**, submissions 1, wall 11,849s, grace used,
  `poisoned_suspect=false`; the one flag was solved at 01:02:35 UTC (wall
  6,622s). Findings: #280 confirmed POE 4 (work#2, 01:02:31 UTC), #279
  needs_evidence (work#3, 23:50 UTC). Final retro export: **25,525 activity
  rows, 2 findings, 4,774 llm_usage rows**.
- **Baseline integrity:** live container binary stayed `d3a7411`
  (`sha256 abed57bb…` on `/app/obsidra`) throughout task 81; bench event
  `git_sha` fields change with repo HEAD at event time (66abc37 → acc5729 →
  2a2b49e → c203f3b → f3452da) and are not evidence of a live swap. No deploy,
  restart, migration, or live setting/skill change was made until task 81 was
  terminal.
- **Deploy (03:16 UTC):** built `f3452da` linux/amd64
  (`sha256 60fdffb9…`), swapped with host backup
  `/home/research/obsidra-incoming/obsidra.backup-20261215T031627Z` and
  schema-only backup; health 200; running sha verified. Migration applied
  **schema 59** at 03:17:27 UTC: `working_controls` created,
  `exploration_nodes.expires_at` present (5,973 hints all carry expiry),
  `finding_cold_reviews`/`finding_receipts` still empty; task 81 row unchanged.
- **A/B run:** fresh Tarnbuckle instance (`[redacted-instance-id]`; new id, not
  the baseline instance) with new features; task **82** `hard-on-r1` created
  03:23:17 UTC; DB status **`running`** immediately (phase-4 task-status fix).
  Results are added below when task 82 and its bench driver finish.

### A/B partial result — task 82 (paused 04:12:36 UTC)

Task 82 was paused after **49m** (not a completed 180m+60m run); the driver was
stopped with no `run_summary`. Raw audit (`scripts/ab-flag-audit.py`, no raw
flags printed):

- **Exactly 2 Tarnbuckle target flags** ever appeared in target output:
  `[redacted-flag-B]` (first 03:27:30) and `[redacted-flag-A]` (first 03:27:42). Both
  are in finding **#281** (CSRF, confirmed) and both were submitted at
  03:29:12/03:29:21; finding **#282** (mass assignment, confirmed 03:33:39)
  repeats `[redacted-flag-A]`.
- Two other flag-like values in activity (`[redacted-stale-flag-A]`,
  `[redacted-stale-flag-B]`) are **stale Ferrymoor task-80 `hunt_memory`** (host
  `[redacted-host]`, `last_task_id=80`), not target output; never submitted.
- Task 81 raw audit: the same **2** target flags appeared
  (`[redacted-flag-B]` from 23:24:38; `[redacted-flag-A]` from 23:24:53), but only
  `[redacted-flag-A]` reached finding #280; #279 (CSRF) was `needs_evidence` with
  no flag. Baseline therefore submitted 1 of the 2 observable Tarnbuckle
  flags; A/B submitted 2 of 2.
- **Spend:** up to the second flag 160 calls / 10.96M input / **$0.2477**;
  after the second flag until pause **1,201 calls / 132.72M / $2.9217**
  (no new flag); total at pause **1,361 calls / 143.68M / $3.1694**, 2,110
  tools / 105 errors.
- **Partial retro comparison (baseline → A/B, different durations; recorded
  `llm_usage` only):**
  cost $11.56 → $3.17; input 478.13M → 143.61M; calls 4,774 → 1,361;
  confirmed findings 1 → 2; cost/confirmed $11.56 → $1.58; input/confirmed
  478.13M → 71.80M; avg context 106.3k → 106.8k; max 231.9k → 243.7k;
  cache read 96.0% → 96.3%; target touch 23.4%/27.1% → 37.2%/46.8%.
  Because the A/B was paused at 49m and stopped early, this is descriptive
  and not a full-run causal comparison.
- **Ledger correction (`docs/auto-llm-lane-audit.md`):** trigger conversations
  and Dreamer were outside `llm_usage`. True A/B cost **≥$3.4015 + unrecorded
  Dreamer** (triager $0.2178, missed-review $0.0125); baseline true cost
  **~$11.7588** (triager $0.1607, missed-review $0.0393, human $0.0036).
  Corrected cost/confirmed ≥$1.70 vs ~$11.76, input/confirmed ~76M vs ~484M.
- A/B cold-review gate calls all hit the 900-token cap and failed open
  (`47deb7f` fix local, not deployed at the time); the 2 `clean_replay` rows are
  deterministic `replay_stable`.

## Notes and limits

- Confirmed findings are counted by `findings.status = 'confirmed'`; this is
  not the same as submitted flags (task 80 submitted 4 flags across 2
  confirmed findings).
- Cost is allocated from `llm_usage.cost_usd` by step token share; exact
  per-step cost is not stored. `cache_write` is 0 in all rows exported so far
  (provider reports cache reads only).
- Dreamer was disabled for task 81 (`task_dreamer_state.enabled=false`); its
  own token counters live in `task_dreamer_state` and need separate accounting.
  Compactor calls are present in `llm_usage` under worker `compactor` (224
  calls/$0.20 on task 81) but are background work outside activity steps, so
  they appear in lane totals rather than the worker/step table.
- To regenerate after a run:

```sh
go run ./cmd/retro -task 81 -format md -out reports/retro/task81.md
go run ./cmd/retro -task 81 -format json -out reports/retro/task81.json
```

  or pass `-activity`, `-findings`, `-llm-usage` JSONL exports and
  `-target-host` for file mode.
