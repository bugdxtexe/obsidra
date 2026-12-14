# Step/cost retro — BB Arena runs, 2026-12-14

Generated with `cmd/retro` from raw `activity`, `findings` and `llm_usage` rows
(raw exports stay outside the repo; the CLI can also query Postgres directly
with `-task <id>` when a DSN is configured).

## Scoreboard

| Run | Task | Model setup | Commands | Tool errors | LLM calls (activity / llm_usage) | Input tokens | Output tokens | Cache-read | Avg / max context per call | Cost | Target touch (cmds / input) | Analysis input | Paperwork input | Confirmed findings | Input tokens / confirmed | Cost / confirmed |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S- r2 | 78 | native, 167 skills | 504 | 6.75% | 359 / 360 | 23.59M | 0.43M | 21.32M (90.4%) | 65,700 / 114,895 | $0.62 | 37.5% / 43.6% | 34.7% | 21.6% | 1 of 2 | 23.59M | $0.62 |
| S+ r2 | 79 | 420 skills, bench artifact 1/4 | 281 | 3.56% | 201 / 209 | 14.91M | 0.22M | 14.11M (94.7%) | 74,170 / 142,516 | $0.39 | 47.0% / 55.7% | 30.3% | 14.0% | 1 of 1 | 14.91M | $0.39 |
| S- r3 | 80 | native, 167 skills, 4/4 submitted | 439 | 4.10% | 289 / 294 | 23.02M | 0.37M | 21.97M (95.4%) | 79,669 / 201,891 | $0.58 | 35.1% / 41.0% | 44.0% | 15.0% | 2 of 2 | 11.51M | $0.29 |
| Tarnbuckle Hard **interim** | 81 | native, 167 skills; 42m into run | 1,772 | 3.27% | 1,152 / 1,159 | 109.18M | 1.46M | 104.92M (96.1%) | 94,777 / 231,927 | $2.58 | 31.9% / 38.0% | 49.4% | 11.3% | 0 (1 needs_evidence) | — | — |

Task 81 was still running when this table was captured (23:54 UTC; one
`needs_evidence` finding at 23:50); this is an interim snapshot, not the
post-run result. Activity-delta input reconciles with `llm_usage` input at
ratios 1.000–1.002 on all four tasks, so the attribution windows are sound.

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
   49.4% of input on Tarnbuckle interim and 44.0% on task 80. Trace/memory
   reads are the biggest identifiable block:
   - task 80: `get_worker_trace` 1.5M + `traffic_search` 1.2M + `traffic_get`
     1.06M + `search_all_worker_traces` 0.94M + `node_detail` 0.58M +
     `list_findings` 0.52M + `list_assets` 0.44M = **6.2M (27% of input)**;
   - Tarnbuckle: `get_worker_trace` 7.32M + `search_all_worker_traces` 5.40M
     + `node_detail` 4.68M + `traffic_search` 3.51M + `oob_hits` 2.92M +
     `traffic_get` 1.32M + `list_assets` 1.24M = **26.4M (24% of input)**.
3. **Paperwork is a heavy side-channel.** 21.6% of input on task 78
   (`insert_assets` 1.63M, `add_hint` 1.42M, `record_fact` 1.37M), 15.0% on
   task 80, 11.3% on Tarnbuckle. Each write is a full-context call.
4. **Planner calls are expensive analysts.** Planner spent 4.1M input on task
   80 (17.8%; 107 commands, only 3 target) and 16.7M on Tarnbuckle interim
   (15.3%, avg 99k, max 232k).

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

## Notes and limits

- Confirmed findings are counted by `findings.status = 'confirmed'`; this is
  not the same as submitted flags (task 80 submitted 4 flags across 2
  confirmed findings).
- Cost is allocated from `llm_usage.cost_usd` by step token share; exact
  per-step cost is not stored. `cache_write` is 0 in all rows exported so far
  (provider reports cache reads only).
- Dreamer and compactor calls are not present in `activity` / `llm_usage` for
  these tasks; Dreamer's own token counters live in `task_dreamer_state` and
  need separate accounting.
- To regenerate after a run:

```sh
go run ./cmd/retro -task 81 -format md -out reports/retro/task81.md
go run ./cmd/retro -task 81 -format json -out reports/retro/task81.json
```

  or pass `-activity`, `-findings`, `-llm-usage` JSONL exports and
  `-target-host` for file mode.
