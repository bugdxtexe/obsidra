# sapper-v2 → Obsidra gap analysis & port plan

Date: 2026-12-12 · Source: `github.com/bugdxtexe/sapper-v2` @ master (cloned
beside this repo for analysis) · Method: full read of sapper's README, both
SKILL doctrines, `lib/` orchestrator, watchdog/worker scripts, KB corpus and
tests; mechanisms cross-checked against Obsidra code at HEAD (v2.3.0).

## What sapper-v2 actually is (discounted)

sapper-v2 is **two coexisting architectures**, often conflated in its README:

- **A. Commander-TUI (the champion build):** one LLM "commander" in tmux
  drives TUI worker panes via shell scripts (`docker/commander/worker.sh`,
  `watchdog.sh`), guided by a 426-line standing-orders doctrine
  (`docker/commander/SKILL.md`).
- **B. Headless fact-graph:** `lib/sapper.py` (~4.7k lines) — `dispatch
  reason/explore/verify/auto/bench/command/fleet/sweep`, each step a fresh
  `claude -p` subprocess over a file-based fact graph.

Claims that do **not** survive contact with the repo (do not port the myths):

- "Runner-up burned 4.5B tokens" — sapper's own events file lists the runner-up
  at 1.68B (`docs/events-2026-10-17.md:6`); sapper's 1.03B / rank 1 is sourced.
- "~260K-token saturation → soldier recycled" — no metering, counting, or
  recycling code exists anywhere; budgeting is wall-clock only.
- "Signalman role / performance reviews" — emergent commander behavior, zero
  code (grep-verified absence).
- "Every post-mortem feeds the next legislation" — the loop is **manual**:
  humans review runs, hand-edit SKILL.md/kb entries, rebake the image.
  Nothing in `bench`/`auto`/`sweep` writes KB or doctrine automatically.

The durable, implemented core worth learning from: (i) a zero-strategy
watchdog with hard caps and a deadline failsafe, (ii) a typed file fact-graph
with 3-layer nodes, flocked atomic writes, and push-model recall capped per
turn, (iii) model-tiered role escalation driven by doctrine with explicit
time-boxed rungs, (iv) a record-first flag ledger with resubmission nets,
(v) a small experiential KB with two-stage (brief → full-text) retrieval.

## Mechanism mapping

| sapper mechanism | Obsidra equivalent | Verdict |
|---|---|---|
| Roles: commander → general → soldier (+4-min scout chores) | Planner / workers (tiered models) / triager; bounded `subprobe` tool (`agent/subprobe.go`) | **Partial** — roles match; no scout-style pre-commit difficulty probe, no general-that-hires-squads |
| Escalation ladder with time boxes (scout 4m → msg 10m → w2 new angle 20m → general 25m → park 30–45m) + hard caps (3 instances / 8 panes, ~23 min/challenge budget math) | Tier selection + blindspot cooldown (`agent/planner.go` `blindLastLLM`); task timeouts/wrapup budgets (`agent/wrapup.go`) | **Gap** — no per-intent age-based escalationTable, no per-host concurrency cap/budget ledger |
| Fact graph: typed facts, intent ready iff open + all `from` facts exist, immutable facts, flock+atomic JSON files | Exploration graph in Postgres (`db/exploration.go`): nodes/intents with CAS-owned state transitions, frontier queries | **Covered, stronger** (transactions > files) |
| 3-layer nodes (title 2–10c / one-line description injected everywhere / long `doc` fetched on demand) | Node title/summary/payload split; planner context via compaction cold-graph (`agent/compaction.go`, 40k-edge cap) | **Partial** — layering exists implicitly; no enforced 3-layer contract in node-writing prompts |
| Push recall: top-5 similar prior nodes pre-injected, 6k char/turn hook cap | Compaction rehydration + hunt-memory priors in planner context | **Partial** — similar-intent recall (top-k by similarity) not explicit |
| Experiential KB: 56 JSON playbooks, agent-writable (`kb add`), two-stage retrieval (briefs → `show`), token-overlap search (title×2, tag pre-filter), markdown import | `knowledge/` structured pack (ATT&CK/CWE/WSTG) + `knowledge_lookup` tool (pull); hunt memory (`db/hunt_memory.go`) keyed (host, vuln class, technique) | **Gap** — no agent-writable free-form playbook KB; hunt memory is counters, not techniques+commands |
| Watchdog: relaunch dead panes (≤3), quota key rotation w/ cooldown+hourly cap, deadline `finish_all` failsafe, **deliberately no stall nudging** | Browser-lease supervisor; llmpool breaker ladder + key failover; task wrapup on timeout; manager resume after restart | **Mostly covered** — stall-nudging is planner's blindspot logic; no process-external supervisor (single binary by design) |
| Record-first flag ledger (`recorded→submitted/rejected`, dedupe by value, resubmit nets at close/deadline) | Findings recorded transactionally in Postgres before any report action; HackerOne submit is explicit/MCP-mediated | **Covered** for recording; **partial** for submission retry nets (no queued resubmit) |
| Model tiering by role (smart only commander+generals) | Per-agent/per-tier model routing in llmpool (`llmpool/pool.go`, health/breaker) | **Covered** |
| Verify off by default (score→time→tokens ranking) | Triager always-on evidence gate (`agent/discovery_gate.go` fail-closed) | **Different philosophy** — Obsidra spends tokens on verification by design; sapper's trade is competition-specific, do not port wholesale |
| Commander handover file ≤150 lines rewritten at ~85% context | Compaction cold-graph offload + task resume | **Partial** — no explicit compact "state digest" (allocation/parked/intel tables) injected post-compaction |
| Post-mortem → doctrine | DB-versioned prompts w/ one-shot reseeds (`server/orchestration.go` `reseed*Prompt`); hunt memory + EV priors learn per host/technique | **Partial** — automated priors exist; no automated KB/prompt *proposals* from outcomes |
| Incident-named regression tests, contract stubs, execute-the-hook tests | Pass-numbered guardrail suites (`db/pass*_test.go`, CI pg job) | **Covered** (adopted independently) |
| Untrusted-content fencing in every template | Guard/intercept wire-level policy + prompt fences | **Covered, stronger** (deterministic gates, not textual) |

## Port plan (ranked by hunter value ÷ effort)

### P1 — Agent-writable experiential KB (two-stage retrieval) — IMPLEMENTED 2026-12-12

Implemented as schema v51 `kb_entries` + `kb_search`/`kb_show`/`kb_add` tools
(`db/kb.go`, `agent/kb_tool.go`), wired into planner/worker toolsets like hunt
memory, seeded with six generic technique entries at startup. Title-match
bonus is explicit (sapper's title duplication is a no-op on token sets).
Sapper's highest-leverage transferable asset: short technique playbooks
(title ≤ ~40 chars, one-line description, ~350-char detail, optional shell
commands, tags) written by agents the moment they learn something, retrieved
as briefs first (≤5, title-weighted) and full text on demand.
- Obsidra shape: `kb_entries` table (or reuse hunt-memory rows with a
  free-form `detail`+`commands` payload keyed by technique, not only
  host+class), tools `kb_search` (briefs) / `kb_show` / `kb_add`, token-overlap
  scoring exactly as `lib/kb.py:139-163` (title×2, tag pre-filter, CJK-safe
  tokenization), markdown import path.
- Seed: distill sapper's 56 entries? **Content is competition-CTF/Chinese and
  dated** — port the format and at most the generic technique entries
  (XXE/sqli/ssrf playbooks), revalidated against Obsidra's tool surface.
  The long-tail value is runtime writes, not the seed corpus.
- Effort: ~2–3 days incl. tests. Risk: KB pollution → cap entry length,
  require provenance (task id), dedupe by (normalized title) suggestion.

### P2 — Intent escalation ladder with budgets (doctrine → policy)
Encode sapper's ladder as planner policy, not prose: per-intent age tiers —
>10m no result → tactical nudge/new-angle intent; >25m → model-tier escalation
for the retry; >45m → park as exhausted-with-reason. Plus per-host concurrent
intent cap and a per-task "slot-hour" budget line in planner context
(sapper: ~24 slot-hours ÷ challenges ≈ minutes/challenge math).
- Obsidra shape: extend `agent/worker_tiers.go` + planner round logic;
  surface ages from existing intent timestamps (no schema change expected).
- Effort: ~2 days. Risk: thrash if thresholds ignore legitimately long
  exploits — make tiers advisory to planner LLM with hard caps only on
  concurrency/budget.

### P3 — Formal 3-layer node contract
Require intent/finding/hint nodes to carry title (≤10 chars) + one-line gist;
planner/worker context renders title+gist for all nodes and fetches full
payload only via detail tools (mostly true today via compaction; make it a
prompt-template contract + a validation lint on node creation).
- Effort: ~1 day (prompt templates + creation-path validation).

### P4 — Post-compaction handover digest
After compaction, inject a ≤150-line structured digest (open intents by age,
parked/exhausted with reasons, top hunt-memory priors, budget left) — the
commander-state.md pattern — instead of relying solely on cold-graph reload.
- Effort: ~1 day, inside `agent/compaction.go` rehydration path.

### P5 — Submission retry net (small)
Outbound report submissions (HackerOne MCP submit) get sapper's ledger
discipline: recorded → submitted/rejected states with dedupe by content hash
and a reconcile sweep. Only worth it if/when unattended submission grows.
- Effort: ~1 day. Currently manual/human-gated; defer unless needed.

### P6 — Automated "legislation" (beyond sapper)
Sapper's loop is manual; Obsidra already automates priors (EV/hunt memory).
The transferable upgrade: a periodic job that *proposes* KB entries (P1) and
prompt diffs from hunt-memory clusters, reviewed by a human before applying
(prompt versioning already supports this). Treat as P1 follow-on.

## Explicit non-ports

- **tmux TUI fleet** — Obsidra's in-process goroutine engine (lease CAS,
  outbox, resume) is strictly more reliable than pane scraping; nothing to gain.
- **260K saturation recycle / token auto-budgets** — don't exist in sapper;
  Obsidra's llmrec cost accounting + wrapup budgets already exceed it.
- **Verify-off-by-default** — competition scoring artifact; Obsidra's
  evidence-bound triage is a core correctness property.
- **Arena/platform coupling, Chinese CTF KB content, GLM/DS gateway tiering**
  — sapper-specific wiring; port mechanisms, not content.
- **Emergent roles (signalman)** — by definition unportable; the mechanism
  behind it (commander freedom to spawn specialized panes) maps to P2's
  bounded subprobe/squad patterns if wanted.

## Suggested sequencing

P1 (KB) → P3 (node layers, cheap) → P2 (escalation policy) → P4 (handover
digest) → P6 (legislation proposals on top of P1). P5 only if submission
volume justifies it. Each lands behind the existing systematic-debugging +
fresh-Postgres CI gate discipline.
