# ARTEX vs Obsidra — diff and steal plan

Source: `https://github.com/BaaRai/ARTEX` (depth-1 clone, inspected 2026-12-13).
Both AGPL-3.0 (code porting compatible; keep notices). ARTEX web 2.2.0, Obsidra 2.3.0.
Method: file-level tree diff + mechanism-level code reads on both sides. Verdicts cite code, not READMEs.

## Where Obsidra is equal or ahead (do not regress)

- **Scheduler**: Obsidra outbox+claims+retained-fired dedup (`server/scheduler_outbox.go`) vs ARTEX watermark-only lossy (`server/scheduler.go:143-179` touches watermark before/regardless of fire success — crash loses events). One ARTEX sub-point is better: timeout triggers use a fired-set, not a watermark (`scheduler.go:217-220`); Obsidra's `last_timeout_id` watermark can skip a late-timing-out older task. Steal that one detail.
- **Compaction**: Obsidra pages edges (tuple cursor) + chunks compression with caps; ARTEX loads `Nodes/Edges(1<<30)` in one shot (`agent/compaction.go:340-345`) — can stall/OOM on huge graphs.
- **Discovery gate**: Obsidra requires traffic/tool-output refs + exact-host match; ARTEX self-attested counts.
- **Triager**: Obsidra has a separated triager agent (generator≠grader, reporter trigger held off); ARTEX grading is advisory inside the finder session (`agent/triage.go:20-26`).
- **Subprobes**: Obsidra-only bounded sub-chores (caps, tiers, tool allowlist); ARTEX has none (`spawn_task` only).
- **Chain rungs / gist contract / handover digest / escalation-by-age**: Obsidra-only mechanisms (`agent/chain_checkpoint.go`, `agent/handover_digest.go`, gist ≤280 enforcement).
- **Capability loop**: equal core semantics; Obsidra adds planner wake + reopen-on-new-capability + auto-mint + Primitive×Consumer synthesis.
- **Fingerprint**: Obsidra adds method axis + cross-key compatibility bridging over ARTEX's single hash.
- **Cost accounting**: Obsidra-only pricing stack (rate table, cache-aware costing, reprice backfill) and pool preference steering/vision; ARTEX has no pricing at all. ARTEX-only: `context_telemetry.go`.
- **Bench**: Obsidra First-Loss Funnel + loopback bench compose built from repository sources (`Dockerfile.bench`, `cmd/benchtarget`, `docker-compose.bench.yml`, with a private PostgreSQL service and a runnable seeded-vulnerability target); ARTEX's `docker-compose.bench.yml` references a missing `Dockerfile.bench` and uses `network_mode: host`.
- **Install/update**: Obsidra refuses update without `pg_dump` backup and verifies installer checksum; ARTEX `update.sh` has no backup/rollback.
- **Docker socket**: Obsidra digest-pinned filtered socket-proxy (EXEC/volumes/networks off) vs ARTEX raw socket in a hardened runner (full API behind bearer token).
- **Honeypot detection**: Obsidra-only scorer (`honeydetect/`); ARTEX explicitly refuses automatic detection in docs.
- **Report gate/packets**: Obsidra ahead (`report/gate.go`, raw packet rebuild). ARTEX-only piece: `quality.go` evidence-staleness rollup.

## Where ARTEX is better (steal candidates, ranked)

### P0 — small, high value, do first — **done** (Wave 1; see Execution status)

| # | Steal | ARTEX source | Adaptation |
|---|---|---|---|
| 1 | `PYTHONPYCACHEPREFIX` redirect + `PYTHONDONTWRITEBYTECODE` in SDK sandbox env (closes planted-`.pyc` class; Obsidra currently still reads forged bytecode) | `sandbox/docker.go:1331`, K8s/MCP equivalents | Add to `third_party/obsidra-sdk/tool/sandbox.go` env block; precompile prefix not needed (writable tmp prefix per sandbox) |
| 2 | Git vector guards extension: Obsidra neutralizes hooksPath/fsmonitor/credential.helper but misses `filter.*` (smudge/clean checkout-exec), `core.pager`, `include.path`, `protocol.ext.allow`, `diff.external`, `merge.*.driver` | gap analysis vs ARTEX (ARTEX has none — Obsidra extends its own lead) | Extend env-config neutralization in SDK sandbox; add tests |
| 3 | `managementnet` deny forms (CGNAT 100.64/10, Tailscale fd7a:115c::/48, NAT64/6to4-embedded, metadata unwrapping) into `netguard` never-allow defaults | `internal/managementnet/` | Pure functions; fold into `netguard`/`requestpolicy` deny defaults. Obsidra currently has zero CGNAT handling in server/agent/traffic |
| 4 | `hardening/` intercept rule pack (ask-before-download/install/`curl\|sh`, deny reads of keys/environ/DSN; priorities below built-in hard denies) + `third-party-code-review` skill + regex regression test | `hardening/intercept-rules.sql`, `rulecheck_test.go` | Copy SQL+skill+test, rename env vars/paths (`OBSIDRA_PG_DSN`). Risk: install friction — ship as opt-in seed |
| 5 | `llmpolicy/` session-affinity resolver (per-endpoint cache/session headers: TokenHub, OpenRouter, Fireworks, OpenCode `x-opencode-session`, Ark, Huawei; validated custom headers) | `llmpolicy/` (137 lines, no deps) | Replace/augment single manual `SessionHeaderKey`; wire into pool transport. Auto defaults conservative |
| 6 | Confined skill loader (refuse symlinks escaping skill root; stage verified files) | `server/pathconfine.go:222` | Obsidra calls `skill.LoadDir` directly — symlinked skill can point anywhere panel reads |

### P1 — medium (days each) — **done** (Waves 1–2; see Execution status)

| # | Steal | Notes |
|---|---|---|
| 7 | **Egress noise governor** (`egress/` pkg): per-host token bucket + jitter + concurrency caps, GET coalescing/cache, Retry-After backoff, UA override; bot-checkpoint detection that steers agents to browser tooling instead of retrying raw HTTP | Wired into webfetch/http-tools/enrich/proxy with pace marker. Obsidra deleted its dead `egress/checkpoint.go` copy in pass 1 — steal ARTEX's *wired* version. Latency/cache-staleness bounded (GET-only) |
| 8 | **Ghidra sidecar** (`ghidra/` client + `ghidra_*` agent tools incl. deterministic sink-ranked `attack_surface` + skill + digest-pinned compose sidecar, internal-net only) | Mechanical import. amd64-only image caveat (arm64 = emulation) |
| 9 | **bbot recon** (hashed-lock venv in image at build; `ingest_bbot` tool with `scope_distance==0` promotion rule + hostile-output tests; `bbot-recon` skill) | Complements Obsidra's passive-only `recon/`; needs Obsidra asset-insert equivalents |
| 10 | **Browser extension continuous capture** (`chrome.debugger` Network-domain capture of operator-driven logged-in sessions → ingest endpoint) | Port capture core onto Obsidra's existing import endpoint/token handling; keep Network-only |
| 11 | **Chatbridge `SafeText`** (outbound sanitizer: drops code fences, masks secrets/credential shapes) into `notify/` | Full chatbridge (Telegram inbound operator console: allowlists, pause/resume/approve buttons) is P2/L — remote-control surface, allowlist discipline is the whole security model |
| 12 | **Auth hardening bits** (not the model): dummy-bcrypt for unknown users (timing enum), trusted-proxy-aware `clientIP` limiter, change-password limiter, require `exp` in JWT validation, setup token to stderr only (never persisted log sink), remove loopback setup bypass behind proxies | Obsidra keeps HttpOnly cookie + SSE tickets (ahead); steal only these mechanics |
| 13 | **Random `unclaim_token` settlement fencing** (`db/exploration.go:1372-1443`) | Obsidra owner-name CAS is re-winnable by same-named loop post-reclaim; token cannot |
| 14 | **Timeout fired-set** (see scheduler note above) | Small scheduler change, closes late-timeout skip |
| 15 | **Per-proof verbatim provenance** in goalproof (`agent/tools.go:1681-1754`): evidence line must appear verbatim in tool result; bound-traffic host must match; `target_response` never proves | Upgrade Obsidra's class/coverage-focused gate with ARTEX's containment checks |
| 16 | **Dreamer background reflection** (`agent/dreamer.go` + lease-fenced `ClaimDreamerPass`) | LLM reflection pass over closed tasks; Obsidra lessons are deterministic-only. Steal design, gate adoption via RSI contract (#17) |
| 17 | **RSI Loop-C governance contract** (benchmark-adopted, never live-task-adopted; owner approval per adoption; immutable surfaces list) | Policy doc only (RSI.md). Obsidra legislation currently applies on agent choice — adopt the benchmark gate for legislation *automation* |
| 18 | **Decomposer contract strictness (partial)**: log contract violations at error level even when falling back | Keep Obsidra fallback availability; steal the loud failure signal |

### P2 — strategic (week+, only if pursued) — **in progress / deferred** (see Execution status)

| # | Steal | Notes |
|---|---|---|
| 19 | **Container-per-task sandbox + CaptureChain egress proxy** (`sandbox/` 65 files + runner service + worker/proxy images + helm admission policies) | The one item that changes Obsidra's trust boundary: real netns + DNS-pinned egress + per-task proxy chained to recording MITM. ARTEX fixed ArtexPot *consequences*, not vectors — but its consequence boundary is real; Obsidra's uid-only sandbox is bypassable by any bash child dialing host loopback. Cost: runner service, image upkeep, Docker-Desktop pain (ARTEX's desktop overlay exists for this) |
| 20 | **Chatbridge full** (Telegram operator console) | Behind #11 SafeText; highest remote-exposure care |
| 21 | **K8s backend + helm** | Only behind #19; admission-policy chart assumes kube sandbox |

## Execution status

Recorded 2026-12-13; hashes verified via `git log --oneline` (HEAD `819016c`).

**P0 — all done** (#1–#6). **P1 — done** (#7–#18; #11, #12, #17 landed in Wave 1, the rest in Wave 2).
**P2 — in progress / deferred** (see below).

### Wave 1 — `cd6a144..4e71bfb` (9 commits)

- `cd6a144` feat(sdk): PYTHONPYCACHEPREFIX redirect + git pager/ext guards (ARTEX P0) — #1, #2
- `10f0e0f` feat(netguard): managementnet deny forms CGNAT/Tailscale/NAT64/6to4 (ARTEX P0) — #3
- `f7bd8c3` feat(hardening): intercept rule pack + third-party-code-review skill (ARTEX P0) — #4
- `accd7f8` feat(llm): llmpolicy session-affinity resolver + schema v53 (ARTEX P0) — #5 (Vyas model excluded from pool: 67–86% error)
- `1082125` feat(server): auth hardening bits + llmpolicy wiring — #12 (+ #5 wiring)
- `6c67a8d` feat(server): confined skill loader (symlink-escape refusal, ARTEX P0) — #6
- `19947e8` feat(notify): outbound SafeText sanitization (secrets masked, chat code dropped) — #11
- `164f230` docs: RSI lessons governance + Loop-C benchmark adoption contract — #17
- `4e71bfb` fix(skills): mosaic description under clip limit + electron artefacts allowlisted (follow-up fix)

### Wave 2 — `39e1314..819016c` (8 commits)

- `39e1314` feat(egress): noise governor + bot-checkpoint + traffic pace marker (ARTEX P1) — #7
- `66bedf8` feat(ghidra): sidecar client + agent tools + skill + compose overlay (ARTEX P1) — #8
- `81b870b` feat(recon): bbot venv in image + confined ingest_bbot tool (ARTEX P1) — #9
- `dc8a74e` feat(db): random unclaim_token settlement fencing (ARTEX P1) — #13
- `0ce6c1f` feat(scheduler): timeout fired-set hybrid + egress wiring in customtool/enrich — #14 (+ #7 wiring)
- `87ea5bc` feat(agent): goalproof verbatim provenance + decomposer loud fallback logging — #15, #18
- `0ef9209` feat(dreamer): lease-fenced reflection pass + schema v54/v55 (ARTEX P1) — #16
- `819016c` feat(extension): continuous debugger capture mode onto traffic import (ARTEX P1) — #10

### P2 — in progress / deferred

- #19 sandbox docker core — in progress (lane dispatched).
- #20 chatbridge full — in progress (lane dispatched; #11 SafeText already done).
- #21 helm/K8s — **deferred**: the kube backend was not ported in this pass and the chart assumes a kube sandbox backend; revisit only together with a kube backend port.

### Execution finding

- DB `api_key` sealing (`enc:v1`): stored keys are sealed, so raw-SQL inspection shows ciphertext and is misleading — verify keys via the app/decrypt path, not raw SQL.

## Already ported (do not re-port)

- **RSI lessons system**: Obsidra `db/lessons.go` (574 lines) ≈ ARTEX (576) incl. `OBSIDRA_RSI_LESSONS` env, nonce-framed injection, skill-gaps endpoint. Only RSI.md/docs unported (#17 is the doc/contract part).
- **`docker-compose.desktop.yml`**: already present, near-identical (Docker Desktop named-volume overlay).
- **Report gate + raw packets**: Obsidra ahead.

## Do-not-steal list (insecure ARTEX patterns Obsidra already fixed)

1. **Bearer token in `localStorage`** (ARTEX web) — XSS = session theft. Keep HttpOnly cookie + memory-only UI token.
2. **Legacy no-`jti` tokens that logout cannot revoke** (bounded only by process start + TTL).
3. **Global shared password-version** (one rotation signs out everyone).
4. **`ARTEX_SANDBOX=off` degraded mode** — silent loss of container/netns/egress; keep Obsidra fail-closed direction.
5. **Raw docker socket in runner** instead of filtered socket-proxy (reopens IN-4 class).
6. **`network_mode: host` bench compose** + references to nonexistent files.
7. **Update without backup** (no pg_dump/rollback in ARTEX `update.sh`).
8. **Panel-writable skills bind mount** with root panel (skill-tree poisoning path; keep Obsidra hardened ownership).
9. **“Payload executes but contained” as a substitute for vector guards** — only import the regression test (`artexpot_regression_test.go`), not the tolerance, unless/until #19 lands.
10. **CORS loopback-self exception** (any localhost port = same-origin).

## Security posture summary (ArtexPot classes, current code)

| Class | ARTEX | Obsidra |
|---|---|---|
| git-config checkout exec | No sanitization; contained by worker | Partial env neutralization (misses `filter.*` etc. → #2) |
| pickle/deserialization | No guard; contained | No guard; uid-only boundary |
| pyc/PYTHONPATH | **Hardened** (PYCACHEPREFIX) → #1 | Partial (no prefix redirect) |
| Target-code execution gate | None; egress blunts value | None |
| Root panel | Root panel; worker uid 10001 | Root panel; per-task uids, fail-closed |
| Docker socket | Raw socket in runner only | **Filtered proxy (ahead)** |

Neither side has a target-artifact execution gate or cross-worker trap breaker. ARTEX's regression test asserts payloads *must* execute inside containment (`UID=10001`, `IMDS_BLOCKED`, `TASKB_BLOCKED`) — import the test shape when #19 lands.
