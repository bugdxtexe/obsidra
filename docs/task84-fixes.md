# Task 84 open audit errors — root causes, fixes and verification (2026-12-15)

Audit source: live task 84 (Tarnbuckle; terminal timeout at 10:11:52 UTC,
settlement 10:13:05; 10 findings) and its 447 error rows. No live LLM calls
were made for this work. Code commit: `4bd0bd7` (pushed to `origin/main`),
build `1d62155f...`, deployed live and health-checked as version `4bd0bd7`.

## Fixed in code (commit `4bd0bd7`)

| Open error | Root cause | Fix / evidence |
|---|---|---|
| Reviewer made **0 LLM calls** on task 84; 12 legacy `missed-review-*` rows exhausted the 12/day cap | `reviewerHistory` counted every `worker='reviewer'` row, including legacy `missed-review-*` sessions (usually empty task_id); new sessions are `reviewer-<id>` | Filter both task/all-day counts to `session_id LIKE 'reviewer-%'`; `TestReviewerHistoryReadsMeteredCallsForBudget` now inserts 12 legacy rows and asserts they are excluded. Live pre/post query: `new_day=0, legacy_day=12, new_task84=0` — legacy rows no longer consume the new lane's budget. |
| `report_finding` raw `traffic <id>: sql: no rows in result set` (12 failed calls) | Model put note/role text, placeholders (`.json? no such id`, `_placeholder_do_not_use`) or zero-width chars into `traffic_id`; validation only trimmed spaces, then `traffic.ReadEvidence` returned raw `sql.ErrNoRows` | `NormalizeTrafficRefs` rejects whitespace/control/zero-width IDs with exact-ID guidance; `ReadEvidence` maps missing exchange/body to actionable not-found/body-missing errors (never raw SQL). Evidence test asserts no partial finding and no `sql: no rows` leak. |
| Governance false-positive blocks on local `.../remove/RemoveMultiAcPostBody.java` reads (2 rows: work#2 08:31, work#4 09:03) | v3 delete-endpoint regex matched any `/remove/` substring in the whole `tool_input` JSON, including local source paths | v5 anchors the path to an HTTP URL (`http(s)://`, protocol-relative `//`), shell variable (`$BASE`, `${BASE}`) and escaped-JSON boundary; V5 migration updates only the exact built-in v3 rule. Tests cover all URL hits, variable URLs, and local `cat`/`grep`/`ls`/`python` paths. Live: `intercept_default_rules_v5=done`, rule pattern migrated. |
| 12 cloud pads still leased to terminal task 84 for TTL; `/cloud/rtc-token` 500 | Terminal **timeout settlement** never called `releaseMobileLeasesForTask` (only pause/delete paths did) | `Manager` now has an `onTaskTerminal` hook invoked on won guarded terminal transitions (and terminal `SetTaskStatus`); `Server.New` wires it to async lease release. `TestSetTaskStatusGuardedInvokesTerminalHook` covers first-win + no double-call. Manually released all 12 task-84 leases via `/cloud/lease/release`; device-agent `/state/leases.json` is now 0; 3 orphan engine containers removed. |
| 5 `get_worker_trace`: "intent_id does not belong to this task..." | Model passed **fact node 25045** to a tool that only accepts intent IDs; validation was correct but the message hid the actual node kind | `workerTraceIntentError` names the node kind and points facts/findings to `node_detail`/`traffic_get`; `TestWorkerTraceIntentErrorNamesActualNodeKind`. Not a security/data bug. |
| 4 failing `obsidra/skillcheck` tests | Tests still targeted the 402/409-skill pre-prune corpus; `e7599cd` removed 253 per-class playbooks, leaving 166 retained skills | Aligned tests with the retained corpus: `MinSkills=160`; pruned 68 stale routing probes (45 remaining, 45/45 top-3); independent eval rewritten around 15 retained methodology/recon/evidence skills; deepened-contract test covers the 11 retained deep class skills. Full package passes. **Not** restoring the pruned per-class playbooks; that is a separate product decision. |
| Full-run flake: evidence PNG test got `1190x6400` sentinel placeholder | Headless `--screenshot` occasionally captured the blank magenta canvas under parallel-test CPU load; `cropSentinelBottomPNG` returned raw uncropped image when no content row was found, and `RenderEvidencePNG` ignored crop failure | Crop now errors on all-sentinel images instead of returning the placeholder; render retries once on blank/invalid capture; `TestCropSentinelBottomPNGRejectsAllSentinelPlaceholder`. Isolated `-count=10` passed; full package/suite passed. |

## Already fixed / mitigated before this pass

- **Interrupted-tool file loss**: current code (`6b53dd0`) auto-harvests stranded run-dir artifacts (`harvestStrandedRunDirArtifacts`) and the task-timeout wrap-up prompt inspects newest `.tmp/.out/.json` files; task 84 ran on code containing this. The earlier local Tarnbuckle task 2524 that left `opk.tmp` predated it. No additional code change.
- **Device provisioning/ADB errors**: all 17 `adb kill-server timed out`, 42 `mobile_ensure_device`, 6 `android_stealth_browse` error rows occurred before `a4b1e4f` was deployed (~10:20 UTC). Device-agent restarted with `a4b1e4f`; `/health` OK, no adb/error rows in its logs since 10:20.
- **`93ca23c` scope fix**: lab-provided hosts/app intel resolution was already pushed to
  `origin/main`; it is included in the deployed `4bd0bd7` build.

## WAL / disk recovery (operator actions taken)

- Precondition: `/` had **13GB free / 97% used**, traffic index `db=29GB`, `WAL=66GB`; checkpoint deferred because free < WAL.
- Freed: 7 old `/tmp/obsidra-pre-*.dump` backups (~16GB; irreversible temp cleanup), Docker build cache **25.05GB**, unused images **32.08GB**, 3 orphan engine containers → **78GB free**.
- PASSIVE checkpoint then completed: `[traffic] slow wal checkpoint (...): busy=0 log=17108311 checkpointed=17108311`; after the `4bd0bd7` deploy restart, startup logs show `db=31120822272B wal=0B ... free=141GB`, and the WAL file is 0 bytes.
- Current live state: `/` **246GB used / 142GB free / 64%**. Remaining old WAL frames are gone; ordinary checkpointing no longer deferred. No traffic rows or tasks were deleted.

## Unresolved / out of scope

- **`/cloud/rtc-token` 500**: root cause confirmed — device-agent returns `{"ok":false,"error":"official vs CLI is not installed on host; cannot mint WebRTC token"}`. `get_cloud_rtc_token` strictly requires the VSPhone `vs` CLI, which is absent from the `obsidra-device-agent` container/host PATH. Fix requires installing/binding the official CLI in the device-agent image; not a code regex bug. Other device-agent paths (sync/ADB) work via the web-token fallback.
- **Task 85** (`running`, `paused=true`, Coupang Taiwan) was left untouched; deploy guard ignores paused tasks. `active_unpaused=0`, device leases 0, and task state survived the restart.
- Task 84 findings/triage/quarantine decisions are policy, not tool defects; no change.
- Unrelated untracked benchmark files under `bench/` were not included in this commit.

## Verification commands

- `go build ./...` → exit 0.
- `OBSIDRA_PG_DSN=... go test ./... -count=1` → **45 packages ok, 0 failures, EXIT:0** (`/tmp/fulltest-final.log`; includes db, traffic, evidence, agent, server, skillcheck).
- `python3 -m unittest bench/blackboxarena_eval_test.py` → 18 tests OK.
- `cd tools/device-agent && python3 -m unittest test_device_agent.py` → 31 tests OK.
- `OBSIDRA_SKIP_FRONTEND=1 ./build.sh --target linux/amd64` → version `4bd0bd7`, skill audit 0 errors/0 warnings.
- `./scripts/deploy-remote.sh ...` → health 200; running sha256 `1d62155f...` matches local; live `/api/health` version `4bd0bd7`; task 85 still paused; active unpaused 0.
