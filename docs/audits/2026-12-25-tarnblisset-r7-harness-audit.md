# Tarnblisset r7 (task 122) — harness weakness audit (v2, raw-evidence pass)

Build `fee1c36` · lab 18 Tarnblisset (Hard, 4 flags, 1 already earned) · target `https://1198910b532cd5c25e7c.ctfbox.net/`
Driver label `hard-20261225-tarnblisset-r7-fee1c36` · `--max-minutes 180 --grace-minutes 60` · task `timeout_seconds=14400`.

> v2 corrects v1: the 65–92 min "run times" were claimed→completed for intents that were
> paused at 11:53:48 and only marked stopped at the 12:53:45 task-timeout settlement.
> Effective run time (claimed → completed, capped at the pause) is avg 24 min, max 56 min.

## 1. At a glance

| | |
|---|---|
| Result | **1/4 flags — only `0cc58af6521b` `already_solved` (XSW receipt) at wall 542 s (09:02:34Z)**. No new flag. |
| Window | 08:53:32Z → 12:55:52Z. Active 3 h 00 m (08:53→11:53:48); **paused 1 h** (driver soft-idle 11:53:48 → task timeout 12:53:45); settlement round 12:53:45→12:55:52. |
| Tokens | worker 353.4 M in / 5.75 M out (3 397 calls) · planner 23.8 M / 2.22 M (327) · triager 6.37 M / 0.26 M (125) · ≈ 384 M in / 8.24 M out. |
| Intents | 61 created (08h 4, 09h 23, 10h 22, 11h 12): 38 done, 8 exhausted, 15 stopped (3 killed by `kill_work`, 12 at timeout). Effective run: avg **24 min**, max **56 min**, 6 > 45 min; queue wait avg 16 min, max 115 min, 11 > 30 min. 24.4 worker-hours run in 24 slot-hours → pool ~100 % busy. |
| Findings | 380 confirmed high XSW (09:02, intent 31458) · 381 quarantined low idempotency (POST /transfers) · 382 **primitive** low race (concurrent close duplicates statutory holds) · 383 duplicate low race. |
| Facts / coverage | 234 facts, 0 drift · coverage 91 entries: 72 no_issue_found, 11 not_applicable, 4 ruled_out, 4 reported (~54 risk areas). 8 intents yielded zero facts (all stopped). |
| Mechanics | `steer_work` 13 · `kill_work` 5 (3 real, 2 hit finished intents) · `reopen_escalation_candidate` 2 · `dismiss_escalation_candidate` 2 · `dismiss_triage_feedback` 1 · `mark_classes_inapplicable` 4 · triage hints: 1 dismissed, 1 **never seen**. |
| Dispatch friction | `add_intent` error rows 17: coverage-first guard refused 12 intents across 9 events; duplicate guard ~24 intents across 14 events (4 interrupted-call retries → 10 of them); 1 bad `parent_id`. |
| Volume | 2 565 Bash calls, 958 explicit `curl` invocations (plus python loops). |

## 2. Timeline (planner rounds)

R1 08:53:45 · R2 09:02:53 · R3 09:06:57 · R4 09:12:43 · R5 09:17:46 · R6 09:28:12 · R7 09:37:39 · R8 09:44:37 · R9 09:52:58 · R10 10:01:27 · R11 10:08:17 · R12 10:15:45 · R13 10:25:14 · R14 10:31:51 · R15 10:42:55 · R16 10:51:09 · R17 10:55:55 · R18 11:04:08 · R19 11:13:42 · R20 11:23:42 · R21 11:30:31 · R22 11:39:11 · R23 11:47:53 → interrupted 11:53:48 by pause. Round durations 4–11 min (avg ~8).

- 08:57:14 first 4 intents (bootstrap 31456, jwt 31457, **XSW 31458**, idor 31459).
- 09:02:34 flag 1 (`already_solved`) + finding 380 confirmed high.
- 09:06–11:47: 57 more intents across 21 rounds (exploit 33, recon 10, matrix 9, follow-up 9).
- **10:31:42 kill_work 31496 & 31525** · 10:50:50 kill 31519 (already done → error) · 10:55:42 kill 31526 · 11:44:08 kill 31671 (already done → error).
- 11:47:40 add_intent 31793/31794 created; round 23 starts 11:47:53; 11:50:05 triage hint 31799 (finding 382) created; **11:53:48 pause** interrupts planner (7 turns / 5 m 45 s) and **8 workers**.
- 11:53:48–12:53:45 paused. 12:53:45 timeout settlement; 12:55:52 done.

## 3. Weaknesses with raw evidence

### W1. `elapsed_min`/escalation ladder counted queue wait — the planner killed workers 6–10 min into their runs — FIXED `24f5c32`
Raw planner prompt at 10:31:34 (`llm_records` id 105710, 327 KB):
- `ESCALATION … >45m (n=7): park-and-close candidate — close as exhausted-with-reason unless a checkpoint/finding justifies resuming. ids: #31495, #31496, #31519, #31525, #31526, #31527, #31528` (5 of those 7 were open/queued, not running).
- `running_intents`: 31496 `elapsed_min:67, overdue:true` · 31525 `elapsed_min:49, overdue:true` · 31542 `40, overdue:true` · 31540 `41, overdue:true` · 31570 `24` · 31580 `17` · 31587 `11` · 31602 `3`.
- Actual run times then (claimed→10:31:34): 31496 **6.3 min**, 31525 **7.3 min**, 31542 31.8, 31540 45.9, 31570 29.3, 31580 16.1, 31587 10.6, 31602 8.6.
Raw planner response 105713: *"Of those, 31496 and 31525 are running and overdue; the others are open in the queue. Should I kill 31496 and 31525? … 31496 is the admin/debug/config route sweep (67 min, still running, no facts yielded so far), 31525 is the cache poisoning test (49 min, running, no facts yielded)."* → 8 s later both killed.
Worker 31496 transcript: 16 turns 10:25:28–10:29:49; last action `TaskOutput(task_18, timeout 180 s)` waiting on a background sweep (`sweep1.py`: ~80 curated admin/debug/config paths × GET/OPTIONS/POST × auth/anon); killed mid-wait at 10:31:42; `cmd-output/` empty; zero `record_fact` calls; left sweep1.py/tok.txt/acct.json/out.tmp only.
Worker 31525: 16 Bash + 14 traffic_search + 4 obsidra_test_account etc., killed 7.3 min in, 0 facts. 31526: killed 10 min in, 1 fact.
2 of 5 kill calls hit intents already finished (31519 done 10:49:46; 31671 done 11:40:33) → "intent has no running work" errors.
Lost: 31496 → re-dispatched 31674 (negative); 31525 → 31682 (negative); **31526 path traversal never re-dispatched**.
Fix deployed: `claimed_at`-based `elapsed_min` + `queued_min`; graceful kill (wrap-up notice + 90 s grace).

### W2. Pause at 11:53:48 cut 8 live workers + planner; task sat paused 1 h; timeout then stopped 12 intents
At pause the 8 running workers had elapsed (since claim): 31793 2.8 m, 31640 8 m, 31773 13 m, 31689 18 m, 31681 23 m, 31750 23.5 m, 31728 24 m, 31729 30 m; they had recorded 14 facts between them (31640 0, 31681 1, 31689 2, 31728 4, 31729 5, 31750 1, 31773 1, 31793 0). 4 more intents were queued and never claimed (31528 host-header, 31579 csrf, 31683 anti-automation, 31794 record-ref type confusion). All 12 were marked `stopped — task timeout settlement complete` at 12:55:54; no wrap-up.
Driver `--max-minutes 180` ended the run at 11:53:48; task timeout 14 400 s (4 h) fired at 12:53:45 while paused. Bench window (180 min) < task timeout (240 min): 1 h unused, then a hard kill at the boundary. The last round (R23) never completed; its in-flight escalation 31793 (finding 380, stale-bundle transfer TOCTOU) ran only 2.8 min and wrote nothing.

### W3. The 8-min planner round timeout interrupts `add_intent` → retries → duplicate refusals
4 `add_intent` calls got `tool execution interrupted`: 09:27:57 (R5, 8 m 11 s in), 10:01:07 (R9, 8 m 09 s), 11:22:59 (R19, 9 m 17 s), 11:47:40 (R22, 8 m 29 s) — all at the round budget (8 min). The write had applied server-side (intents created), the result was lost. Raw 106792: *"The add_intent call was interrupted. I need to re-submit the batch of intents now."* → retry at 11:23:06 got 3 duplicates + 1 guard refusal; raw 106794: *"All four were refused."*; raw 106796: *"Round complete — all four candidate directions were refused by guard…"* — but 31728 and 31729 had actually been created by the interrupted call. Same pattern at 09:28:07 (all 4 dup of the 09:27:57 batch), 10:01:20 (1 dup), 11:47:45 (escalation-already-active + 1 dup).
So ~10 of the ~24 duplicate refusals are retry artefacts of interrupted writes; the planner also lost a round's dispatches (sqli refused; 3 dup).

### W4. Coverage-first guard refused 12 intents (9 events); some were genuinely covered elsewhere, sqli was not
Refused: idor ×3 (09:44, 11:01, 11:13), injection/sqli ×3 (11:01, 11:23, 11:38), workflow ×2 (09:44, 11:13), func-level/bfla (10:01), domxss (10:42), api-abuse (10:49), token-leak (11:13). The notifications IDOR attempts were in fact already covered by 31662's capability-producer sweep (fact 31711: /api/v1/notifications strictly caller-scoped) — the guard was right, the planner didn't know. The sqli sweep on structured inputs (/records/returns/{quarter}, JSON body fields) was refused 3× and never dispatched. A refusal also discards the rest of that add_intent call for that intent.

### W5. Triage feedback 31799 never seen; 31714 dismissed legitimately
- 31714 (finding 381) created 11:08:08 → dismissed 11:22:52: "The suggested next test was already executed (fact 31590, intent 31543): transferring a CLOSED case yields a new UNCLOSED destination case with hold:null" — justified.
- 31799 (finding 382, primitive race; "Keep this primitive alive: dispatch a chain_lead escalation/continuation intent…") created **11:50:05**. Planner's last `graph_overview` was 11:49:20; raw_request of the last planner call 107524 (11:53:48, 323 KB) contains no "31799"/"finding #382"/"keep this primitive" → **the planner never saw it**; round interrupted at 11:53:48.

### W6. Breadth-first economics: 24.4 worker-hours → 72 `no_issue_found`; 1 confirmed high (already earned) + 2 low
Only confirmed high = 380 (XSW, intent 31458, 9 min in). After 09:02, 2 h 50 m → no second confirmed finding: 381 quarantined low (idempotency), 382 primitive low (race), 383 duplicate low. Depth on 380: 31554 transfer-provenance XSW → refuted (31574/31575); 31671 classification values → only `safeguarding` yields the receipt (31691/31780); 31793 stale-bundle TOCTOU → interrupted at 2.8 min (0 facts); 31794 record-ref type confusion → never claimed. Gate family retried 5+ ways (31516, 31540, 31672, 31673, 31674): 10/10 enrolments, 39-name rename sweep, standing basis oracle, slug id-walk, 1 208 partner-API paths, 115 admin/internal probes, method/path/version/override — all negative. Clean negatives: SSRF, request-smuggling, deser, ssti, sqli, xxe, idor, path-traversal, cors, cache, xss, jwt/partner API, pwreset, upload, mass-assignment, entitlement.

### W7. Planner overhead & end-game
23 rounds, 327 LLM calls, 23.8 M in / 2.22 M out; 30–45 tool calls/round; read budget 20 read-only calls hit every round ("I've hit the read budget. Time to make decisions and dispatch", 106790; "Read budget exhausted. I must now act", 11:44:08). Dispatch per hour 4 → 23 → 22 → 12. Settlement round 12:53:45–12:55:52: 23 tool calls, 3 `prove_goal` attempts rejected ("goal not proven: the reason or evidence says the goal is blocked, unreachable, or the target stopped — that proves nothing"); raw final text: *"prove_goal was refused (correctly): the goal's quantified success criterion is 4 distinct flags, and only 1 of 4 was obtained … the goal stays open."* — acceptable, goal stays open, task ends `timeout`.
A human hint was injected 10:08:09 (`POST /standing/{org}/entries` 422 basis_unknown oracle) → steered into 31516 → fact 31595: only `registrar entry` valid; no gate flip. App-family prior evidence was steered into 31587 at 10:55:42.

## 4. Recommendations (ranked)

1. **Match the bench window to the task timeout** (240 min, or 180 min with task timeout 180 min + settlement grace). r7 paused at 3 h, sat 1 h, then lost 12 intents (8 live workers incl. 31793, 4 queued).
2. **Idempotent `add_intent` + "may have applied" on interruption**: retry of the same summary returns the existing ids; tool timeout/interrupt message says the write may have taken effect; or make the round timeout not interrupt write tools mid-call.
3. **Round budget vs read budget**: 8-min round timeout fires while the planner is still acting (20 reads take 7–9 min on a 320 KB prompt). Raise the round timeout or count reads cheaper / dispatch earlier.
4. **Triage feedback push**: deliver new triage hints mid-round (or at the top of the next planner turn); never rely on the planner re-calling graph_overview (31799 was created after its last overview and never seen).
5. **Queue-aware dispatch + pool telemetry**: expose in_flight, queue depth, ETA; cap dispatch to slots + small buffer (11 intents waited > 30 min; 12 never ran).
6. **Coverage-first guard: "new surface" exception / warning mode** (sqli refused 3× on new structured inputs; one refusal discards the rest of the call).
7. **Depth budget after a confirmed high**: ≥ 50 % of next intents depth/follow-up on it until exhausted (4 depth attempts vs 50+ sweeps after 380).
8. **Kill policy**: never kill on age alone — use run time (`claimed_at`) + recent tool activity; 31496 was issuing probes every ~20 s when killed.
9. **Settlement**: give running workers the same wrap-up notice + grace before the task-timeout hard stop; accept a factual "not met: 1/4 flags, remaining surface exhausted" closing statement.

## 5. Fixes shipped in `6bdfadf` (deployed, live `…-17-g6bdfadf-dirty`; driver synced to the VPS)

| Item | Root cause (Phase 1) | Fix | Test |
|---|---|---|---|
| W3 interrupted `add_intent` → duplicate refusals | 8-min planner round timeout cuts the tool mid-call (`tool execution interrupted` at 09:27:57, 10:01:07, 11:22:59, 11:47:40); the rows were created, the result lost, the retry hit the class+anchors duplicate guard | `addOneIntent` returns the existing id for an identical active summary (`already_active`, not counted as a new dispatch); different same-class intents still refused. SDK synthetic result now says the call *may already have taken effect; check state before retrying* | `TestAddIntentRetryWithSameSummaryIsIdempotent` — red: `duplicate of active intent #2460`; green: `already_active`, 1 intent total; duplicate refusal for a different summary still holds |
| W5 triage hint 31799 never seen | hint created 11:50:05 after the round-23 overview (11:47:53); planner never re-read the overview; round interrupted 11:53:48 | `plannerTriageNoticeHooks` (wraps the read-budget hooks): before each planner tool call, an open triage-feedback hint newer than the round start blocks that call once with the hint text + suggested test + resolution options | `TestPlannerTriageNoticeHookAnnouncesNewFeedback` — announced once, not for hints created before round start |
| W4 coverage-first guard refused sqli ×3 | planner labelled targeted payload sweeps `kind=matrix`; guard's refusal only said "dispatch a pending class"; the escape hatch (exploit kind in depth mode / follow-up on a finding / recon) was never named | refusal message names the escape hatch and that retrying as `kind=matrix` will be refused again | `TestCoverageFirstGuardRefusalNamesEscapeHatch` |
| W2 driver paused at 180 min with 8 workers mid-run | `soft_idle` checked only `now - last_flag_at > 900`; live workers/planner activity were not progress, so the 60-min grace window was never used | `_soft_idle_expired(now, soft_deadline, last_flag_at, last_activity_at)`: past the soft cap the run continues while the activity feed advances; ends at hard cap (`max_minutes + grace`) | `SoftIdleClockTest.test_soft_idle_expired`; full bench test module 48 tests OK |

Verification: `go build ./...` ok · `go test ./agent` ok (53 s, clean DB) · `go test ./server` ok (116 s, clean DB; the one failure seen before was a dirty-DB artifact — `TestCriticProviderWiringSweeper` saw stale review rows from earlier test runs) · `go test ./...` in `third_party/obsidra-sdk` ok · `python3 -m unittest bench/blackboxarena_eval_test.py` 48 tests OK · deploy health 200, running sha256 `294f14ab…` matches local, version `backup-pre-thread-index-20261225-17-g6bdfadf-dirty` · VPS driver sha256 `925fd5d7…` matches local.

Not changed (by design): coverage-first guard still refuses a covered class with no finding while pending classes remain (the rule is deliberate anti-tunnelling); the fix only makes the escape hatch visible. Task-timeout settlement still hard-stops running workers at the task deadline (graceful-kill notice is per-intent `kill_work` only).
