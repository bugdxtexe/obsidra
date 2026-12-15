# Review of session commits — 2026-12-16

Requested review: **all commits from this session** plus the then-uncommitted
Biaz P1 batch 2 working tree. Scope reviewed: `c38e709..c7a87e7` (49 commits,
2026-12-14 23:06 → 2026-12-16 01:11) and the working-tree diff/new files on top
of `c7a87e7`.

Method: four independent read-only reviewers split the history by time slice,
plus the lead reviewing the batch-2 diff:

- early: `c38e709..4a0e61f` (loop/triage/LLM failover, browser, bench, skills,
  dreamer, memory/working-controls, cold-review roles, second-account replay,
  first triage gate);
- mid: `2a2b49e..0207ac1` (triage gate, retro, deploy ops, cold-review token
  fix, auto-LLM lane audit, upload, reviewer merge, task-83 worker fixes);
- late: `a4b1e4f`, `93ca23c`, `4bd0bd7`, `81f5443` (device-agent, bench scope,
  task-84 root-cause fixes, second-pass fixes/RTC fallback);
- Biaz: `40b3798`, `c7a87e7`, and the batch-2 working tree (`mobile_reverse`,
  companion/UiRunner, reconciliation, guard sealing, schema v60, wiring).

Findings are labelled **fixed in this pass** or **residual** below. The review
was evidence-based (diffs + current HEAD code); the lead verified and extended
the fixes where needed. Full Go + Python suites were rerun after all fixes.

## Fixed in this pass

### Critical/high

1. **Cold-review gate failed open on completed/unparseable role replies**
   (`ff55879`, `47deb7f`; `server/cold_review.go`). A malformed validator/owner
   reply left the role nil; `coldReviewVetoMessage` returned `""` when either
   role was nil, erasing the other role's reject. Fixed: parse failure after the
   retry is a persisted `invalid_response` non-accept row; any available
   non-accept verdict (validator, owner, or clean replay `not_reproduced`)
   vetoes regardless of a missing sibling; only genuine provider/transport
   outages fail open. Both cold prompts now frame the packet as untrusted data
   and wrap it in `<<<UNTRUSTED_FINDING_PACKET>>>` markers. Tests cover
   malformed+reject, transport-error+reject, and accept paths.
2. **Cold-review cache keyed only on `evidence_version`**
   (`ff55879`; `server/cold_review.go`). Report edits and artifact/second-account
   receipts do not bump `evidence_version`, so a cached veto could permanently
   block remediation. Fixed: every role row stores `packet_hash` covering
   report/evidence/summary/description/impact/status, `evidence_version`,
   verification state, finding receipts and the validator/owner/sibling
   packets; cache reuse requires every role's hash to match current content;
   legacy rows without the hash rerun. Tests cover report edit and receipt
   invalidation. Docs `docs/cold-readers.md` updated.
3. **Upload import was an authenticated SSRF / data-dir read**
   (`262eb18`; `server/chatupload.go`). `downloadAttachmentFromURL` used a bare
   HTTP client (no private/metadata blocking, default redirects) and
   `copyAttachmentFromPath` allowed any `dataDir` path with lexical containment
   only (symlink escape, `.keys/jwt.key`, transcripts, protected evidence).
   Fixed: URL fetch runs `netguard.CheckURL` + validating dialer, re-validates
   every redirect hop (max 5), disables env proxy bypass and caps time/size;
   path import is restricted to `<dataDir>/imports` resolved through
   `EvalSymlinks` + real-path containment + regular-file Lstat. Tests cover
   loopback/metadata/private/redirect rejection, `.keys`, and symlink escapes.
4. **Guard sealing was attribution-only; stale cache/tamper could fail open,
   restart bumped the revision, and snapshot builds were hybrid**
   (`guard/guard.go`, `intercept/policy_build.go`, `db/db.go`).
   - Guard now evaluates the validated snapshot's own rules via
     `Interceptor.MatchPolicy` and the snapshot judge via `JudgePolicy`, not
     the live interceptor cache (`TestGuardEvaluatesSealedRulesNotStaleCache`).
   - Snapshot reads run in the sealing transaction at `REPEATABLE READ`, so a
     concurrent edit cannot seal a hybrid rules/tools/judge policy.
   - Removed the unconditional startup revision bump (now only seed steps that
     actually run bump); task-triggered conversations inherit the policy loader
     through `chatGuard` when `runctx.TaskID > 0`.
   - Residual: a direct DB tamper of policy rows followed by any legitimate
     revision bump before the task's next ensure can still be accepted as a
     `live_update` (only the revision counter, not the expected content digest,
     is recorded). Biaz's shared-DB trust model has the same gap; sealing the
     expected digest atomically with each mutation or restricting DB writers is
     the follow-up.
5. **Device-agent `_restart_adb` was a no-op without procfs**
   (`a4b1e4f`; `tools/device-agent/device_agent.py`). On macOS/non-procfs,
   `_kill_adb_processes` returned early and `_adb_listening_all_interfaces`
   treated unknown state as healthy, so neither kill nor `start-server` ran.
   Fixed: explicit listener-state classification
   (`wildcard|loopback|none|unknown`), forced best-effort `kill-server` +
   `start-server` + `_adb_responding` verification when procfs is unavailable;
   `/health` probes/restart are bounded under callers' 6s timeout and expose
   `degraded`/`adb_ok`/`adb_recovery` instead of hiding a failed recovery.
   Tests cover unreadable procfs, forced restart, verify failure and degraded
   health.

### Medium

6. **Reviewer citations rejected finding IDs that the prompt allowed**
   (`e9ebf9c`; `server/reviewer.go`). Both node and standalone finding IDs are
   now registered as citable and documented; tests assert a finding-ID action
   is accepted. Docs `docs/auto-llm-lane-audit.md` updated.
7. **Reviewer manual/auto runs could double-spend and ignore pause/cadence**
   (`e9ebf9c`; `server/reviewer.go`). Automatic and manual runs share a
   per-server run pool; auto re-checks due/cadence/budget/pause/active/engine
   after acquiring the slot before resolving a provider; manual busy/cancel
   returns 503. Tests cover manual+queued auto (one provider call) and
   paused/queued auto (no spend).
8. **Working-control evidence gate accepted arbitrary existing IDs; recall was
   cross-program and unescaped** (`437c209`; `db/working_controls.go`,
   `agent/tools_controls.go`). Verification now requires a task-scoped context,
   restricts row kinds to evidence-bearing types, scopes rows to the task,
   validates host/method/path against the recipe, rejects wildcard/invalid
   hosts, escapes LIKE metacharacters and checks recall hosts against task
   scope. Tests added for cross-task, content mismatch, host boundaries and
   recall scope.
9. **Prompt upgrade could overwrite operator-customized worker/main prompts**
   (`0bf2163`; `server/orchestration.go`). Upgrades now require the old seeded
   marker phrases, absence of new markers, and a system/legacy prompt version;
   operator-edited prompts are preserved. Test added.
10. **WAL checkpoint could outlive Close and race the clean-shutdown marker**
    (`0207ac1`; `traffic/traffic.go`). The checkpoint loop uses a lifecycle
    context cancelled by `Close`; `Close` waits on `checkpointWG` before
    closing SQLite and writing the clean marker.
11. **`retro-export.sh` joined activity by task ID as exploration ID and reused
    stale `/tmp/retro-bin`** (`ad3bf42`/`c203f3b`; `scripts/retro-export.sh`).
    Activity now joins `tasks.exploration_id`; the retro binary is rebuilt by
    default (`RETRO_SKIP_BUILD=1` opt-out).
12. **Hint alias notify lost the hint text** (`81f5443`; `agent/tools.go`).
    `addOneHint` returns the normalized gist and `addHint` notifies with it;
    tests assert `notifyHint` receives the alias/folded gist.
13. **Untrusted error exemption + untrusted tool set gaps** (`81f5443`;
    `agent/output_budget.go`, `agent/untrusted_output.go`). Only reviewed
    platform-only error tools (`traffic_get`, `traffic_blob`, `js_read`,
    `js_search`) may bypass fencing; other untrusted tools (including
    `web_search`/`WebFetch`) have error text fenced/scanned. Added `traffic_blob`
    and `js_search` to `untrustedTargetTools`. Tests added.
14. **Biaz batch-2 review fixes**:
    - `mobile_reverse`: Start hashes current APK bytes every time (removed
      path+size+mtime memoization); completed/partial task manifests and class
      reuse require verified cache evidence; queue is closed from
      `Manager.Close`; manifest/hook temp writes use `CreateTemp`/`O_EXCL` and
      symlink checks.
    - `mobile_doctor.capture` now separates `expected` from `observed`
      (bounded `adb reverse --list` / `http_proxy` checks) and surfaces
      `agent_reported.proxy_relay`; tool description/prompts no longer claim
      static expected config proves capture; bridge IP no longer hardcoded in
      docs.
    - Evidence reconciliation hint path is reachable through `report_finding`
      even with auto-binding off (hint ID validated/persisted, refs stay
      unbound); comment corrected; real filing-path test added.
    - Static deep-link components are qualified (`pkg/pkg.RelativeActivity`)
      so `mobile_deeplink_probe` accepts typical relative manifest names.
    - `mobile_ui_observe`/`mobile_ui_action` reject an explicit `task_id`
      differing from the run-context task.
    - Repo `docker-compose.yml` now publishes the recorder on
      `172.17.0.1:9088:8788` as well as loopback (fresh deployments need the
      bridge mapping used by the device-agent relay).
15. **Device-agent/bench hardening**: RTC token falls back to V2 when the CLI
    returns succeeded-but-empty; `vsphone_account.json` is forced to `0600` on
    load; candidate selection matches stealth lease owner base exactly; bench
    validates token/login before starting a lab, normalizes bare `host:port` /
    bracketed IPv6 and `flag_idle` uses only accepted flags; skillcheck
    `MinSkills` pinned to 166 with non-overlapping independent tasks; missing-
    body test exercises the absent-row branch.

### Also fixed during wiring

- `mobile_deeplink_probe` (added in `40b3798`) was missing from
  `orchestrationTools()`/`hostTools()`, so it was silently dropped despite a DB
  binding. Registered with a `hostTools()` regression test covering all mobile
  provider tools.

## Residual risks / not changed in this pass

These were confirmed by review but are design decisions or larger changes; they
are reported rather than silently altered:

- **Second-account replay actor separation is label-only** (`acc5729`,
  `server/second_account_replay.go`): `second_account` is caller-supplied text
  and `auth_value` is not tied to a verified distinct principal. A caller that
  can invoke the tool can supply its own credential with a different label and
  obtain a `control_ok` receipt. A host-managed account/credential registry or
  verification that the replayed response belongs to a distinct identity is
  required.
- **Replay bypasses the distinct-baseline requirement and accepts trivial
  markers** (`acc5729`): replay requires only proof/verification bindings, sets
  verification directly, defaults `expected_status` to the proof status, and
  accepts caller-chosen `expected_marker` (≥3 runes). Tightening should reuse
  `assessFindingVerification`/`hasDistinctBaselineControl`, require explicit
  status and host-validated identity markers.
- **`browser_auto_approve` auto-approves `browser_evaluate`** (`9a126ae`,
  `browser/policy.go`): arbitrary page-context JS is auto-approved under that
  operator flag; only `browser_run_code_unsafe` remains classifier-gated. This
  was an intentional unattended-benchmark tradeoff, but it removes the prior
  IN-9 invariant; restore a classifier gate or a read-only eval classifier.
- **VPN capture relay/lifecycle** was not implemented at review time (batch 2
  only had the companion bundle, UiRunner, and pure `BAIZ-TCP`/`BAIZ-EVENT`
  parser). It landed as follow-up commit `bf42f81`: `internal/mobilevpn/relay.go`,
  `server/mobile_vpn.go` (`mobile_vpn`, `mobile_ensure_device(vpn_capture)`,
  `mobile_doctor.vpn_capture`), device-agent second relay on 9090, compose
  publication, and a live end-to-end plain-HTTP capture test on a leased cloud
  pad. Remaining VPN limitations (no live trust probe; HTTPS MITM relies on the
  system CA; IPv6/QUIC dropped; WebView/Chrome network UIDs may bypass; never
  target `com.android.shell` on cloud devices) are in `docs/biaz-vpn-capture.md`.
- **UI request_id dedupe is in-memory only**: a server restart between dispatch
  and retry can replay an action; durable action records are follow-up.
- **Guard policy**: no audit-chain v2 hash binding, no guard-policy API/reseal
  endpoint, asset rules are covered by digest/prompt but live asset gates still
  read DB rows, and the tamper-after-legitimate-bump window above.
- **Reconciliation** is exposed in `get_finding_traffic` (tool/HTTP) but not
  rendered in deliverable/export markdown, and there is no explicit triager
  "bind reconciled refs" action.
- **Lease release durability**: terminal lease release is a detached single
  attempt; a crash/transient error can leave a pad leased until the device-agent
  TTL. Startup reconciliation/retry with persisted intent is follow-up.
- **V5 delete-endpoint rule** remains URL-anchored: scheme-less/relative/port-
  variable delete URLs can bypass it, while variable-prefixed local paths
  (`$HOME/.../remove/...`) can still false-positive.
- **Stall read-only heuristic** allowlists first token only; mutating flags
  (`sed -i`, `find -delete`, `sort -o`, awk `system()`) can be misclassified.
- **Paused tasks and pending findings**: pause filters inside time windows can
  orphan pending findings when a pause outlasts the 30d stale window.
- **`mobile_reverse`**: no batch Java helper/`dexdump`, no pause-cancel of
  in-flight jobs; durable task/cache verification is now enforced.
- **Working-control recall** for tasks with no declared scope stays permissive
  by hostname (explicit out-of-scope and wildcard inputs are blocked).
- **Device-agent blind 5xx retry** can still lease a second pad if the first
  attempt fails after leasing.
- **Batch-2 minor**: `UiRunner` back/enter are not snapshot-fingerprint gated
  (documented; prebuilt driver unchanged); evidence reconciliation hint path
  requires auto-binding off or an unexpanded hint handoff; companion APK is the
  unmodified Biaz build (package/label `com.baiz.capture`).

## Verification

- `go test ./... -count=1` (with `OBSIDRA_PG_DSN`): **all packages ok, EXIT 0**
  after all fixes (log `/tmp/fulltest-reviewfix.log`).
- Python: `tools/device-agent` 51 tests OK; `bench/blackboxarena_eval_test.py`
  23 tests OK; `py_compile` clean.
- `go build ./...`, `go vet` on affected packages, gofmt clean.
- Committed as `7754586`, rebuilt (`version 7754586`, binary sha256
  `87594a95…`), deployed and live-verified: health/version/sha match; schema 60;
  new tools seeded/bound; prompt upgrade ran; capture relay healthy; changed
  skills synced; live UiRunner observe on a leased Android 16 cloud pad produced
  a valid nonce-checked payload (57 nodes + 109,852-byte PNG); real JADX 1.5.5
  `--single-class` validated in the image; lease released. Full record:
  `docs/biaz-p1-batch2.md` §6.
