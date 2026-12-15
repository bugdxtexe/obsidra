# Biaz P1 batch 2 — reverse queue, UiRunner, evidence reconciliation, guard sealing

Date: 2026-12-16. Source: Biaz (`https://github.com/Seren0721/Biaz`, AGPL-3.0),
commit `472aa1fc006512c210073632669f7896a55e3e5f`. Both repositories are
AGPL-3.0; attribution is recorded in `NOTICE`,
`skills/android-pentesting/NOTICE`, and `server/mobilecompanion/{NOTICE,SOURCE.md}`.

This is the second P1 batch after `40b3798`. It closes four of the remaining
P1 items and fixes a registration bug found while wiring the new tools.

**Follow-up:** the remaining P1-5 per-app VPN capture capability landed after
this batch in commits `bf42f81` and `78506ca`; see
`docs/biaz-vpn-capture.md` for the relay/lifecycle, live verification and
caveats. Statements in this document that VPN capture is not enabled describe
the batch-2 snapshot (`7754586`), not the current build.

## 0. Registration bug found and fixed

`mobile_deeplink_probe` (added in `40b3798`) was seeded and bound in the DB but
was missing from `orchestrationTools()` / `hostTools()`. Host tools are only
callable when returned by that provider, so ToolAugment dropped it even though
the DB binding existed. Added to `server/orchestration.go` and covered by
`TestHostToolsProvidersIncludeMobileTools` (`server/mobile_deeplink_test.go`)
which asserts `mobile_pipeline`, `mobile_doctor`, `mobile_deeplink_probe`,
`mobile_reverse`, `mobile_ui_observe`, `mobile_ui_action`, and (since `bf42f81`)
`mobile_vpn` are all returned by `hostTools()`. New tools are registered in the
same provider list.

## 1. Hosted reverse queue (P1-7)

New `mobilereverse/` package, `server/mobile_reverse.go`,
`server/mobile_reverse_test.go`; tool name `mobile_reverse`, bound to `worker`
and `mobile_pentest` (one-shot `mobile_reverse_ui_tools_v1` for existing DBs).

- **Actions**: `index`, `decompile`, `apktool`, `manifest`, `signatures`,
  `native_strings`, `status`.
- **`index`**: JVM-free full DEX class→dex TSV (`output/classes.tsv`, dotted
  class names, up to 256 DEX / 2M classes), streamed from a snapshot of the
  APK; corrupt/duplicate/no-DEX inputs rejected.
- **`decompile`**: single class via `jadx --no-res -j 4 --single-class <class>`;
  explicit `mode:"full"` with no selector; a no-selector auto request becomes
  `index` (Biaz default). Completed/partial full passes and cross-task cache
  entries satisfy later class requests without a JVM. The Java batch helper is
  not ported: multi-class reads are rejected with an explicit message.
- **Other profiles**: `apktool d -j 4 -p output/framework -o output/decoded`
  (no `-f`; heap bounded via `JAVA_TOOL_OPTIONS` because Obsidra's wrapper
  ignores `JAVA_OPTS`); `aapt dump xmltree` for manifest; `apksigner verify
  --print-certs`; bounded single-member extraction + `strings` for native
  libraries. `dexdump`/`apkanalyzer` are not installed in the image and are
  omitted.
- **Queue and limits**: heavy/light lanes (defaults heavy 2, light 3, memory
  6144 MiB, pending cap 16, job-map cap 64), per-job timeout (10m heavy / 2m
  light) enforced with process-group kill, logs and partial outputs retained,
  OOM/timeout classification (`error_kind`), detached execution from the tool
  call context, crash recovery with `interrupted` manifests and fresh
  `attempt-*` directories on retry.
- **Cache**: input-addressed ID = sha256(sample SHA-256 + tool identity + Java
  home + options + profile); files under `data/mobile/reverse-cache/v1/<id>/`
  with size+SHA-256 verification of every cached file before task projection,
  content-addressed cross-task cache (32 entries / 8 GiB), atomic publish,
  corruption removal and re-run. `Start` hashes the current APK bytes on every
  request before any task/cache hit (the earlier path+size+mtime memoization
  could serve stale results for an in-place same-mtime overwrite);
  completed/partial task manifests and class reuse are served only after their
  outputs verify against a content-addressed cache entry or cached blob, so an
  agent-writable task directory cannot forge a `cache_hit`. The lazy per-data-
  dir queues are closed from `Manager.Close`.
- **Path safety**: server path confined through
  `confineMobileArtifactPath`; queue additionally enforces data-root lexical
  containment, real-path symlink checks, regular `.apk` files only, ≤1 GiB.
- **Output**: small JSON job record (`job_id`, `status`, `cache_hit`,
  `cache_scope`, `source_file`, `classes_tsv`, `result_file`, `log_file`,
  `error_kind`, timestamps); large content stays on disk.
- **Tests**: `mobilereverse` fake-binary suite covers validation, DEX index
  fixtures/corrupt input, cache hits/tamper, lanes/memory, OOM/timeout/cancel
  partial, recovery, cross-task producer coalescing; `server` tests cover
  schema/name/path confinement/detached execution.
- **Not ported**: multi-class Java batch helper, `dexdump`, queue board/UI,
  tool auto-installer, task-pause cancellation of in-flight jobs.

## 2. UiRunner and device companion (P1-6, prerequisite for P1-5)

`server/mobilecompanion/` vendors the upstream Biaz companion APK
(`com.baiz.capture`, versionCode 8 / versionName 2.3, 643,792 bytes, sha256
`d7dec071be3d64f4404c18dbc03dab2842241d51937a81c633d38ac10e31fc27`) and its
source tree (45 files) with AGPL notices. A test recomputes the source digest
from the vendored tree and matches `bundle.json`.

`server/mobile_companion.go` resolves/embeds/installs/verifies the companion
(idempotent `pm path` + `sha256sum`; `pm install -r -t`, deprecated-SDK retry
only, never `uninstall`/`pm clear`/`force-stop`; refuses incompatible-signature
updates explicitly). `server/mobile_ui.go` implements `mobile_ui_observe` and
`mobile_ui_action` via one-shot
`app_process /system/bin --nice-name=... com.baiz.capture.UiRunner <base64>`
with:

- nonce/duplicate-payload/size limits (request 16 KiB, output 16 MiB, nodes
  ≤512, PNG ≤8 MiB, JPEG ≤2 MiB, snapshot TTL 60s, 8-snapshot LRU per
  task+serial, 200 actions/session);
- snapshot fingerprint + node fingerprint freshness; action requires the
  latest snapshot (except `launch`/`open_url`), input/scroll require
  `node_id`; `open_url` restricted to controlled browser packages;
- `request_id` HMAC dedupe: same ID+args replays the recorded outcome without
  dispatching again; different args error; uncertain/delivered failures are
  never automatically replayed;
- evidence under `<data>/evidence/device-ui/ui_snapshot_<id>/{result.json,
  screen.png[,screen.jpg]}` with SHA-256 metadata; UI text/screenshots remain
  untrusted target data;
- explicit `task_id` must match the run context task when one exists (or is
  rejected before any driver call); omitted IDs resolve from the run context;
- process cleanup only for the nonce-named helper process after
  `/proc/<pid>/cmdline` verification, never `am force-stop`.

`internal/mobilevpn/` adds a pure stdlib parser/encoder for the companion wire
protocol (`BAIZ-TCP <token> <ip> <port>`, `BAIZ-EVENT <token> <base64url JSON>`,
`OK\n`, token/header/target validation), ready for the relay step.

**Not implemented in this pass**: VPN relay/listener, per-app VPN consent/appop
lifecycle, trust probe, second device-agent relay/compose port, and
`mobile_ensure_device(vpn_capture=...)`. Apps that ignore `http_proxy`
(native/Cronet/Flutter) still are not captured; prompt/skill text states this
explicitly so agents do not claim otherwise.

`mobile_doctor.capture` now reports `expected` configuration separately from
`observed` device state (`adb reverse --list`, `settings get global http_proxy`
for connected devices, bounded timeout) and `agent_reported.proxy_relay` from
device-agent `/health`; prompts and skills no longer treat the static expected
block as verification and no longer hardcode a bridge IP when the relay
upstream is env/gateway-resolved. The back/enter actions are documented as not
snapshot-fingerprint gated (the prebuilt driver unchanged); tap/long-press/
input/scroll/swipe remain freshness-gated.

## 3. Evidence reconciliation (P1-8)

- **Provenance**: `findings.evidence_hint_node_id` (BIGINT, nullable, persisted
  from `report_finding`'s `evidence_hint_id`). `db.FindingEvidenceProvenance`
  reads only explicit durable links: the recorded hint node's structured
  `traffic_refs`, capability facts (`subtype=capability`) whose `proving_ids`
  contain the finding's node id, and existing bindings. Unlinked hints, prose,
  worker traces and traffic-search history are never queried.
- **Pure reconciler**: `evidence/reconcile.go` deterministic, read-only,
  idempotent. Restores only unique, role-consistent refs still present in
  captured traffic (both bodies); strips missing exchanges/bodies, invalid
  ids/roles, unresolved errors, and conflicting role proposals with disclosure;
  reports `ReportStale` (`report` present and `evidence_version !=
  report_evidence_version`) and unreadable bound snapshots; caps at 16 candidate
  refs with truncation note. Never adds bindings, never bumps `evidence_version`
  or raises POE/verification.
- **Surfaces**: `get_finding_traffic` (tool and HTTP) now returns
  `reconciliation` (restored/stripped/ambiguous/bound-stripped/already-bound/
  notes) plus `reconciliation_error` if projection fails; the underlying
  bindings and versions are unchanged. Not yet rendered into deliverable or
  export markdown; no explicit triager "bind reconciled refs" action.
- **Reachability**: `report_finding` now validates and persists the cited
  `evidence_hint_id` even when automatic traffic binding is disabled; its refs
  stay unbound and are exactly what the read-only projection restores later.
  Capability facts whose `proving_ids` cite the finding node are the other
  provenance source.
- **Tests**: pure `evidence/reconcile_test.go` (10 tests: unique restore,
  role merge/conflict, unlinked provenance, unreadable/invalid snapshots,
  resolver errors, stale report, dedupe/cap/idempotence/immutability) and
  server integration `TestFindingEvidenceReconciliationRestoresAndDiscloses`,
  `TestRecordFindingPersistsEvidenceHintNodeID` (restores hint + capability
  refs, strips missing, leaves bindings/version untouched, HTTP projection
  present).

## 4. Guard sealing (P1-9)

- **Snapshot**: `intercept.PolicySnapshot` carries ruleset/schema/task,
  revision, global revision, source, canonical effective intercept rules,
  enabled tools (mandatory floor included), judge config + full effective
  prompt, and global/task asset rules. `Seal()` canonicalizes (sort/dedupe/
  normalize) and SHA-256 pins the JSON; `Validate(taskID)` rechecks ownership,
  field invariants, mandatory tools, canonical form and digest.
- **History and revision**: `task_guard_policy` (write-once PK
  `(task_id, revision)`) stores each sealed snapshot, digest, global revision,
  source and seal time. `guard_policy_revision` is bumped atomically by every
  official intercept-rule, judge-config, enabled-tools, global asset-rule and
  task asset-rule mutation (DB CRUD paths and
  `Interceptor.SetEnabledTools/SetJudgeConfig`).
- **Ensure**: `Interceptor.EnsureTaskGuardPolicy` lazy-seals revision 1
  (`system_default`), returns the stored snapshot when content is unchanged
  (even if the global revision advanced without affecting this task),
  appends revision N+1 (`live_update`) when content differs and the global
  revision advanced, and fails closed (`ErrGuardPolicyMismatch` /
  `ErrGuardPolicyInvalid`) when content changes without a bump or a stored
  snapshot/digest is tampered. Per-task advisory transaction lock prevents
  duplicate revision races.
- **Enforcement**: `taskFromPG` installs a policy loader on the task guard.
  `applyIntercept` loads + validates the snapshot before evaluating, uses the
  snapshot's intercepted-tool set, stamps `PolicyRevision`/`PolicyDigest` on
  every decision (including default allow), copies them into the
  `intercept_pending.audit` JSON, and appends `[guard policy.vN]` to
  model-facing block reasons. Policy load/validation errors block the call
  before rules/judge run (fail closed).
- **Prompt**: `TaskGuardPolicyPrompt` seals/validates the task snapshot and
  renders the revision, full digest, global revision, rule counts/highlights,
  intercepted tools, judge state + prompt hash and asset-rule counts into
  worker/planner prompts via `constraintBlock`. An unavailable policy renders a
  fail-closed notice rather than being silently omitted.
- **Tests**: pure `intercept/policy_test.go` (9 tests); DB lifecycle
  `TestGuardPolicySealingLifecycleAndTamperFailClosed` (rev1 → rule mutation
  rev2 live update → prompt contains rev+digest → direct tamper mismatch →
  restore unchanged content keeps revision → tampered snapshot invalid);
  guard integration `TestGuardSealedPolicyAttributionAndTamperFailClosed`
  (sealed deny blocks with `policy.v1`, audit JSON carries rev+digest, direct
  DB tamper blocks fail-closed, official mutation live-follows as `policy.v2`).
- **Enforcement**: `MatchPolicy` compiles and matches the snapshot's own rule
  list and `JudgePolicy` uses the snapshot's judge config/prompt, so a stale
  interceptor cache or a concurrent rule edit cannot allow a call forbidden by
  the validated snapshot (`TestGuardEvaluatesSealedRulesNotStaleCache`).
  Snapshot reads run inside the sealing transaction at REPEATABLE READ
  isolation, so concurrent edits cannot produce a hybrid rules/tools/judge
  snapshot. Task-triggered conversations (`mobile_pentest`) also receive the
  policy loader for their run-context task.
- **Not in this pass**: audit-chain v2 hash binding of policy revision/digest
  (attribution lives in the decision's audit JSON + intercept history), a
  `GET /api/tasks/{id}/guard-policy` / reseal API, asset-gate enforcement from
  the sealed snapshot (asset rules are covered by the digest/prompt; live asset
  gates still read DB rows), and a strict pin-at-admission mode (this pass
  live-follows legitimate edits as new revisions, Biaz style).
- **Residual tamper window**: a direct DB edit of policy rows that is followed
  by any legitimate revision bump before the task's next ensure can still be
  accepted as a `live_update`, because the current design records only the
  revision number, not the expected content digest of the official change.
  Biaz's shared-DB trust model has the same gap; sealing the expected digest
  atomically with each mutation or restricting DB write access is the follow-up.

## 5. Schema, attribution, tests

- `schemaVersion` 59 → 60: `findings.evidence_hint_node_id` +
  `task_guard_policy`; schema contract tests updated.
- Attribution: root `NOTICE`, `skills/android-pentesting/NOTICE`,
  `server/mobilecompanion/{NOTICE,SOURCE.md}`; vendored upstream APK remains
  byte-identical (package/label still Biaz; a rebrand requires rebuilding from
  the vendored source and changing `MobileCompanionPackage`,
  `MobileCompanionClassUiRunner` and the `com.baiz.capture.*` control actions).
- Verification record: see the deployment/live-verification section below.

## 6. Deployment and live verification (2026-12-16)

- **Commit/deploy**: code + review fixes committed as `7754586`, built clean
  (`version 7754586`, binary sha256
  `87594a9544dd935a66f6b61d924663643273ba18db8ffd9e26c3d92ac992340a`), deployed
  with `scripts/deploy-remote.sh` (no active unpaused tasks; backup
  `obsidra.backup-20261215T201619Z`). Live health:
  `{"ok":true,"service":"obsidra","version":"7754586"}`; running binary sha256
  matches local.
- **Schema/migration**: `schema_migrations` newest is 60; `findings` has
  `evidence_hint_node_id`; `task_guard_policy` exists.
- **Tools and bindings**: `mobile_deeplink_probe`, `mobile_reverse`,
  `mobile_ui_observe`, `mobile_ui_action` rows exist with `deferred=false`;
  `tools.agents` includes `worker`/`mobile_pentest` (and `auto` where existing
  seeding added it). One-shot flags `mobile_reverse_ui_tools_v1` and
  `mobile_pentest_reverse_ui_v1` are `true`; startup log records
  `[mobile] upgraded the mobile-pentest prompt with reverse queue + UiRunner tools`
  and the current prompt contains `mobile_reverse`.
- **Capture relay**: authenticated device-agent `/health` reports
  `proxy_relay {"running":true,"listen":"127.0.0.1:9088","upstream":"172.17.0.1:9088"}`;
  remote compose (and repo `docker-compose.yml`) publish
  `172.17.0.1:9088:8788` + `127.0.0.1:9088:8788`; no leases before/after tests.
- **Skills**: `skills/android-pentesting/SKILL.md`, its `NOTICE`, and
  `skills/mobile-runtime-instrumentation/SKILL.md` copied into
  `/app/skills` (container bind mount); remote and local sha256 match
  (`662b60d3…`, `2e4bfaff…`, `438884d3…`).
- **Live UiRunner on a cloud pad**: leased `localhost:55127` (ACP69Q91DPX2QE6F,
  Android 16, 25019PNF3C) with no active task; pushed/installed the embedded
  companion APK (`com.baiz.capture` sha256 `d7dec071…31fc27`, installed path
  sha256 matches); launched `com.android.settings`; ran the exact one-shot
  driver command (`CLASSPATH=<base path> app_process /system/bin
  --nice-name=obsidra-ui-selftest com.baiz.capture.UiRunner <base64url request>`)
  with a fresh nonce and `observe/screenshot=true`. Output contained exactly one
  `baiz_payload=` line; nonce matched; `ok=true`, target package
  `com.android.settings`, 57 nodes, fingerprint
  `57d43449f2c850d2e4368a17e280c7b26586ecf17b98073fa7b2b8231ad3ddcc`, PNG
  109,852 bytes. Lease released (`leased 0`), settings force-stopped, staging
  APK removed. This verifies the hidden `UiAutomation` driver path end-to-end on
  the VSPhone fleet image; the `mobile_ui_observe` Go host layer is covered by
  fake-adb tests and shares the same command/payload parser.
- **Real JADX toolchain**: inside the deployed image `jadx --version` is
  `1.5.5`; it advertises and executes `--single-class` (`com.baiz.capture.UiRunner`
  written to `sources/com/baiz/capture/UiRunner.java`, exit 0). `apktool`, `aapt`,
  `apksigner`, `strings`, `java` are on PATH. `mobilereverse` queue/cache/lane
  behavior is covered by fake-binary tests; this verifies the real JADX
  single-class CLI/layout assumption.
- **Review record**: `docs/session-commit-review-2026-12-16.md`.
