# Biaz vs Obsidra mobile — diff and steal plan

Source: `https://github.com/Seren0721/Biaz` (Baiz, AGPL-3.0; originally inspected
as `bugdxtexe/Biaz` on 2026-12-14, now at Seren0721/Biaz).
Biaz = local Android-app + backend-API security workbench (Go binary + React + SQLite, ~92.7k LOC Go).
Obsidra mobile = `mobile_pentest` agent + `mobileanalysis/` static pipeline + VSPhone cloud fleet
(REST control plane in `server/mobile_cloud_api.go` + `tools/device-agent`) + external mobile-mcp robot.
Both AGPL-3.0 (porting compatible with attribution).

## Where Obsidra is equal or ahead (do not regress)

- **Static analysis depth**: Obsidra's `mobileanalysis` (manifest text+binary AXML, secrets grep
  redacted, endpoints ≤300 w/ vendor split, network_security_config, frameworks, Hermes HBC
  strings, hybrid JS extraction, iOS plist/entitlements) vs Biaz tier-1 (binary manifest identity/
  exported counts/deep links) + tier-2 DEX class index + tier-3 hosted jadx queue. Obsidra wins
  breadth of deterministic extraction; Biaz wins class-level navigation (see P0-2).
- **Device fleet**: VSPhone cloud provisioning (capability-matched picking, self-healing ADB
  tunnels, 24h credential refresh, lease hygiene) has no Biaz equivalent (local ADB/emulator only).
- **Traffic**: Obsidra recorder handles HTTP/2 + FTS search + spill; Biaz MITM is HTTP/1.1-only
  decrypted surface with honest opaque/diagnostic classification.
- **Triage/evidence pipeline**: Obsidra triager + POE gates + verbatim quotes vs Biaz evidence
  IDs + report-time reconciliation (see P1-3 — Biaz's restore mechanism is the steal, not its pipeline).
- **iOS static**: Obsidra parses .ipa (plist/entitlements); Biaz is Android-only.

## Where Biaz is better (steal candidates, ranked)

### P0 — mobile pentester core gaps

| # | Steal | Biaz source | Obsidra gap |
|---|---|---|---|
| 1 | **Frida server lifecycle hardening**: pinned version download (GitHub digest → scrape → hard-pinned fallback), SHA-256 verify BEFORE decompress, on-device sha256sum + exact `--version` match vs host client, random device port 30000–49999 (never touches user's :27042), pidfile-before-exec, kill-by-/proc-exe-identity only | `internal/platform/runtime_frida.go`, `internal/device/frida.go` | Bootstrap pushes a *local cache* binary (arm64 17.30.0) skewed vs pinned client 17.31.1; no on-device hash/version verification; fixed forward port |
| 2 | **DEX class index (builtin, no JVM)**: stream classes*.dex, validate header (magic/ver/endian/size), walk string/type/class-def tables → `classes.tsv` (≤2M classes, ≤256 dexes) | `internal/platform/reverse_dex_index.go` (~160 LOC) | Zero DEX awareness — agents grep strings or pay full jadx. Class-name search without JVM is the cheapest big win |
| 3 | **Passive network-observer hook + unpin hooks**: Biaz ships ONE passive observer (URL/OkHttp.Builder → BAIZ_OBSERVE, never upgraded to plaintext in reports) | `internal/platform/defaults/network-observer.js` | Obsidra ships NO hook content at all (skills describe objection generically). Port observer + add OkHttp/TrustManager unpin scripts as repo assets |
| 4 | **Obsidra-internal quick wins** (found during mapping): 4 skill banners falsely claim adb/frida/objection uninstalled (contradicts Dockerfile pins) — agents self-block Mode D; handoff message still instructs refused `report_finding` path; prompt step 5 manual proxy vs auto-wired reverse; 10/11 mobile skills invisible to worker/auto/pentest | — (Obsidra's own defects) | Fix banners, handoff text, prompt step, seed mobile skills visibility for worker/auto/pentest via `builtinSkillVisibility` |

### P1 — medium

| # | Steal | Notes |
|---|---|---|
| 5 | **VPN capture companion** (`android-capture/`: per-app VpnService + vendored HTTPToolkit userspace stack + authenticated loopback relay `BAIZ-TCP`/`BAIZ-EVENT`, heartbeat fail-closed, IPv6/fragment diagnostics) + host DeviceRelay splicing into MITM (`internal/traffic/device.go`) | Captures apps ignoring http_proxy (native/cronet/Flutter). **Landed in `bf42f81`** as `internal/mobilevpn/relay.go` + `server/mobile_vpn.go` + device-agent second relay; MITM is driven by recorder CA detection rather than a live trust probe. Live-verified plain HTTP end-to-end; see `docs/biaz-vpn-capture.md` |
| 6 | **UI automation via companion UiRunner** (AccessibilityService observe/tap/swipe/input with snapshot-fingerprint freshness, nonce-checked one-shot app_process) | Rides on #5's bundle. Obsidra's legacy robot mode uses raw integer coords; MCP mode has element refs but different freshness model |
| 7 | **Hosted reverse queue** (content-addressed jadx/apktool/dexdump jobs, ≤32-class batch via embedded Java helper on jadx's own jars, memory lanes, manifest-first crash recovery, class-level supplement) | Obsidra agents run jadx ad-hoc via Bash (unbounded, uncached). Lite port: cached single-class decompile tool; full queue is L |
| 8 | **Evidence-ID restoration at report time** (`reconcileReportPending`: re-attach uniquely-owned refs from source finding/host attempt, disclosed in report, never invented; stale refs stripped-with-note) | Obsidra findings with thin refs currently just stay thin. Port the reconciliation idea into triage/report projection |
| 9 | **Guard policy sealing** (SHA-256 pinned snapshot per task, re-validated on every evaluation, digest rendered into agent instructions, revision-bumped API updates) | Obsidra intercept rules are unsealed live rows. Seal snapshots per task for tamper-evidence |
| 10 | **Five-chapter report + DOCX** (host-laid-out, writer cannot add evidence or upgrade candidates; hand-emitted OOXML in `internal/reportdoc/`, no pandoc) | Obsidra report gate exists; DOCX export + confirmed/candidate/blocked/gap arithmetic summary are the steals |

### P2 — strategic / later

| # | Steal | Notes |
|---|---|---|
| 11 | **Verified app-store acquisition** (Wandoujia downloader: host allowlists, redirect re-validation, streaming MD5→SHA256 verify, range-resume ×8, APK structure validation) | Pattern steal (verified streaming download), sources generalized (APKPure/APKMirror/Play alternatives vary). Obsidra has no store client |
| 12 | **Capability research logic** (`internal/research/`: three-valued atoms/bindings/conversions, Kleene logic) | Intellectually interesting; Obsidra capability ledger is operational. No clear port path — skip unless designing hypothesis reasoning |
| 13 | **Provider compatibility shims** (tool-namespace aliasing, encrypted-reasoning cross-provider rejection, image-as-untrusted-observation, diagnostics ring) | Obsidra SDK already handles much of this; cherry-pick only if gaps appear |

## Explicitly not stealing

- **SQLite-only local store / loopback-only server**: Obsidra's Postgres multi-task fleet is the product; Biaz's single-machine posture is a constraint, not a feature.
- **Passive-only Frida posture as policy**: Biaz deliberately ships no unpinning (agent shell may author hooks under guard). Obsidra's pentester needs unpinning as a first-class capability — port the lifecycle, exceed the content.
- **Wandoujia-only sourcing**: single-store dependency; generalize or skip.
- **HTTP/1.1-only MITM limits**: Obsidra's recorder is ahead; only the honest classification (opaque/diagnostic vs plaintext) is worth mirroring where gaps exist.

## Execution

P0 batch first (frida lifecycle + DEX index + hook scripts + Obsidra quick wins), then P1 by appetite.

## Status 2026-12-16 — P0 done, P1-lite batch implemented

P0 (Frida lifecycle, DEX class index, shipped hooks, quick wins) landed in
`86ae522`, `6d4a095`, `39f39b5`, `24ac6a5`. The second batch (this pass) took
the static+dynamic items from the P1 list that directly unblock runtime testing
and is recorded in `docs/task84-mobile-assessment.md`:

- **Capture path / capture doctor (P1-5 prerequisite + Biaz `capture_doctor` /
  `capture_diagnosis`)**: the cloud device's `adb reverse` target is the
  device-agent container (where the adb server runs), not the Docker host. Added
  a `ProxyRelay` inside device-agent on 9088 forwarding to the recorder
  published on the host docker bridge (`172.17.0.1:9088`), wired the server's
  `proxy_reverse_port`, and added deterministic `mobile_doctor.capture`
  diagnostics. Live-verified end-to-end capture on a leased cloud device
  (`GET http://example.com/obsidra-capture-selftest-2` → exchange
  `1797359014091183332-1`).
- **Hook export (completes P0-3)**: embedded hooks are written to
  `/app/data/mobile/frida-scripts/` at startup and listed with sha256 under
  `mobile_doctor.frida_hooks`; `mobile_ensure_device(bootstrap_frida=true)`
  names the path in its reply.
- **Runtime deep-link probe (P1 Biaz `android_deeplinks` / `runtime_deeplinks`)**:
  static `DeepLink` now carries component/auto_verify/path_prefix/path_pattern
  (Biaz `DeepLinkRoute` shape) and respects Android 12+ export defaults;
  `mobile_deeplink_probe` runs quoted `am start -W` on the leased serial and
  reports delivery + top resumed activity. Bound to worker and mobile_pentest,
  with a one-shot binding migration for existing databases.
- **Skills/prompt**: android-pentesting, mobile-runtime-instrumentation and the
  mobile-pentest prompt/handoff now use the exported hooks, the runtime probe,
  and the capture diagnosis instead of pre-P0 repo paths.

Implemented in commit `40b3798` (pushed/deployed, live health `40b3798`,
running sha256 `43341a76…`; see `docs/task84-mobile-assessment.md` for the
deployment and capture self-test record). The remaining P1 gaps landed in
`7754586` (UiRunner, hosted reverse queue, evidence reconciliation, guard
sealing, companion bundle) and `bf42f81` (per-app VPN capture relay/lifecycle;
see `docs/biaz-vpn-capture.md`). Still open from P1/P2: five-chapter report +
DOCX (P1-10), verified app-store acquisition (P2-11), capability-research logic
(P2-12), provider shims (P2-13), remote mobile-MCP keyring login, and the
stretch/design residuals listed in `docs/session-commit-review-2026-12-16.md`.

## Status 2026-12-16 — P1 batch 2 (reverse queue, UiRunner, reconciliation, guard sealing)

This pass implements the remaining P1 items except the VPN relay/lifecycle, plus
a registration bug found while wiring: `mobile_deeplink_probe` was seeded and
bound in the DB but missing from `orchestrationTools()`/`hostTools()`, so the
host tool provider dropped it. It is now registered and covered by
`TestHostToolsProvidersIncludeMobileTools`.

- **P1-7 hosted reverse queue (`mobile_reverse`)**: new `mobilereverse/`
  package + `server/mobile_reverse.go` + tests. Actions `index` (JVM-free full
  DEX class→dex TSV), `decompile` (single class via `jadx --single-class` or
  explicit `mode:"full"`; no selector defaults to `index`), `apktool`,
  `manifest` (aapt xmltree), `signatures`, `native_strings`, `status`. Input-
  addressed cache with SHA-256 verification, heavy/light lanes, 10m/2m bounded
  jobs with process-group kill, detached execution (caller cancellation does
  not kill a JVM), OOM/timeout → `partial`, crash recovery/retry attempts, and
  cross-task single-producer coalescing. Batch Java helper and `dexdump` are
  intentionally not ported. Registered in `orchestrationTools()`, seeded/bound
  to `worker` + `mobile_pentest` with one-shot `mobile_reverse_ui_tools_v1`.
- **P1-6 UiRunner + companion bundle (P1-5 prerequisite)**: `server/mobilecompanion/`
  vendors the upstream Biaz APK (`com.baiz.capture`, sha256 `d7dec071…`) and
  its AGPL source tree with NOTICE/SOURCE/provenance test; `server/mobile_ui.go`
  implements `mobile_ui_observe` / `mobile_ui_action` via one-shot
  `app_process ... com.baiz.capture.UiRunner`, with nonce/payload/size limits,
  snapshot + node fingerprints, 60s TTL, 8-snapshot LRU, `request_id` HMAC
  dedupe (never replay), screenshot/hierarchy evidence under
  `evidence/device-ui/`, and per-serial locking. Companion install/verify is
  idempotent and non-destructive. `internal/mobilevpn/` started with the pure
  `BAIZ-TCP`/`BAIZ-EVENT` parser in this pass; the relay/listener, VPN
  consent/appop lifecycle, compose/device-agent relay port and `mobile_vpn`
  (`mobile_ensure_device(vpn_capture)`) landed in follow-up `bf42f81`. Parts of
  that follow-up were revised after live testing (do not target
  `com.android.shell`; IPv6/WebView caveats) — see `docs/biaz-vpn-capture.md`.
- **P1-8 evidence reconciliation**: `findings.evidence_hint_node_id` persists
  the hint cited at `report_finding`; `db.FindingEvidenceProvenance` reads only
  explicit provenance (recorded hint node's structured refs + capability facts
  whose `proving_ids` cite the finding node + existing bindings);
  `evidence/reconcile.go` deterministically restores only unique,
  role-consistent refs still present in traffic, strips missing/ambiguous refs
  with disclosure, and is read-only (no binding, `evidence_version`, POE or
  verification change). Exposed in `get_finding_traffic` (tool + HTTP) as
  `reconciliation` (with stale-report and unreadable-bound-snapshot notes).
  Not yet rendered into deliverable/export markdown or a dedicated triage bind
  action.
- **P1-9 guard sealing**: `intercept/policy.go` (+ `policy_build.go`) builds a
  canonical, SHA-256-pinned `PolicySnapshot` of effective intercept rules,
  enabled tools, judge config/prompt and asset rules; `db/guard_policy.go` +
  `task_guard_policy` persist write-once revisions; every official
  rule/tool/judge/asset/task-rule mutation bumps `guard_policy_revision`.
  `EnsureTaskGuardPolicy` seals revision 1 lazily, live-follows content
  changes with `live_update` revisions, and fails closed
  (`ErrGuardPolicyMismatch`/`ErrGuardPolicyInvalid`) on direct DB tamper or a
  tampered snapshot. Task guards validate/load the snapshot before evaluating
  (`taskFromPG` wires the loader), decision audit JSON now carries
  `policy_revision`/`policy_digest`, block messages carry `guard policy.vN`,
  and worker/planner prompts render the revision + full digest + rule/judge/
  asset summary. `guard_policy_revision`-less pre-deploy tasks seal lazily as
  revision 1. Not in this pass: audit-chain v2 hash binding, a
  `/guard-policy` API/reseal endpoint, or asset-gate enforcement from the
  sealed snapshot (asset rules are covered by the digest/prompt only).
- **Schema version 60**: `findings.evidence_hint_node_id` + `task_guard_policy`.
- **Attribution**: root `NOTICE`, `skills/android-pentesting/NOTICE`, and
  `server/mobilecompanion/NOTICE|SOURCE.md` record the Biaz AGPL provenance and
  modifications.

See `docs/biaz-p1-batch2.md` for the batch-2 implementation map and deployment
record (code + review fixes committed/deployed as `7754586`, live health
`7754586`, schema 60, live UiRunner observe verified on a leased Android 16 cloud
pad; review record in `docs/session-commit-review-2026-12-16.md`), and
`docs/biaz-vpn-capture.md` for the P1-5 follow-up (`bf42f81`: relay, `mobile_vpn`
tool, device-agent second relay, live end-to-end HTTP capture). Remaining after
this pass: batch Java helper + dexdump (P1-7 stretch), reconciliation rendering
in exports and triager bind action, audit-chain v2/guard-policy API, HTTPS/VPN
trust-probe live verification, five-chapter report + DOCX (P1-10), verified
app-store acquisition (P2-11), capability-research logic (P2-12), provider shims
(P2-13), and remote mobile-MCP keyring login.
