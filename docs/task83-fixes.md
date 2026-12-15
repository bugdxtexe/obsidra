# Task 83 worker/tool errors — root causes and fixes (2026-12-15)

Audit source: live task 83 (AtomStore 90.17.1 staging APK + test SIMs; paused by
the operator at 06:51:43 UTC) — activity, findings, device-agent logs, traffic
index, and worker tool calls. No live LLM calls were made for this audit.

## Deterministic factory/tool defects fixed

| Observed error | Root cause | Fix |
|---|---|---|
| `ghidra_status` → "Ghidra is not configured" (work#3/#4) even though `DropUnconfiguredGhidraTools` existed | `server/assembly.go` `ToolResolve` re-injects DB-bound domain tools missing from the worker base, putting ghidra tools back after the drop; live also had no sidecar | `AugmentTools` now re-applies the unconfigured-Ghidra filter **after** resolve (`agent/tools_ghidra.go`, `agent/assembly.go`); regression test `TestAugmentToolsDropsGhidraReinjectedByDBResolve`. Ghidra sidecar was also enabled on the live host via `docker-compose.ghidra.yml`. |
| `record_fact` → "summary cannot be empty" (work#2) | worker sent `{"fact":[{summary,...}]}`; handler only knew `facts`/top-level and silently ignored `fact` | accept `fact` as an object/array alias and clearer error naming `facts`; `TestRecordFactAcceptsSingularFactAlias`. |
| `record_coverage` → `cannot unmarshal number into ... discovered of type []string` (work#8) | schema described `discovery_artifact` as an untyped object; model supplied `discovered: 153` | full nested JSON schema for `discovery_artifact`; `DiscoveryWordlistRun.UnmarshalJSON` tolerates numeric/string/array `discovered`; `TestRecordCoverageToleratesNumericDiscoveredCount`. |
| `record_coverage` → `discovery_artifact incomplete; missing: (a) ...` (work#8) | worker supplied wordlist/entries/discovered but no `traffic_ids`/`tool_output_refs`; combined (a) message hid which piece was missing | split check (a) into entries/wordlist vs evidence-refs messages; schema marks evidence refs required; existing checks unchanged. |
| `android_stealth_browse` → "no idle cloud phone in region Hong Kong (9/15 idle)" (work#8) | client replaced **any** failed regional ensure with "no idle", discarding device-agent's provisioning error; fleet "idle" counted cooldown/pending pads as idle; transient 500 during ADB restart was not retried | propagate device-agent error verbatim (`stealthEnsureError`); `available`/`cooldown_seconds` in device-agent health and fleet summary; retry one transient 5xx (`callDeviceAgentEnsureRetry`); tests in `server/android_stealth_browser_test.go`. |
| `android_stealth_browse` → Chrome DevTools socket timeout (work#8) | launch sequence did not verify Chrome is installed, did not force-stop stale Chrome, and error had no diagnostics; 45s wait | fail fast with explicit missing-Chrome error; force-stop + unlock + relaunch sequence; 60s wait and foreground/socket diagnostics on timeout. |
| `[traffic] wal checkpoint failed: context deadline exceeded` every 2m | 28GB traffic index + **59GB WAL**; fixed 2m deadline cancelled every PASSIVE checkpoint, so no progress persisted and WAL kept growing; disk at 91% | checkpoint deadline raised to 30m; free-space guard defers a checkpoint when free < WAL size (prevents ENOSPC); log includes elapsed. Live disk/WAL cleanup remains an operator action (35GB free vs 59GB WAL at audit). |

## Not factory defects

- `#283` → `needs_evidence`: correct triage. Laravel debug leak was independently
  confirmed from bound traffic, but only source/path/version/query disclosure
  (no credentials, APP_KEY, DSN, user data, or exploit sink), Low < Medium floor.
- `record_coverage`/`record_fact` later succeeded after errors; no finding other
  than #283.
- Worker Bash tracebacks (7): model-generated scripts (`ModuleNotFoundError`,
  relative `native/...` paths when imported from another intent dir, wrong
  hard-coded prod secret assertion). Not atomically fixable in harness; worker
  retried successfully.
- `work#4` `model_error` at 06:33:10 (`connection reset by peer`): provider
  transport reset; automatic retry recovered and intent #24829 completed.
- `[seed] could not parse a target host/IP` + early `[egress] out-of-scope host`
  warnings: APK task has no web target at creation; `mobile_pipeline`/assets
  discovery later auto-added `store.atom.com.mm`, `pay2.atom.com.mm`, etc. to
  task scope. Expected for upload-only APK tasks.
