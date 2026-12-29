# VSPhone AK/SK Auth Resilience Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** Make Obsidra VSPhone cloud-device provisioning independent of expiring web login tokens using sealed AK/SK auth, with fail-closed visibility and operator controls.

**Architecture:** Extend the Python device-agent to prefer AK/SK HMAC (`padApi/adb`, `openOnlineAdb`, `padApi/infos`, `padApi/padInfo`) over the web token and classify global auth failures without pad cooldowns. Wire sealed AK/SK settings from Obsidra into device-agent sync, fix doctor/status logic, and expose configuration/status in Settings.

**Tech Stack:** Go server, Python device-agent, Next.js/TypeScript UI, PostgreSQL settings.

**Spec:** `docs/superpowers/specs/2026-12-29-vsphone-aksk-auth-design.md`

## Global Constraints

- Never echo VSPhone token, AK, SK, SSH key, or ADB credentials in responses, logs, tests, UI, or command output.
- Schema stays version 83; use existing sealed settings keys `mobile_vsphone_access_key` and `mobile_vsphone_secret_key`.
- Keep legacy web-token fallback for web-console-only operations.
- Do not disturb paused tasks or send/send-SMS behavior.

## Review Focus

- Global `code 2017` auth failure across all pads must not put pads into cooldown or recommend cloud with zero connected devices.
- Missing/partial AK/SK (only access key set) must not be reported as configured and must fail closed.
- AK/SK padAdb response shape is `data: {command,key,expireTime}`; CLI/web responses may be list or dict and must parse both.
- Secrets must stay sealed in Obsidra and `0600` in device-agent; sync responses and status must never echo them.
- Existing device metadata (region/tier) must survive AK/SK fleet reconciliation when `/padApi/infos` omits those fields.

---

### Task 1: Device-agent AK/SK provisioning, fleet sync, and auth guardrails

**Files:** `tools/device-agent/device_agent.py`, `tools/device-agent/test_device_agent.py`, `tools/device-agent/test_device_agent_auth.py`

**Interfaces:**
- Produces: `_vs_api_credentials()`, `_vs_v2_post(path, body, timeout)`, `_vs_api_adb_from_aksk(pad_code)`; health keys `vsphone_pad_adb_auth`, `vsphone_aksk_configured`, `vsphone_web_token_configured`, `vsphone_login_expired`, `vsphone_auth_error`; `sync_vsphone_fleet` accepts `access_key`, `secret_key`.

- [ ] Add failing tests for AK/SK padAdb (dict/list response), openOnlineAdb retry, AK/SK infos fleet merge preserving metadata, auth-error no-cooldown/short-circuit, health auth fields, and legacy token fallback.
- [ ] Implement AK/SK padAdb preference (CLI -> AK/SK -> token), AK/SK fleet reconciliation with metadata preservation, AK/SK padInfo enrichment fallback, and credential persistence from sync.
- [ ] Implement global-auth classification (`2017`/login expired/token expired), no pad cooldown for global auth errors, auth error state/health fields, and short-circuiting candidate loops.
- [ ] Run `python3 -m unittest test_device_agent.py test_device_agent_auth.py` in `tools/device-agent`; commit.

### Task 2: Obsidra server sync/status/list/refresh/doctor

**Files:** `server/mobile_cloud_api.go`, `server/mobile_cloud_api_test.go`, `server/mobile_tools.go`, `server/mobile_tools_test.go`

**Interfaces:**
- Produces: a Go VSPhone AK/SK padApi client (`vsphoneAKSKPost`) used by list/refresh; `GET /api/mobile/devices` auth booleans; `/api/mobile/cloud/vsphone/sync` forwarding all four credential fields; doctor `recommended_runtime` gate and auth blocking; device-agent health propagation.

- [ ] Add failing tests: sync forwards AK/SK and no echo; list/refresh prefer AK/SK and fall back on token expiry; doctor does not recommend cloud when `cloud_connected_count=0` and pad-adb auth is not ready, and blocks with expired-login message; status booleans correct for partial AK/SK.
- [ ] Implement Go AK/SK signer + padApi list/adb parsing, sync requirements/forwarding, status booleans, doctor propagation/gating, and auth-expired error wording.
- [ ] Run targeted Go tests, then full relevant packages; commit.

### Task 3: Settings UI and mocks

**Files:** `web/src/components/vsphone-auth-card.tsx`, `web/src/app/(main)/system/settings/page.tsx`, `web/src/lib/api.ts`, `web/src/lib/types.ts`, `web/src/lib/mock/handler.ts`, `web/src/lib/mock-contract.test.mjs`

**Interfaces:**
- Consumes `api.mobile.devices()`, `api.mobile.saveSettings()`, `api.mobile.syncFleet()`.
- Produces VSPhone auth settings card (User ID, Access Key, Secret Key password fields; save; sync fleet; auth/fleet status, auth error), mock coverage for these routes.

- [ ] Add card and types/status fields; add mock handlers/contract rows.
- [ ] Run `npx tsc --noEmit`, Node tests, and `npm run build:static`; commit.

### Task 4: Deploy, migrate AK/SK, verify cloud reconnect

**Files:** deployment scripts/remote state only; no code changes expected.

- [ ] Build Linux Obsidra binary and static web; deploy app to `research`.
- [ ] Build/recreate `obsidra-device-agent` image/container with the updated `device_agent.py` while preserving token, mounts, and ports.
- [ ] Read existing AK/SK from device-agent state on remote into a mode-600 temp payload; PUT them into Obsidra `/api/mobile/settings` (no echo), run `/api/mobile/cloud/vsphone/sync`, and confirm device-agent state + health auth flags.
- [ ] Refresh/connect one device via AK/SK, verify fresh expiry and `cloud_connected_count>0`, no 2017 errors on AK/SK path, UI served, tasks still paused. Clean temp files.
