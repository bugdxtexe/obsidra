# VSPhone cloud-device auth resilience — design

## Intent

Stop Obsidra cloud-device provisioning from breaking when the VSPhone web session
token expires. The durable credential is VSPhone's account Access Key / Secret Key
(AK/SK), already used by the official VSPhone CLI and present in the device-agent
state. Obsidra must use it for device operations instead of depending on an
expiring browser login.

## Confirmed failure

- Obsidra's stored `mobile_vsphone_token` returns `code 2017 Login expired` from
  VSPhone (`POST /api/mobile/cloud/vsphone/list` -> HTTP 502).
- Device-agent logs `padAdb failed ... code=2017` for all 22 pads; all tunnels are
  expired/disconnected (`cloud_count=22`, `cloud_connected_count=0`).
- The direct VSPhone MCP still works because it runs the official CLI with AK/SK.
- Read-only/live probes confirmed AK/SK HMAC auth works for `/padApi/padInfo`,
  `/padApi/infos`, and `/padApi/adb`. `padApi/adb` returns fresh SSH command, key,
  and expiry (7-day TTL).
- Obsidra's doctor still recommends cloud runtime with zero connected devices
  because it ignores auth readiness.

## Approaches

1. **AK/SK HMAC primary + fail-closed guardrails (chosen).** Store AK/SK sealed in
   Obsidra, forward to device-agent, use AK/SK for pad ADB credentials and fleet
   reconciliation, and fail/skip cloud loudly when no usable auth exists.
2. **Automatically refresh the web login token.** Rejected: browser login/2FA
   automation is brittle and the token is the wrong dependency.
3. **Monitoring/fail-closed only.** Insufficient alone: explicit errors still
   require manual token replacement.
4. **Run the official CLI inside the Linux device-agent.** Rejected: installed
   VS-AI package is macOS; a sidecar adds deployment complexity versus calling
   the same AK/SK padApi endpoints directly.

## Design

### Credentials and persistence

- `mobile_vsphone_access_key` and `mobile_vsphone_secret_key` remain sealed secret
  settings in Obsidra. `mobile_vsphone_token` remains optional for web-console-only
  features.
- `POST /api/mobile/cloud/vsphone/sync` accepts and forwards token, user ID, AK,
  and SK to device-agent; it requires token OR AK/SK. Device-agent stores them in
  `0600` `vsphone_account.json` and never returns them.
- Existing AK/SK in device-agent state is migrated into Obsidra's sealed settings
  during rollout, then pushed back through sync so Obsidra is the source of truth.

### Device-agent

- Auth priority for ADB credentials: official CLI -> AK/SK `/padApi/adb`
  (`enable=true`, `expireMinutes=10080`) with `/padApi/openOnlineAdb` retry ->
  web token fallback. Fleet sync uses CLI -> AK/SK `/padApi/infos` (preserving
  existing region/tier metadata and adding missing pads) -> web token.
- `_has_vs_refresh_auth`, `auto_refresh_ready`, and health `vsphone_auto_refresh`
  count CLI, AK/SK, or token; health exposes `vsphone_pad_adb_auth`,
  `vsphone_aksk_configured`, `vsphone_web_token_configured`,
  `vsphone_login_expired`, and `vsphone_auth_error` without credential values.
- Global auth errors (2017/login expired/token expired) are not per-pad failures:
  no pad cooldown, record the auth error, short-circuit candidate loops. Device
  failures remain per-pad cooldowns.
- PadInfo enrichment uses AK/SK `/padApi/padInfo` when available, falling back to
  the web API only if configured.

### Obsidra server

- `/api/mobile/devices` reports accurate `vsphone_openapi_configured` (both AK and
  SK present) plus access-key/secret-key/token presence booleans; no secret echo.
- `/api/mobile/cloud/vsphone/list` and `/refresh` prefer AK/SK padApi calls and fall
  back to the legacy web token only when AK/SK is absent or fails.
- `mobile_doctor` propagates the device-agent auth fields and recommends cloud
  only when a device is connected OR (`cloud_count>0`, SSH available, and pad ADB
  auth is ready). An auth expiry adds an actionable blocking message.
- Web-console-only pcVersion controls remain token-backed; login expiry returns a
  clear error rather than pretending they are available.

### Operator UI

- Settings gets a VSPhone cloud auth card: User ID, Access Key, Secret Key inputs
  (password, never echoed), save, sync fleet, and live auth/fleet status
  (`ak/sk configured`, `web token configured`, connected/count, auth error).

## Non-goals

- No automated VSPhone browser login, token scraping, or credential extraction from
  the local VSPhone CLI.
- No change to Photon SMS read-only behavior or schema version (settings keys
  already exist; schema remains 83).
- No migration of every web-console-only pcVersion control; those remain explicitly
  web-token dependent.

## Verification

- Python device-agent tests: AK/SK padAdb preference and response parsing,
  openOnlineAdb retry, AK/SK fleet sync, CLI fallback, auth-error no-cooldown and
  short-circuit, health auth flags, no credential leaks, legacy token fallback.
- Go tests: settings/sync forwarding and no echo, list/refresh AK/SK fallback,
  doctor cloud recommendation gate, auth-expired blocking status.
- Web: TypeScript, mock contract/routes, Node tests, static build.
- Live: deploy app + device-agent; migrate AK/SK; sync; refresh/connect a device;
  verify `cloud_connected_count>0`, fresh `expire_at`, no 2017 on AK/SK path, UI
  status, and all tasks still paused.
