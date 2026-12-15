# Task 84 mobile capability assessment — static vs dynamic (2026-12-16)

Question: task 84 (`/function/tasks/detail/?id=84`) shows our mobile pentesting
capability as weak or good? Short answer: **static mobile app analysis and
mobile-to-API chaining were strong; dynamic on-device testing was weak in that run
— mostly because the capture/proxy path was broken, not because the agent could
not drive a device.** The Biaz comparison below lists what was stolen to close
that gap and what is still missing.

## What actually ran in task 84

Task 84 (AtomStore 90.17.1 staging APK, package `mm.com.atom.store.staging`) ran
08:09–10:13 UTC. It ended `timeout`; 10 findings, 66 intents, 319 facts, 89 hints.

The dedicated mobile-pentest agent **did run**, in four task-triggered
conversations — this is separate from the `worker`/`planner` activity rows:

| Conversation | Trigger | Window (UTC) | Activity rows | Outcome |
|---|---|---|---|---|
| 719 | auto mobile dispatch at task start | 08:09:25–08:29:56 | 708 | Provisioned a cloud device (`localhost:49827`, Infinix X689B, Android 11); on-device login with test SIM + OTP confirmed and UI automation worked; `mobile_pipeline` ran; no confirmed client-side finding; `mobile_ensure_device` 2 uses / 0 errors |
| 737 | `request_mobile_pentest` | 09:26:36–09:45:59 | 758 | Device provisioning already failing (7/7 `mobile_ensure_device` errors); static-only reverse of deep links, `TPayWebViewController` paymentResponse interception/substring match/HMAC; 3 hints |
| 746 | `request_mobile_pentest` | 09:58:51–10:08:50 | 110 | Static-only; device path blocked; 1 hint |
| 748 | `request_mobile_pentest` | 10:05:51–10:20:14 | 577 | Static-only re-verification; one mobile tool call + static Bash/Read/traffic review; 1 hint |

Mobile-lane hints: `25047` (conv 719: on-device login + proxy caveats),
`25599`–`25601` (conv 737: corrected DeeplinkActivity/exported premise,
TPayWebViewController analysis, device blocker), `25805` (conv 746), `25828`
(conv 748). The only confirmed writing from this lane is **static analysis +
on-device login**, not a confirmed client-side exploit.

### Findings are API/backend, not client-side

All 10 findings (`#284`–`#293`) are backend/API or business-logic issues:
Pay2 signing secret, APK-embedded X-Signature HMAC, eSIM activation QR/PUK
disclosure, whitelist substring oracle, eSIM order reassignment, link-account
static OTP/inherit token, TransactionToken padding oracle, unauthenticated
`attempt=60` settlement, inherit-token balance takeover, `device/list` static
OTP. The APK work fed them (endpoint/schema recovery, static secrets, deep-link
and WebView analysis) but **no client-side-only finding was confirmed on a
device**.

## Why dynamic was weak — evidence

- `mobile_ensure_device`: **21 uses, 21 errors**; `android_stealth_browse`: 3/3
  errors; `mobile_doctor`: 18 uses (1 error). All 21 provisioning
  failures pre-date the `a4b1e4f` device-agent fix (task 84 ended before the
  10:20 deploy); the first device session did succeed at 08:29.
- **Traffic capture was structurally broken**, even while the first device was
  alive. Conv 719 found the app traffic did not reach the recorder: the device
  `adb reverse tcp:8788` terminated CONNECT with EOF and `host.docker.internal:8788`
  was refused. Root cause found 2026-12-16:
  - the Obsidra recorder listens on container `:8788`, published as host
    `127.0.0.1:9088` (not host `:8788`), and
  - the adb server runs inside the `obsidra-device-agent` container
    (`172.17.0.1:5037`), so `adb reverse ... tcp:8788` targets the
    **device-agent container's** `127.0.0.1:8788`, where nothing listened; even
    `tcp:9088` would only reach the device-agent container, not the Docker host.
  - `adb reverse` cannot take a host/IP target (verified: `Invalid destination port`),
    so a relay inside the device-agent container is required.
- The Frida hook library ported in P0 was embedded in the binary but never
  exported to a path in the running container; no agent used a Frida hook in
  task 84 (`frida_server_cached: null` in doctor output; zero Frida tool rows).
- Remote `mobile_list_remote_devices` failed in the container (`dbus-launch` /
  keyring unavailable); the VSPhone cloud fleet path works, so this is secondary.
- The static route table lacked the owning component/autoVerify/pathPattern and
  classified `targetSdk >= 31` intent-filter components as exported by default;
  the mobile lane had to correct the DeeplinkActivity premise by hand.

## Verdict

- **Static mobile analysis: good.** Deterministic `mobile_pipeline` (manifest,
  DEX class index, exported/deep-link surface, endpoints, secrets fingerprints,
  Hermes/JS bundles) plus jadx/apktool/Ghidra gave the API team the app's
  endpoints, signing secrets and flow contracts. Mobile-to-API chaining found
  real high/critical eSIM/ATO issues.
- **Dynamic on-device testing: weak in task 84.** One device session proved UI
  login only; later sessions were blocked by device-agent availability; app
  traffic could not reach the recorder because of the port/relay bug; Frida
  hooks were not usable from the deployed binary; runtime deep-link confirmation
  had no first-party tool.
- **After this pass (2026-12-16), the dynamic chain is verified working
  end-to-end**: cloud device → `adb reverse tcp:8788 tcp:9088` → device-agent
  `ProxyRelay` (container `127.0.0.1:9088`) → host-published recorder
  `172.17.0.1:9088` → Obsidra traffic index. Live self-test with a leased cloud
  pad captured `GET http://example.com/obsidra-capture-selftest-2` status 404 as
  exchange `1797359014091183332-1`; lease released (0 leases).

## Biaz steal batch implemented

See `docs/biaz-gap-analysis.md`. Biaz (`https://github.com/Seren0721/Biaz`, AGPL-3.0;
Obsidra is also AGPL-3.0) was already the basis for P0 (Frida lifecycle + DEX
class index + hooks). This pass adds P1-lite:

1. **Captured recursion fix** — reverse target wired to the device-agent relay
   (default 9088), host recorder published on `172.17.0.1:9088`; deterministic
   `mobile_doctor.capture` diagnostics adapted from Biaz's capture doctor/diagnosis.
2. **Frida hooks exported** to `/app/data/mobile/frida-scripts/` with sha256 in
   `mobile_doctor.frida_hooks`, so the deployed binary can actually load them
   (`frida -H ... -l <path>`); Biaz's device-hook lifecycle idea adapted to the
   existing P0 library.
3. **Runtime deep-link probe** (`mobile_deeplink_probe`) — runs quoted
   `am start -W -a VIEW -d <uri> [-n component]` on the leased serial and reads
   the top resumed activity; static `DeepLink` now carries `component`,
   `auto_verify`, `path_prefix`, `path_pattern` (Biaz `DeepLinkRoute` shape),
   and `targetSdk >= 31` export-default semantics are fixed.
4. **Static+dynamic skill/prompt workflow** — android-pentesting and
   mobile-runtime-instrumentation now point at the exported hooks, the runtime
   probe, and the corrected capture diagnosis; the mobile agent prompt is
   upgraded via a one-shot migration.

## Not stolen yet (honest gaps)

- **VPN capture companion + UiRunner** (P1-5/6) and **hosted reverse queue**
  (P1-7): these were open when task 84 was assessed; they landed later in
  `7754586` (UiRunner, reverse queue, reconciliation, guard sealing + companion
  bundle) and `bf42f81` (per-app VPN relay/lifecycle). See
  `docs/biaz-p1-batch2.md` and `docs/biaz-vpn-capture.md`.
- Evidence-ID restoration at report time (P1-8) and guard sealing (P1-9) also
  landed in `7754586`; five-chapter report + DOCX (P1-10), verified app-store
  acquisition (P2-11), and the P2 items remain open.
- Remote mobile MCP keyring/dbus login inside the container.

## Deployment and live verification (commit `40b3798`)

- Built `40b3798` (`43341a76abbca73014c5ec474f596ebe87e7b5664adf1c6cbf3dd972f22c9f9e`),
  deployed to `/app/obsidra`; live `/api/health` reports version `40b3798`, running
  sha256 matches the local build.
- Remote compose was backed up and patched to add
  `172.17.0.1:9088:8788` alongside `127.0.0.1:9088:8788`; the Obsidra container
  was recreated to apply the mapping and the new binary copied/restarted through
  `scripts/deploy-remote.sh` (the image's baked binary is older; a recreate needs
  the binary copy again). Updated mobile skills were synced through the
  root-owned `/app/skills` bind mount and verified by sha256.
- Live checks after deploy: version `40b3798`; `mobile_pentest_biaz_p1_v1=true`,
  `mobile_deeplink_probe_tool_v1=true`, tool `mobile_deeplink_probe` bound to
  `worker`/`mobile_pentest`; mobile prompt migrated (contains
  `mobile_deeplink_probe`); hooks at `/app/data/mobile/frida-scripts/` with
  sha256 (`network-observer` `a2d0b558…`, `okhttp-unpin` `7441bf05…`,
  `trustmanager-unpin` `3dcd6115…`); device-agent health reports
  `proxy_relay {running: true, listen: 127.0.0.1:9088, upstream: 172.17.0.1:9088}`;
  RTC still `ok:true` (44-char token); leases 0; `active_unpaused=0`; task 85
  still paused; `/` 141G free.
- Capture self-test was run with a leased cloud pad (`localhost:55127`,
  ACP69Q91DPX2QE6F): rule `tcp:8788 tcp:9088`, `http_proxy=127.0.0.1:8788`,
  device `curl` through the proxy returned HTTP 404 from example.com, and the
  exchange landed in the traffic index as `1797359014091183332-1`. The lease was
  released afterwards (0 leases, no adb devices).
