# Per-app VPN capture (Biaz P1-5)

**Status:** implemented, deployed and live-verified end-to-end for plain HTTP.
Commits: `bf42f81` (relay, `mobile_vpn` tool, device-agent second relay, compose
port, prompt/skill, tests) and `78506ca` (target-guard hardening, live-test
caveats, native probe helper). Deployed binary: version `78506ca`, sha256
`560aea4555eee103da58ff4b9da3822f977479354243cf858675c365c3251370`, health
`{"ok":true,"service":"obsidra","version":"78506ca"}`. Schema unchanged at 60.

This closes the last Biaz P1 capability gap from
`docs/biaz-gap-analysis.md` (P1-5). UiRunner (P1-6), the hosted reverse queue
(P1-7), evidence reconciliation (P1-8) and guard sealing (P1-9) landed in
`7754586`; see `docs/biaz-p1-batch2.md`.

## Topology

```text
target app (allowed package, own UID)
  -> companion VpnService (tun0 10.77.0.2/32, routes 0.0.0.0/0 + ::/0)
     userspace TCP stack; DNS/QUIC/IPv6 telemetry
  -> protected socket to 127.0.0.1:<port>  (adb reverse tcp:9090 tcp:9090)
  -> device-agent container second relay 127.0.0.1:9090 -> 172.17.0.1:9090
  -> host docker bridge publish 172.17.0.1:9090 -> Obsidra container :9090
  -> Obsidra mobilevpn.Relay (per-session token auth)
       plain HTTP: http.Client via recorder proxy 127.0.0.1:8788
       TLS MITM:   CONNECT <sni>:<port> to recorder proxy, then byte splice
       TLS opaque: direct tunnel to destination IP (no plaintext)
  -> go-mitmproxy recorder -> traffic index (traffic_get/traffic_search)
```

The relay also receives `BAIZ-EVENT` connections on the same port (status,
`tls_check`, packet counters/telemetry) and replies exactly `OK\n`; event `body`
is never stored or logged. The companion stops itself when the relay heartbeat
fails for ~15 s, so a server/relay outage cannot leave a silent VPN.

## Components

- **`internal/mobilevpn/relay.go`**
  - `Relay` accepts `BAIZ-TCP <token> <ip> <port>\n` and
    `BAIZ-EVENT <token> <b64url-json>\n` using `protocol.go`'s bounded parser.
  - Sessions are registered explicitly with a 64-hex token before use
    (`Register`); unknown/malformed tokens are closed without a reply. The
    token is never logged.
  - Plain HTTP: `http.ReadRequest` loop forwarded through the recorder proxy so
    exchanges are recorded by go-mitmproxy; hop-by-hop proxy headers stripped.
  - TLS: first byte `0x16`; SNI parsed without consuming bytes. `MITM` mode
    opens `CONNECT <sni-or-ip>:<port>` to the recorder proxy and splices bytes;
    opaque mode dials the destination directly (app works, TLS not decrypted).
  - Destination policy (`DefaultTargetAllowed`): netguard hard blocks for
    loopback/private/link-local/CGNAT/metadata and their hostnames, checked on
    the packet destination IP **even when a public SNI is present** (an opaque
    tunnel must not dial a private IP behind public SNI), on the SNI host, on
    `Host`, and on an absolute-request URL host.
  - Connection cap 128, 60 s HTTP client timeout, 45 s response-header timeout,
    debug logging only via `Config.Logf` (`OBSIDRA_MOBILE_VPN_DEBUG=1`); never
    logs tokens/payloads.
- **`server/mobile_vpn.go`**
  - `mobile_vpn` tool actions `start|stop|status`, params `serial`, `package`,
    `mode` (`auto|mitm|opaque`), `network` (default true), `session_id`,
    `task_id`.
  - `start` is idempotent for a live serial/package; ensures/verifies the
    companion, creates a token+session, adds `adb reverse` for the device port
    (default 9090), best-effort `cmd appops set ... ACTIVATE_VPN allow`, starts
    `com.baiz.capture/.ConfigActivity` with the config, and waits up to 11 s for
    the first `ready` heartbeat. A visible `com.android.vpndialogs` focus is
    reported as `awaiting_consent` (approve and poll `status`); any other
    non-ready state returns `starting` with a note.
  - TLS mode: `auto` uses MITM only when the recorder CA hash is found in
    `/apex/com.android.conscrypt/cacerts/<hash>.0` or
    `/system/etc/security/cacerts/<hash>.0` (read-only check), otherwise opaque;
    explicit `mitm` warns when the CA is not detected.
  - `stop` calls the companion's token-checked stop action, waits ≤8 s for
    `stopped`, removes the reverse rule and revokes the token. `mobile_shutdown_device`
    also stops VPN sessions for the serial; device-agent release force-stops the
    companion and removes its staging APK.
  - Event validation: `session`/`target` in events must match the registered
    session/package; only status/counters are retained.
  - Relay starts lazily on first `mobile_vpn`/`mobile_doctor` use per data dir,
    binds `OBSIDRA_MOBILE_VPN_LISTEN` (default `0.0.0.0:9090`), and is closed in
    `Manager.Close` before the recorder/store close. Device port override:
    `OBSIDRA_MOBILE_VPN_DEVICE_PORT` (default 9090).
- **`mobile_ensure_device`** gained `vpn_capture` (bool), `vpn_mode`,
  `vpn_network`: after provisioning it starts VPN capture for the target package
  and appends the status (a VPN failure does not discard the ready device).
- **`mobile_doctor`** exposes `vpn_capture` (relay listen/sessions +
  `agent_reported.proxy_relay_vpn` from device-agent `/health`) and includes
  `proxy_relay_vpn` under `host_device_agent`.
- **Device-agent** (`tools/device-agent/device_agent.py`): second `ProxyRelay`
  on `127.0.0.1:9090 -> 172.17.0.1:9090` (`OBSIDRA_MOBILE_VPN_RELAY_PORT`,
  `OBSIDRA_MOBILE_VPN_HOST_PORT`, `OBSIDRA_MOBILE_VPN_UPSTREAM`,
  `OBSIDRA_MOBILE_VPN_RELAY=0` to disable), reported as `proxy_relay_vpn`.
- **Compose** (`docker-compose.yml`): publishes `172.17.0.1:9090:9090` and
  `127.0.0.1:9090:9090`; the relay token is still required per session.
- **Prompt/skill/handoff**: `agent/promptcatalog.go`, `server/mobile_agent.go`
  handoff and `skills/android-pentesting/SKILL.md` describe `mobile_vpn`, the
  consent flow, modes, and the live-tested caveats below. Existing DB prompt is
  upgraded to v8 via `mobile_pentest_vpn_caveats_v1` only for the untouched
  default; new DBs seed the updated text directly.
- **Probe helper** (`tools/mobile-vpn-probe/`): minimal native
  `HttpURLConnection` Activity built with the image's smali/aapt/apksigner
  (no Gradle/SDK); used for the live end-to-end test and reproducible later.

## Live verification (2026-12-16 UTC)

- **Deploy/wiring**: binary `78506ca` running (sha matches); container publishes
  `172.17.0.1:9090` + `127.0.0.1:9090`; device-agent authenticated health shows
  `proxy_relay` and `proxy_relay_vpn` both running (listen 9090 -> 172.17.0.1:9090).
  `mobile_vpn` row seeded with `agents=["auto","worker","mobile_pentest"]`,
  `deferred=false`; flags `mobile_vpn_tool_v1=true`,
  `mobile_pentest_vpn_caveats_v1=true`; prompt v8 contains `com.android.shell`
  and `WebView/Chrome`; skill `/app/skills/android-pentesting/SKILL.md` sha256
  `3ca14455…` matches local.
- **Live capture**: leased cloud pad `ACP2509293QD0WT2` (Android 13, serial
  `localhost:50489`); installed the companion (sha256 `d7dec071…31fc27`) and
  the native probe APK; AppOps `ACTIVATE_VPN=allow`; started the VPN for
  `com.obsidra.vpntest` (`network=true`). The shipped relay code was run as a
  harness inside the device-agent container on `127.0.0.1:9095` (adb reverse
  `tcp:9095 tcp:9095`, proxy `http://172.17.0.1:9088`) because no active
  agent/LLM task was available to invoke `mobile_vpn` directly; the container
  relay listener was not exercised through the production tool in this window
  (tool lifecycle is covered by fake-adb tests).
  - Status: `kind=status state=ready` every 3 s, plus `dns_metadata` and
    `tcp_packet` events from the probe.
  - Relay: `RELAY tcp http target=172.66.147.243:80`,
    `RELAY http forwarded GET http://example.com/?obsidra_vpn_probe=1797369832 -> 200`.
  - Probe logcat: `ObsidraProbe: probe_status=200`.
  - Traffic index: `(1797369833, example.com, GET,
    http://example.com/?obsidra_vpn_probe=1797369832, 200)` — captured through
    the VPN, not the device `http_proxy` (which was unset).
  - Cleanup: VPN stop action returned, probe uninstalled, companion
    force-stopped, reverse removed, lease released, harness/probe staging
    removed; final `leases 0`, no adb devices attached.
- **Unit/integration**: `internal/mobilevpn` tests cover HTTP forwarding through
  a fake recorder proxy, event auth/OK, blocked targets, TLS CONNECT with SNI
  splice, opaque tunnel, SNI parser, and private-IP-behind-public-SNI refusal;
  `server` tests cover start/idempotency, awaiting-consent detection, adb
  command/config/reverse/stop/revocation with fake adb, input validation and
  capture-off refusal; device-agent tests cover `vpn_relay_config` (43 tests
  OK). Full `go test ./... -count=1` passed **after** `78506ca`, EXIT 0
  (`/tmp/fulltest-vpn-hardening.log`). Real JADX/UiRunner live checks are in
  `docs/biaz-p1-batch2.md`.

### Findings from live testing (fixed in `78506ca` / documented)

1. **Do not target `com.android.shell` on cloud devices.** adbd runs under UID
   2000, the same UID as `com.android.shell`. Adding only that package to the
   VPN routed the ADB/VSPhone control connection into the tunnel: adb went
   offline, the `adb reverse` rule disappeared, and the VPN stopped after the
   15 s heartbeat. On Android 15 the pad also dropped/reconnected adb right after
   ConfigActivity started. Target the app's own package (or a native probe app).
   `mobile_vpn start` now attaches a warning note when `package ==
   com.android.shell`.
2. **Chrome/WebView pages can bypass per-app VPN.** Chrome (`com.android.chrome`)
   and htmlviewer (`com.android.htmlviewer`) loaded pages while the VPN only saw
   `unsupported_ipv6` probes from the allowed UID. Their network I/O runs in
   other UIDs (WebView provider `com.google.android.webview`, isolated/network
   service processes), which per-app `addAllowedApplication` does not route.
   Native/in-process stacks (the probe) are captured; do not claim a WebView/
   Chrome page was captured just because the VPN is up — verify in traffic.
3. **IPv6 is dropped and only reported.** The companion routes `::/0` to the
   VPN and reports `unsupported_ipv6`, so IPv6-only endpoints/attempts fail and
   are not captured; IPv4-capable endpoints fall back. QUIC/non-DNS UDP is
   dropped; DNS/53 metadata is allowed with `network=true` (the live test showed
   DNS resolution and `dns_metadata`).
4. **Cleartext HTTP in a probe app needs `usesCleartextTraffic=true`** on modern
   Android; the helper sets it. The first probe attempt was blocked by the
   platform cleartext policy before any VPN packet was sent.
5. **Recorder proxy hangs on an unreachable IP target** (`34.223.124.45` timed
   out at the relay's 45 s header timeout); the probe uses hostname
   `example.com` (resolved on-device via the VPN DNS passthrough), then both
   device and recorder reach it. Relay logs an HTTP forward error on timeout and
   closes; the probe surfaces `probe_error`.
6. **The live DB's `tools.description` for `mobile_vpn` is still the original
   seed text** (`SeedTool` does `ON CONFLICT DO NOTHING`); the caveats are live
   in prompt v8, the skill, `mobile_vpn` start notes and tool results. New
   databases seed the updated description. A one-shot description migration was
   not added.

## Limitations and residual risks

- **No live TLS trust probe.** Biaz runs a TLS challenge through the companion
  and uses it to classify trust; this port approximates trust by checking that
  the recorder CA hash exists in the system store. Pinned apps still fail
  interception until unpinned by hook; apps with an untrusted CA in `mode=mitm`
  lose HTTPS; `auto` falls back to opaque when the CA is absent. **HTTPS MITM
  was not live-tested** (only unit-tested TLS CONNECT/SNI/splice); plaintext
  HTTP was live-verified.
- **IPv6, QUIC and non-DNS UDP are not captured** (blocked by design); UDP/53
  is allowed but only DNS metadata is reported, not full DNS payloads.
- **Per-UID coverage:** native/in-process HTTP clients are covered; WebView
  providers, Chrome network services and other multi-UID apps may bypass; no
  multi-package allowlist exists yet (Biaz is also single-package).
- **Cloud ADB caveat:** capturing `com.android.shell` can cut cloud ADB (see
  finding 1). Local emulator/USB devices where adbd does not depend on device
  network may tolerate it; prefer the target app package everywhere.
- **Sessions are in-memory only.** A server restart loses session records; the
  companion self-stops when heartbeats fail (~15 s) but the adb reverse rule may
  linger until `mobile_shutdown_device` or device-agent release cleanup. No
  persistent VPN journal/re-attach or startup reconciliation is implemented.
- **SSRF/Host:** destination IP and lexical host are checked, but a public
  hostname in `Host`/SNI that resolves to a private address at the recorder is
  not DNS-verified here; the recorder remains the upstream dialer. The relay is
  token-authenticated and reachable only through the docker bridge publish /
  adb reverse, not the public internet.
- **Consent:** AppOps `ACTIVATE_VPN allow` worked on the tested cloud pads;
  when it does not, `awaiting_consent` is detected via window focus and the
  agent must tap the system dialog (UiRunner targets only
  permissioncontroller/packageinstaller dialogs, so `vpndialogs` may require
  MCP/input or manual approval). That path is unit-tested with fake adb, not
  live-tested.
- **Prompt/tool description:** existing DBs only got the prompt caveat
  migration; `tools.description` and `mobile_doctor.companion.note` live rows
  may retain earlier text until a fresh DB or manual tool edit.
- **No live agent call:** the production `mobile_vpn` tool was not invoked by a
  running agent/LLM in this window; its lifecycle and config were verified by
  unit tests with fake adb, while the relay/forwarding path was live-verified
  through the harness. Production wiring ports are deployed and verified
  (`ss`, compose publish, device-agent health).
- **Operational:** relay binds `0.0.0.0:9090` inside the container, published on
  `172.17.0.1`/`127.0.0.1`; it is not exposed publicly, but any process on the
  host/docker bridge can connect (token required). Token/config travel to the
  companion via `am start --es config` (visible in device process args while
  Starting; 64-hex session token, revoked on stop).

## Deployment record

- Code commits: `bf42f81`, `78506ca` (this repo).
- Build: `OBSIDRA_SKIP_FRONTEND=1 ./build.sh --target linux/amd64` -> version
  `78506ca`, sha256 `560aea45…`; `scripts/deploy-remote.sh` swapped
  `/app/obsidra`, backup
  `/home/research/obsidra-incoming/obsidra.backup-20261215T213042Z`, health 200,
  running sha matches.
- Remote compose patched from backup
  `/home/research/obsidra/docker-compose.yml.bak-vpn-20261215T205030Z`; Obsidra
  container recreated once to publish 9090 (then new binary deployed).
- Device-agent: `/app/device_agent.py` backed up as
  `/home/research/obsidra-incoming/device_agent.py.bak-vpn-*`; updated file
  copied in; container restarted; health reports both relays.
- Skill synced into `/app/skills/android-pentesting/SKILL.md` (sha256
  `3ca14455…`); prompt upgraded to v8; no schema migration (60).
- No active tasks/leases during deploy; final state: leases 0, adb devices empty,
  device-agent healthy.

## Follow-up candidates

- Live trust probe + end-to-end HTTPS MITM test with
  `bootstrap_mitm=true` and a pinned/unpinned target.
- Persistent session journal with startup reconciliation (adb reverse/VPN
  cleanup) and server-restart status recovery.
- Multi-UID support or guidance/tooling for WebView/Chrome apps; optional
  `target` allowlist in companion config.
- IPv6 policy choice (drop vs limited capture), QUIC handling, and a
  `com.android.shell` hard guard for cloud devices in `mobile_vpn`.
- One-shot tool-description migration for existing DBs; doctor companion note
  refresh.
- Live tool invocation in an agent task (ensure/vpn/doctor/shutdown) once a
  task is active.
