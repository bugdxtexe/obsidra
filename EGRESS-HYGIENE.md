# Egress & browser-identity hygiene

How Outbound assessment traffic is made to look like ordinary consumer traffic, and how to
verify it. Layered, each with a proof you can run.

## 1. Exit IP rotation (Go gateway `cmd/egressgw` on `:18080`)

`cmd/egressgw` is a small Go HTTP proxy that forwards each request through the
next upstream proxy (see [`cmd/egressgw/README.md`](cmd/egressgw/README.md)
for the full reference). Upstreams are supplied through the environment at
startup, never through a file in this repo:

- `EGRESS_UPSTREAMS` (required): comma-separated `http://`, `https://`,
  `socks5://` or `socks5h://` upstreams, e.g. `socks5://127.0.0.1:19050` or
  `http://<user>:<pass>@<ip>:<port>`. An `https://` upstream is reached over a
  TLS-wrapped CONNECT, never plaintext.
- `EGRESS_AUTH_TOKEN` (**required**): the gateway refuses to start without it.
  Clients send it as the `Proxy-Authorization` password (any username; a
  `sticky-<key>` username still pins a session). Unauthenticated requests get
  `407`; the gateway's own credential is stripped before anything is forwarded
  upstream.
- `EGRESS_LISTEN` (default `127.0.0.1:18080`) and `EGRESS_COOLDOWN`
  (default `30`): seconds an upstream is skipped after a failure.
- `EGRESS_CANARY_URL` / `EGRESS_CANARY_INTERVAL` (optional; default 60s):
  probe every upstream through the canary URL and cool down exits that fail or
  answer like a WAF/geo block (403/429/451/503), not just dead ones.

Rotation is round-robin per request; a `sticky-<key>` proxy username pins a
session to one upstream. A failed upstream is cooled down for the cooldown
window (30s by default), and failed CONNECT/SOCKS5 attempts fail over to the
rest of the pool within the same request — except sticky sessions, which stay
pinned and error rather than silently moving to another exit. There is no hot
reload of the upstream list: changing `EGRESS_UPSTREAMS` means restarting the
gateway. When every upstream is cooling down the gateway **fails closed**
(`502`) rather than dialing a known-bad exit anyway.

Verify (with the gateway token as the proxy password):

```bash
for i in $(seq 1 8); do curl -sS -x http://127.0.0.1:18080 --proxy-user "sticky-a:$EGRESS_AUTH_TOKEN" https://api.ipify.org; echo; done | sort | uniq -c
```

## 2. Browser identity (User-Agent)

One canonical identity in `requestpolicy.DefaultAssessmentUserAgent`, a realistic pool in
`uapool`, and the same pool baked into the image at `/etc/obsidra/user-agents.txt` for the
`curl`/`wget`/python wrappers. The container files are shipped by `docker/deploy-overlay.sh`
so a binary-only redeploy can never leave a stale pool behind.

Every request passing through the recording proxy is sanitized by
`requestpolicy.SanitizeOutboundHeaders` immediately before it leaves:

- replaces missing, library-default, **HeadlessChrome**, scanner, and platform-named
  User-Agents with the assessment identity;
- rewrites `Sec-Ch-Ua*` headless brands to `Google Chrome`;
- strips `Via`, `Proxy-Connection`, and `X-Obsidra-*` leak headers.

Program-mandated researcher headers/suffixes (`applyHostPolicyHeaders`) are applied **after**
sanitization, so a program rule always wins.

`IsScannerUserAgent` matches what the shipped tools **actually emit**, not what they are
called: ffuf sends `Fuzz Faster U Fool v2.1.0-dev`, httpx/nuclei send
`<name> - Open-source project (github.com/projectdiscovery/...)`. A prefix-only check let a
live ffuf User-Agent reach a target; `requestpolicy/sanitize_test.go` pins these strings.

Verify:

```bash
docker exec obsidra-obsidra-1 curl -sS -k -x http://127.0.0.1:8788 \
  -A 'Fuzz Faster U Fool v2.1.0-dev' https://httpbin.org/headers
# expect a normal Chrome UA, no ffuf
```

## 3. Naming (accounts, files, payloads)

`account.GenerateHumanEmailLocal()` derives ordinary consumer local-parts
(`daniel.brooks412`, `hchen_83`, `mreed217`) instead of random alphanumeric tokens.
`agent.humanNamingGuidance` is appended to every agent system prompt (worker, planner,
main agent, auto, standalone pentest, mobile pentest) and bans scanner vocabulary
(`obsidra`, `pentest`, `hacker`, `poc`, `exploit`, `canary`, `ws-probe`, ...) in filenames,
form fields, comments, and headers, while requiring realistic everyday filenames.

## 4. Notification delivery guard

Outbound notification webhooks are dialed direct (environment proxies are
ignored, so `HTTP(S)_PROXY` cannot bypass the guard), and the destination is
checked **at dial time**, which also covers DNS rebinding. Loopback,
link-local (including the cloud metadata address), unspecified and multicast
destinations are refused unless `OBSIDRA_NOTIFY_ALLOW_LOCAL=1`. Private ranges
(RFC1918, CGNAT `100.64/10`, IPv6 ULA, `0.0.0.0/8`) are refused by default and
require the separate opt-in `OBSIDRA_NOTIFY_ALLOW_PRIVATE=1` — setting it does
not unlock loopback/link-local, which stays behind the ALLOW_LOCAL flag above.

## Verification suite

```bash
go test ./requestpolicy ./account ./agent -count=1     # identity + naming regressions
go test ./cmd/egressgw -count=1                         # gateway auth/failover regressions
go test ./... -count=1                                  # full suite
./docker/deploy-overlay.sh /tmp/obsidra-<version>       # image carries UA files
```
