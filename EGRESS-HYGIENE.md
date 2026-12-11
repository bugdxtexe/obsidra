# Egress & browser-identity hygiene

How Outbound assessment traffic is made to look like ordinary consumer traffic, and how to
verify it. Three layers, each with a proof you can run.

## 1. Exit IP rotation (Go gateway `cmd/egressgw` on `:18080`)

`cmd/egressgw` is a small Go HTTP proxy that forwards each request through the
next upstream proxy (see [`cmd/egressgw/README.md`](cmd/egressgw/README.md)
for the full reference). Upstreams are supplied through the environment at
startup, never through a file in this repo:

- `EGRESS_UPSTREAMS` (required): comma-separated `http://` or `socks5://`
  upstreams, e.g. `socks5://127.0.0.1:19050` or
  `http://<user>:<pass>@<ip>:<port>`.
- `EGRESS_LISTEN` (default `127.0.0.1:18080`) and `EGRESS_COOLDOWN`
  (default `30`): seconds an upstream is skipped after a failure.

Rotation is round-robin per request; a `sticky-<key>` proxy username pins a
session to one upstream. A failed upstream is cooled down for the cooldown
window (30s by default), and failed CONNECT/SOCKS5 attempts fail over to the
rest of the pool within the same request. There is no hot reload of the
upstream list: changing `EGRESS_UPSTREAMS` means restarting the gateway.
When every upstream is cooling down, `pick` still returns the selected one
anyway (fail-open) — there is no fail-closed mode; a request only fails once
failover has exhausted the pool.

Verify:

```bash
for i in $(seq 1 8); do curl -sS -x http://127.0.0.1:18080 https://api.ipify.org; echo; done | sort | uniq -c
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

## Verification suite

```bash
go test ./requestpolicy ./account ./agent -count=1     # identity + naming regressions
go test ./... -count=1                                  # full suite
./docker/deploy-overlay.sh /tmp/obsidra-<version>       # image carries UA files
```
