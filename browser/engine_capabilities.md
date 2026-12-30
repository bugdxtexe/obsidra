# Engine capabilities — probed from the real artifacts (Task 0)

Everything below was measured against the local artifacts on 2026-11-19 (private docker
networks, no published ports, no external requests). This is the reference for the
LaunchPlanners (Tasks 1-2) and the endpoint wiring (Task 3). Reproduce with the commands
in each section.

## Obscura (docker engine, digest-pinned)

Image: `h4ckf0r0day/obscura@sha256:e70c2abc925f2194c9338762075432c69328032cae220d77393f1495e90c601a`
(arm64, `obscura 0.2.7`). The runtime launcher already refuses tag references — the digest
is the only accepted form.

### CDP server (the obscura-cdp backend)

```
docker run ... -e OBSCURA_CDP_TOKEN=<>=32-byte token> \
  h4ckf0r0day/obscura@sha256:... serve --host 0.0.0.0 --port 9222
```

- **Auth is mandatory for non-loopback exposure**: without `OBSCURA_CDP_TOKEN` the engine
  exits with "refusing to expose CDP without authentication; set OBSCURA_CDP_TOKEN to at
  least 32 bytes". The token is the CDP bearer.
- `GET /json/version` **without** `Authorization: Bearer <token>` → `HTTP 401 {"error":"authentication required"}`.
- `GET /json/version` **with** the bearer → exactly the shape `ObscuraCDPBackend.fetchVersion`
  parses:

  ```json
  {"Browser":"Chrome/145.0.0.0","Protocol-Version":"1.3",
   "User-Agent":"Mozilla/5.0 (X11; Linux x86_64) ... Chrome/145.0.0.0 Safari/537.36",
   "V8-Version":"14.5.0.0","WebKit-Version":"537.36",
   "webSocketDebuggerUrl":"ws://<the-host-the-client-dialed>:9222/devtools/browser"}
  ```

  **The WebSocket URL echoes the host:port the client dialed** — so the server must dial the
  discovery endpoint with the same host it will use for the WebSocket (dial by container
  name on a shared network, or by 127.0.0.1 with a published port; never mix).
- `GET /json` lists page targets (`ws://.../devtools/page/<id>`); one `about:blank` page
  exists at startup.
- `Page.startScreencast` / `Page.screencastFrame` / `Page.screencastFrameAck` were
  verified live against the pinned engine: frames arrive as base64 JPEG and each
  frame must be acknowledged before the next is emitted. The live console uses this
  event-driven path and keeps screenshot polling as a fallback.
- Global flags relevant to the planner: `--user-agent`, `--proxy`, `--stealth`,
  `--obey-robots`, `--storage-dir`, `--v8-flags`, `--font-dir`, `--quiet`,
  `--allow-private-network` (**default deny** — loopback/RFC1918/link-local are refused
  unless explicitly passed; keep it that way except for authorized lab targets).
- `serve`-specific: `--host` (default 127.0.0.1 — pass 0.0.0.0 in a container),
  `--port` (default 9222), `--workers`, `--max-connections` (default 128, refuses beyond),
  worker recycling (`--worker-max-rss`, `--worker-max-age`, `--worker-drain-timeout`),
  **`--ready-file <path>`** (atomically publishes the bound address after V8 init — use this
  for readiness instead of polling), and `--allow-file-access` (**default OFF**: a CDP client
  cannot navigate to file:// — keep it off).

### MCP server (the obscura-mcp backend)

```
docker run ... -e OBSCURA_MCP_TOKEN=<>=32-byte token> \
  h4ckf0r0day/obscura@sha256:... mcp --http --host 0.0.0.0 --port 3000
```

- `initialize` → `serverInfo {"name":"obscura-mcp","version":"0.2.7"}` (NOT "obscura" — the
  old name-keyed compat branch was dead code; fixed in 477c018).
- `notifications/initialized` → HTTP 200 with body
  `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}}`,
  connection stays alive (keep-alive). The client now tolerates this for every server.
- Bearer auth on `/mcp`, same 32-byte minimum rule.

## Playwright MCP (local engine)

Binary: `playwright-mcp` (the Dockerfile-pinned global install, `Version 0.0.83`; the
seeded `browser` MCP row now commands this binary — 11c92d8).

- HTTP serving: `--port <P>` (SSE transport) with `--host <H>` (default localhost). **There
  is no auth token**: the boundary is binding to 127.0.0.1 and never exposing the port —
  the local launcher must not publish it.
- Identity/behavior flags: `--user-agent <ua>` (supported — the seeded UA argument is
  valid), `--headless`, `--no-sandbox` (required in the root container), `--proxy-server
  <url>`, `--proxy-bypass`, `--viewport-size`, `--isolated`, per-lease profile via
  `--user-data-dir <path>`, session restore via `--storage-state <path>`, and
  `--ignore-https-errors`, which travels with `--proxy-server`: the capture proxy
  re-signs TLS with its own CA and Chromium reads neither NODE_EXTRA_CA_CERTS nor
  SSL_CERT_FILE for page requests, so a lane given only the proxy fails every HTTPS
  navigation with `net::ERR_CERT_AUTHORITY_INVALID` (measured against 0.0.83: same page,
  200 with the flag).
- `--allowed-origins` / `--blocked-origins` exist but the tool's own help states they "do
  not serve as a security boundary and do not affect redirects" — wire them as defense in
  depth from the task scope, never as the boundary (spec agrees).
- `--allow-unrestricted-file-access` exists and is **off by default** (file:// blocked,
  filesystem limited to workspace roots) — keep it off.

## Topology (decided; consumed by Tasks 1-3)

- **Docker server (compose)**: engine containers join the server's docker network
  (config-provided name; `obsidra_default` for this compose project). The server dials the
  engine by container name and port; Obscura's WebSocket URL then advertises that same
  host. The engine reaches the capture proxy by the server's service name (`obsidra:8788`
  in compose) or `127.0.0.1:8788` in native mode — the proxy URL handed to the engine must
  match where the proxy actually listens relative to the engine.
- **Native server + docker engine**: the launcher publishes `127.0.0.1:<ephemeral>:<container
  port>`; the server dials 127.0.0.1 (the WS URL echoes it). Ephemeral publishing keeps
  per-lease isolation without port math.
- **Local engine (playwright-mcp)**: bind 127.0.0.1 only, port allocated per lease.
- Tokens travel only through `--env-file` (0600 temp file, deleted after start) or the
  local spec env — never in `docker run` argv (visible in `ps`).

## Playwright MCP: the host allowlist (measured live)

`playwright-mcp` checks the `Host` header of every request against an allowlist that
defaults to the address it bound. An engine dialled by container name
(`http://obsidra-engine-<id>:<port>`) is therefore rejected with **403**, which the
client surfaces as "endpoint rejected the session bearer" — the failure mode is
misleading, so note it here.

- A LOCAL engine (`--host 127.0.0.1`, dialled as `127.0.0.1:<port>`) matches the
  default and needs no flag. That is what `PlaywrightMCPLaunchPlanner` renders.
- A CONTAINERISED engine must be launched with `--allowed-hosts` naming the dial
  host (or `*`, acceptable because the server has no token and is only reachable on
  the private docker network). Add it to the launch plan when that deployment lands.

## Playwright MCP: tool result shape (measured live)

`browser_evaluate` answers with a report, not the bare value:

```
### Result
{ "userAgent": "...", "webdriver": false }
### Ran Playwright code
```js
await page.evaluate(...)
```
```

`mcpEvaluateJSON` extracts the `### Result` section before normalising, so callers get
the JSON value; a server that answers with the bare value keeps working. Without that
extraction every `Evaluate` caller received the markdown report (found by the live run,
not by the fakes).

## Obscura: the Host header must match (measured, corrects the topology below)

Obscura's CDP server validates the request `Host` against the name it advertises.
Measured on a real container:

| Request | Result |
|---|---|
| `curl http://127.0.0.1:<published-port>/json/version` (Host: `127.0.0.1:<port>`) | `{"error":"request refused"}` |
| same socket, `Host: rr2-manual:9222` (the container name) | `200` with the version JSON |
| from another container on the shared network, `Host: rr2-p3b-serve:9222` | `200` |

**Consequence, and how it is handled:** the client now presents the advertised name
while dialing the address it actually has. `LiveProcess.AdvertisedHost` reports the
name:port the engine expects, the supervisor passes it as `SessionConfig.HostOverride`,
and the CDP backend (a) sends it as `Host` on `/json/version`, (b) rewrites the
WebSocket URL's host to the dialed endpoint and (c) presents the override in the
WebSocket handshake. With that, a published-port engine IS usable - the crash-restart
live test drives exactly that topology. Without the override: A
client that dials `127.0.0.1:<ephemeral>` always sends `Host: 127.0.0.1:<port>`
and is refused, so a containerised Obscura must be reached by its container name
on a shared docker network - which is what the compose deployment does and what
`engineEndpoint()` derives when `OBSIDRA_BROWSER_NETWORK` is set.

Consequences for the code:
- The docker launcher's endpoint discovery (`LiveProcess.Endpoint`, reading
  `docker port` back) is correct and stays, but on its own it is not enough for
  Obscura: the client must also send the matching `Host`. A follow-up can add an
  optional host override on the CDP dial (both the `/json/version` request and the
  WebSocket handshake) so the published topology works; until then, configure a
  shared network.
- The crash-restart proof against a real container therefore cannot be driven
  from the host (no container-name resolution) and is left as the one open
  acceptance item. Everything it depends on is in place and proven separately.
