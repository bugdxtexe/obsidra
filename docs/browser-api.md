# Self-hosted Browser API

Obsidra's Browser API is a 2Captcha-style hosted browser surface: a client
creates a browser account and persistent profile, asks for a connection URI,
and connects Playwright or Puppeteer over CDP. The gateway runs one Obscura
container per active profile session and proxies the CDP WebSocket to it.

## What it is built on

- **Obscura** (`h4ckf0r0day/obscura`) is a Rust/V8 headless browser with its own
  CDP server. It is not Chromium. Its `serve` mode keeps each CDP connection's
  pages and V8 isolates separate, but `--storage-dir` is process-global and
  multi-worker `serve` drops the storage directory.
- Therefore every live Browser API session gets its **own single-worker Obscura
  container** with that profile's private directory mounted at `/profile`.
- Obscura persists `cookies.json` and `localStorage/` on navigation and clean
  shutdown. IndexedDB and `sessionStorage` are not persisted by Obscura.
- The pinned image is built with Obscura's `render` feature. `--stealth` enables
  its consistent profile and tracker blocking; TLS impersonation requires a
  custom image built with the `stealth` feature (`--features render,stealth`).

## Planes

### Control plane (Obsidra console API, admin JWT)

All routes are under `/api/browser` and use the existing Obsidra session auth.

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/browser/status` | Gateway config, live session count, limits |
| `POST` / `GET` | `/api/browser/accounts` | Create / list browser logins |
| `PUT` / `DELETE` | `/api/browser/accounts` | Update, rotate password, delete a login |
| `POST` / `GET` | `/api/browser/profiles` | Create / list persistent profiles |
| `PUT` / `DELETE` | `/api/browser/profiles` | Update / delete a profile |
| `POST` | `/api/browser/connection` | Return a ready `connection_uri` |
| `GET` | `/api/browser/sessions` | Recent sessions and CDP byte counters |

Account creation returns `login`, a derived `password`, and a default profile's
`connection_uri`. The CDP password is derived with HMAC from the server JWT key
and a per-account nonce; it is never stored in plaintext. Rotating the account
password changes the nonce and invalidates old connection URIs.

### Data plane (dedicated CDP gateway)

The gateway listens on `OBSIDRA_BROWSER_API_ADDR` (for example `:9222`). A
connection URI looks like:

```text
ws://<login>-country-<cc>-pid-<profileId>[-proxy-<base64url-proxy>]:<password>@<public-host>:9222
```

The gateway:

1. validates the Basic-auth login/password and resolves the requested profile;
2. takes the durable profile lock (`browser_api_sessions` partial unique index);
3. launches one digest-pinned Obscura container with the profile directory,
   proxy, timezone/geolocation/fingerprint seed and a per-session bearer token;
4. waits for `/json/version`, then proxies the client CDP WebSocket to the
   container's browser WebSocket;
5. enforces the session TTL, counts CDP bytes/messages, gracefully stops the
   worker, and records terminal state.

`profile_locked` is returned on a second concurrent connection to the same
profile. `max_sessions` is returned when the configured live-session cap is
reached. `GET /healthz`, `/json/version`, `/json` and `/json/list` are also
served by the gateway (discovery routes require the same Basic auth).

## Proxy modes

Profiles and accounts support `proxy_mode`:

- `none` — direct / VPS egress;
- `custom_proxy` — `{type: "http" | "https" | "socks5", host, port, login, password}`;
- `inherit` (profiles only) — use the parent account's proxy.

Priority: a `-proxy-<base64url>` segment in the connection URI overrides the
profile, which overrides the account. Proxy credentials are passed to Obscura
through `OBSCURA_PROXY` in a 0600 Docker env-file, never in container argv.
`POST /api/browser/connection` with `custom_proxy` embeds the proxy in the
returned URI without saving it.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `OBSIDRA_BROWSER_API_ADDR` | empty (gateway disabled) | Dedicated gateway listen address, e.g. `:9222` |
| `OBSIDRA_BROWSER_API_PUBLIC_URL` | `ws://127.0.0.1:9222` | Scheme/host/port placed in connection URIs |
| `OBSIDRA_BROWSER_API_IMAGE` | pinned Obscura image | Worker image (must be `@sha256` pinned) |
| `OBSIDRA_BROWSER_API_NETWORK` | `obsidra_default` | Docker network shared with the Obsidra server |
| `OBSIDRA_BROWSER_API_PROFILES` | `<dataDir>/browser-api-profiles` | Server-side profile root |
| `OBSIDRA_BROWSER_API_PROFILE_VOLUME` | empty | Docker named volume for profiles; empty uses bind mounts |
| `OBSIDRA_BROWSER_API_PROFILE_SUBDIR` | `browser-api-profiles` | Subdirectory inside the named volume |
| `OBSIDRA_BROWSER_API_SESSION_TTL` | `30m` | Maximum session lifetime |
| `OBSIDRA_BROWSER_API_MAX_SESSIONS` | `4` | Concurrent live session cap |
| `OBSIDRA_BROWSER_API_MEMORY` / `_CPUS` | `1g` / `1` | Per-worker Docker limits |
| `OBSIDRA_BROWSER_API_ALLOW_PRIVATE_NETWORK` | off | Allow internal proxy/target addresses |
| `OBSIDRA_BROWSER_API_ALLOWED_ORIGINS` | empty | Optional browser `Origin` allowlist for the CDP gateway |

### Profile storage mount

On a bind-mount deployment (the local/VPS compose files), mount the profile
root at the **same absolute host path** inside the Obsidra container, for
example:

```yaml
environment:
  OBSIDRA_BROWSER_API_PROFILES: /home/research/obsidra/data/browser-api-profiles
  OBSIDRA_BROWSER_API_PROFILE_VOLUME: ""
volumes:
  - ./data/browser-api-profiles:/home/research/obsidra/data/browser-api-profiles
```

The server creates each profile directory as root, then chowns it to uid/gid
`65532` (the Obscura image user). If the directory is not writable by `65532`,
Obscura silently skips persistence.

On a named-volume deployment, mount the volume at `/app/data`, set
`OBSIDRA_BROWSER_API_PROFILE_VOLUME` to the volume name, and use
`OBSIDRA_BROWSER_API_PROFILE_SUBDIR=browser-api-profiles`; workers receive a
`volume-subpath` mount for only their own profile.

## Client usage

```js
import { chromium } from "playwright";

const browser = await chromium.connectOverCDP(connectionUri);
const context = browser.contexts()[0];
const page = await context.newPage();
await page.goto("https://example.com");
console.log(await page.title());
await browser.close();
```

```js
import puppeteer from "puppeteer-core";

const browser = await puppeteer.connect({ browserWSEndpoint: connectionUri });
const page = await browser.newPage();
await page.goto("https://example.com");
await browser.disconnect();
```

Playwright can also be given `http://<host>:9222` with Basic auth headers; the
gateway serves `/json/version` and points it at the same WebSocket URI.

## Security

- Keep the gateway on loopback (`127.0.0.1:9222`) and reach it through an SSH
  tunnel, or put a TLS reverse proxy in front for `wss://`. The connection URI
  carries a Basic-auth password; do not expose plaintext `ws://` to the public
  internet.
- The management API stays behind Obsidra's admin JWT. Do not expose the console
  port publicly just to obtain a connection URI.
- Profile directories contain live session cookies. They are `0700`/owned by
  `65532`, and must not be placed in version control or shared backups.
- Worker containers run as the non-root Obscura image user. `--allow-file-access`
  is never passed. Private-network access is opt-in per deployment.

## Verified behavior

The VPS deployment (Contabo France, 8 vCPU / 23 GiB) was verified with:

- `/json/version` discovery through the gateway;
- Playwright `connectOverCDP` and Puppeteer `connect` navigating example.com;
- a second concurrent connection rejected with `profile_locked`;
- cookie + `localStorage` persistence across reconnect;
- graceful container shutdown and profile-directory ownership `65532:65532`.
