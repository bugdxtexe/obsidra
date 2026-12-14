---
name: iis
category: technologies
aliases: ["iis", "internet-information-services"]
description: "IIS attack surface: short-name enumeration, WebDAV, ASP.NET path handling, request filtering bypass, and web.config exposure"
depends_on: [path-traversal-lfi-rfi, command-injection]
---

# IIS

IIS findings cluster around its parser quirks and its web-server-only
features: the 8.3 short-name oracle, WebDAV's extra verbs and its
authentication model, request-filtering bypasses that let blocked extensions
through, and ASP.NET path normalization differences versus the applications
behind it. Behind all of it: `web.config` is both the config file to find and
the takeover primitive when you can write one.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| 8.3 short names | any IIS-served path | Existence oracle for files/dirs (name length limits leak structure) |
| WebDAV | `OPTIONS` advertises `PROPFIND/PUT/MOVE/...` | Write verbs + weak auth = file write; MOVE as upload bypass |
| Request filtering | `<requestFiltering>` in web.config | Extension/verb filtering with normalization bypasses |
| ASP.NET path handling | `~`, `;`, `%00`, trailing dot/space | Parser differences vs static-file handler vs app |
| web.config | root and per-directory | Exposure = secrets/structure; writable = takeover (handlers as code) |
| Basic/Windows auth | auth modes on paths | NTLM relays, credential handling |
| ASPX error pages | custom errors off | Stack traces, paths, versions |

## Reconnaissance

1. Fingerprint: `Server: Microsoft-IIS/x.y` + `X-Powered-By: ASP.NET` + the
   `X-AspNet-Version` header; error page shapes (`Server Error in '/'
   Application`) pin ASP.NET.
2. `OPTIONS /` and on interesting paths: WebDAV modules announce their verbs
   (`PROPFIND`, `PROPPATCH`, `MKCOL`, `PUT`, `MOVE`, `DELETE`).
3. Directory probes with `~1` short names (below).
4. web.config and sibling config hunting: `/web.config`, `/Web.config`
   (case!), per-directory configs on discovered paths, `.ashx`/`.asmx`
   remnant handlers.

## High-Value Tests

### Short-name enumeration (8.3)
- `GET /SHORTNA~1` for guessed prefixes: a 404 vs 403/redirect difference is
  the oracle (IIS denies access to the short name of *existing* entries,
  404s for absent ones). The classic IIS short-name scanner technique:
  iterate `a~1`..`z~1`, `*~1` to enumerate names letter-by-letter — bounded
  requests, in-scope paths only.
- Value: hidden admin panels, backup files (`backup~1.zip`), config files
  whose full names are unguessable.

### WebDAV
- `PROPFIND /` depth-1 (unauthenticated when misconfigured): directory
  listings including hidden files.
- `PUT /test.txt` when OPTIONS advertised it: content-type gated (`PUT` to
  `.txt` blocked, `.abc` accepted — then `MOVE` to `.aspx`: the PUT+MOVE
  upload-to-RCE chain when both verbs are open.
- Authentication model: WebDAV sub-authenticator with guest-enabled /
  weak ACLs on the Dav root.

### Request filtering bypass
- Extension blocklist (`fileExtension` denials) tested with: trailing
  dot/space (`shell.aspx.` / `shell.aspx%20` — trailing-dot/space stripped by
  IIS, matched by the app), semicolon data (`shell.aspx;.jpg` — the app
  executes the part before `;`), double extensions on the *first* (`jpg
  .aspx` ordering), unicode tilde (`%u007e`), and `%00` termination
  where the stack honors it.
- Verb filtering: `GET` blocked → `HEAD`/`PROPFIND` reaching the same
  handler.
- `hiddenSegments` (`~admin` style): tilde-bearing segments plus
  case-variants where matching is case-sensitive.

### ASP.NET path quirks
- `~` virtual-root resolution in URLs (`/~/admin`) reaching app-internal
  paths; `;` parameter injection (`/path;x=y`) — extra path segments that
  some frameworks treat as parameters and others ignore.
- Trailing dot/space: `/file.aspx.` vs `/file.aspx` — one 404s at the static
  handler, the other executes.
- `%00` in paths where the managed pipeline truncates and the web server
  does not (differential same file).

### web.config as a finding and as a primitive
- Exposure: served `/web.config` (mis-filtered) leaks connection strings,
  machine-key, auth config; per-directory configs via short-name oracle.
- Takeover primitive (write required): a writable directory that *serves*
  .aspx accepts a web.config defining a `httpHandlers`/`staticFile` mapping
  that turns an allowed upload into executed code — the proof on authorized
  targets is uploading a config + benign marker page, not a shell
  (`insecure-file-uploads` chain).

## Proof Minimum

- Short names: the oracle differential (403 vs 404 pair) plus each recovered
  name's confirmation by a full-name request where possible.
- WebDAV: the PUT-accepted response plus the MOVE result (or the file
  listing via PROPFIND); never executable content in production
  engagements — marker files only, cleaned up.
- Filtering bypass: the blocked-extension control request rejected and the
  bypass variant served/executed, both captured.
- web.config exposure: the served file body; takeover: the benign handler
  marker page returned.

## False Positives / Kill Criteria

- Short-name oracle closed (uniform 404s across the alphabet sweep): patch
  in place; kill the enumerator.
- WebDAV verbs advertised but every verb 401/403: the module is on, the ACLs
  hold.
- Request filtering rejecting all bypass variants: the filter is modern;
  move on.

## Related Skills

- `path-traversal` (filesystem reach once parsing quirks open it)
- `insecure-file-uploads` (the upload-to-web.config chain)
- `source-secret-detection` (config contents)
- `request-smuggling` (IIS-specific desync history) via
  `http-request-smuggling`
