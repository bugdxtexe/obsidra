---
name: caddy
category: technologies
aliases: ["caddy", "caddyfile"]
description: "Caddy attack surface: admin API exposure, reverse_proxy path handling, automatic HTTPS on-demand issuance, and Caddyfile directive mistakes"
depends_on: [ssrf, path-traversal-lfi-rfi]
---

# Caddy

Caddy's defaults are safe (localhost admin endpoint, no write without config
trust), which concentrates the findings into configuration mistakes: an admin
API exposed on a public interface, reverse_proxy path-rewrite quirks where
the edge and the upstream disagree about paths, on-demand TLS issuance as an
attacker-controlled cert mint, and imported files that leak.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Admin API | `:2019` by default (localhost) | Config read/write = reverse-proxy takeover (code exec on rerouted upstreams) |
| reverse_proxy | `handle_path`, `rewrite`, `strip_path_prefix` | Edge/upstream path disagreement → routing and auth bypass |
| On-demand TLS | on-demand cert issuance | Public issuance endpoint minting attacker-chosen certs (rate-limit absence = CA abuse) |
| Caddyfile/imports | config sources | Secrets in config; `import` of attacker-influenced files |
| Basicauth | `basic_auth` directive | Hash format and realm handling |
| Static serve | `file_server`, `browse` | Directory listing (`browse` on), path traversal via encode quirks |

## Reconnaissance

1. Fingerprint: `Server: Caddy` header; default error pages; ACME CA headers
   (`Let's Encrypt` issuance behavior — on-demand vs staged certs differ in
   certificate URLs observable in the chain).
2. Admin endpoint: probe `:2019/` (and the configured port) from your
   external vantage — localhost binding is the default; anything answering
   externally is the headline.
3. Reverse topology map: which paths 502 (upstream fallthrough), which
   redirect (Caddy's automatic HTTPS 308s), which rewrite (URL changes
   observable in redirects).
4. `browse` detection: directory requests returning HTML listings instead of
   403/404.

## High-Value Tests

### Admin API exposure
- `GET :2019/config/` from external: the full config (upstreams, auth,
   secrets) — read-only finding at minimum.
- `POST/PATCH` when exposed and unauthenticated: config write → point an
   upstream at your listener (SSRF/RCE-class on authorized targets: proof is
   the takeover marker response from your upstream, not a real payload).
- ID/port variants: `0.0.0.0:2019`, alternate admin ports, the API behind a
   reverse-proxy path that forgets the restriction.

### reverse_proxy path handling
- **Prefix-strip mismatch**: `handle_path /app/*` strips `/app/` before
  proxying; the upstream that expects the prefix routes the stripped path to
  its root handlers — internal routes exposed (test with your own upstream
  understanding of the app: request `/app/admin` and watch whether the
  upstream's `/admin` answered).
- **Rewrite/order quirks**: `rewrite * /index.php` style catch-alls sending
  API paths to the frontend app; path-affecting directives (`uri strip_prefix`
  vs `handle`) producing edge/upstream disagreement — probe pairs: same path
  with/without trailing slash, encoded segments (`%2f` — Caddy decodes before
  match, upstream may not), and double slashes.
- **Header pass-through**: `Host`/`X-Forwarded-*` defaults vs configured —
  upstream vhost routing (Host) and app trust (X-Forwarded-For spoofable when
  the edge does not overwrite) — the classic behind-Caddy auth bypass when
  the app trusts a client-supplied XFF for allowlists.

### On-demand TLS abuse
- Where `tls internal` or on-demand issuance is enabled with a permissive
  ask-endpoint: request vhosts for arbitrary in-scope domains you control
  and verify certs mint on demand; the finding is issuance for names outside
  the operator's intent (you prove with your own domain, plus the ask
  endpoint's absence/pervasiveness as the config evidence).

### file_server and browse
- `browse` listings: hidden files, backups, configs in served roots.
- Path traversal: Caddy's file_server normalizes; the testable quirks are
  upstream-app paths (see path handling) and `encode` interactions
  (compressed responses hiding traversal payloads from middleboxes — the
   compression-side-channels angle).

### Caddyfile and import exposure
- Served or readable config: connection strings, basicauth hashes (crackable
  `bcrypt` with weak passwords — report the exposure, not the crack),
  upstream names mapping internal topology.
- `import` with wildcards pulling user-influenced paths (deploy pipelines
  writing into an imported directory): the config-supply chain.

## Proof Minimum

- Admin exposure: external `GET /config/` body captured; for write, the
  takeover marker response plus the config-diff you applied and reverted.
- Path mismatch: the request pair (with/without the prefix quirk) with both
  responses captured, one from the internal route.
- On-demand TLS: the minted cert (chain/SANs) for your own domain plus the
  config evidence of the loose ask.
- Header trust: the spoofed-XFF request accepted by the upstream app where
  the control (direct-to-upstream when in scope, or the app's denial without
  the header) shows the edge is the enabler.

## False Positives / Kill Criteria

- Admin API answering only on localhost from the server's own vantage (your
  probes 404 externally): the default holds.
- Path stripping that is the intended design (the upstream genuinely serves
  `/app` at root): routing works as configured; the finding needs an
  unauthorized internal route actually reached.
- On-demand issuance guarded by a strict ask-endpoint: your domain declined
  — the control works.

## Related Skills

- `ssrf` (upstream takeover via admin write)
- `path-traversal` (file_server + app path quirks)
- `source-secret-detection` (config exposure)
- `http-request-smuggling` (edge/upstream disagreement family)
