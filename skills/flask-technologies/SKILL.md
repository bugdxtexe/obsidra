---
name: flask-technologies
category: technologies
description: "Flask attack surface: debug console, SSTI, session forgery, file serving, host trust"
depends_on: []
---

# Flask

Flask applications are small Python services often deployed behind a proxy. The high-value failures are the Werkzeug debugger exposed in production, server-side template injection, a leaked `SECRET_KEY` that permits session forgery, and unsafe file-serving or host-header trust.

## When to Use

- The target fingerprints as Flask and you can reach the relevant endpoint with an authorized identity.
- You need a class-specific test plan, not a version banner: every claim below ends in a concrete observation or a kill.

## Version Fingerprint

- `Server: Werkzeug` or a Werkzeug debug page with `?__debugger__=yes`.
- `SECRET_KEY`, `FLASK_ENV=development`, or `app.config` in source/config leaks.
- Flask session cookies (`session=`) that are signed, not encrypted; decode the payload without a key.

A banner or asset name is **not** proof of a vulnerable version. Record the exact version and the file/header that disclosed it, then check current advisories for that version.

## High-Value Tests

### 1. Debug console exposure

Request a nonexistent path with `?__debugger__=yes&cmd=resource&f=debugger.js` or trigger an exception. A Werkzeug debugger page with an interactive console is a critical finding if reachable by an unauthorized user. Do not execute commands; capture the console page and the traceback.

```http
GET /nonexistent?__debugger__=yes&cmd=resource&f=debugger.js HTTP/1.1
```

### 2. Server-side template injection

Find fields rendered through `render_template_string` or user-controlled template names. Use a harmless arithmetic marker first (`{{7*7}}`) and confirm `49` in the response. Then prove one read (config/env) or command execution only within the authorized scope; stop at the first consequence.

```http
POST /preview HTTP/1.1
Content-Type: application/x-www-form-urlencoded

name={{7*7}}
```

### 3. Session forgery via leaked key

If `SECRET_KEY` is disclosed, decode a session cookie, modify a non-security field, re-sign it with the key, and test whether the server accepts it. Prove a privilege or identity change; a re-signed cookie that is rejected is a negative control.

```python
from flask.sessions import SecureCookieSessionInterface
```

### 4. Unsafe file serving

Test `send_file`/`send_from_directory` paths with `..`, absolute paths, and encoded separators. A file read must return content outside the intended directory; a `404` is a control. Do not read system files beyond the minimum proof.

### 5. Host-header trust

Send a forged `Host`/`X-Forwarded-Host` to password-reset or redirect endpoints. Prove the attacker host appears in a security-relevant link or redirect. A reflected host in a debug page is not enough.

## Proof and Negative Control

Debugger console reachable without authorization, template injection that evaluates an expression, a forged session that changes identity/role, or a file read outside the intended root. Capture the exact request, the evaluated output/file, and the identity. The negative control is the same input with a non-template string or a lower-privileged session, which must not execute.

Do not run commands or read sensitive files just to prove RCE; the evaluation of `7*7` plus a safe read is sufficient to establish the class.

## False Positives / Kill Criteria

- The debugger is bound to localhost and only reachable from the host, not the target's users.
- `{{7*7}}` is rendered literally; the template engine is not evaluating user input.
- The leaked `SECRET_KEY` is a placeholder or the cookie is rejected after re-signing.
- A file-serving `404` or normalized path is a control, not a bypass.

## Impact Ceiling

Highest: debugger RCE or SSTI with command execution. Medium: session forgery to another user, or arbitrary file read of secrets/config. Low: host reflection or version disclosure. RCE claims must show the executed output, not just a template evaluation.

## Exit Criteria

- Record the exact request/response pair and the identity used.
- State the demonstrated consequence in one sentence; if it is only "version disclosed" or "endpoint exists", kill it or downgrade to an observation.
- Re-run the same test with a lower-privileged or unauthenticated identity as the negative control.
- Stop after the first proven consequence; do not enumerate unrelated data to inflate impact.

## Related Skills

`ssti`, `session-security`, `path-traversal-lfi-rfi`, `authentication-jwt`

## Attack Surface Map (the full battery)

| Surface | Probe family | Skill chain |
|---|---|---|
| Werkzeug debugger | `?__debugger__=yes` battery above; also the console PIN — if a PIN is set, the pin derivation inputs (machine-id, mac) are themselves leak targets from config files | RCE class |
| `SECRET_KEY` leak | config/source/git/artifact leaks; then the forgery battery above | `authentication-jwt` (cookie discipline) |
| `render_template_string` / user template names | SSTI battery; also non-Jinja template engines (Mako `${}`) on the same apps | `ssti` |
| `send_file`/`send_from_directory` | traversal + absolute + encoded separators | `path-traversal` |
| `request.host`/`url_for` trust | reset-link poisoning, cache-key confusion | `host-header-injection` |
| Proxy trust (`ProxyFix` misconfig) | spoofed `X-Forwarded-For` accepted as client IP → IP allowlist bypass, rate-limit evasion | header-trust family |
| Mass assignment-ish | `request.form/json` dict-splatted into models (`**data`) → role/tenant fields | `business-logic` |
| Flask session payload | decode (no key needed) → enumerate claim names/ids for later forgery and BOLA ids | reconnaissance value |
| werkzeug dev server in prod | 502/error shapes, `Server: Werkzeug` banner + multi-thread quirks (desync family) | `http-request-smuggling` |
| Blueprint/static exposure | `/static/` path handling on custom static folders | traversal |

## Worked Deep-Dive: The Session-Cookie Intelligence Step

Flask sessions are signed-not-encrypted: base64-decode the payload with no
key and you hold the app's session claim inventory (`user_id`, `role`,
`tenant`, `csrf`). Two uses: (1) BOLA targets — the claim names give the
id grammar for the id differential battery; (2) forgery prerequisites —
when `SECRET_KEY` leaks later, you already know exactly which claim to
flip. Record the decoded payload shape (field names only, values redacted)
as a fact early in the engagement.

## Worked Deep-Dive: ProxyFix Trust Chain

The pattern: `ProxyFix(app, x_for=1)` behind a proxy that *appends* to
XFF vs one that *sets* it. With the wrong trust config, your
`X-Forwarded-For: 10.0.0.1` reaches `request.remote_addr` as the trusted
client IP. The proof chain: any IP-gated feature (allowlist login, admin
network restriction, rate-limit bucket) tested with the spoofed header
(control: without it, denied). Report the feature bypass + the header
evidence; the config fix is theirs.
