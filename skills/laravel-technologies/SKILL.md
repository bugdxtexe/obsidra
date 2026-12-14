---
name: laravel-technologies
category: technologies
aliases: ["laravel"]
description: "Laravel attack surface: APP_KEY leak chains, Ignition debug RCE, Telescope/Horizon exposure, Eloquent mass assignment, route-binding IDOR, host-header reset poisoning"
depends_on: []
---

# Laravel

Laravel is the dominant PHP framework. The single most damaging class is a leaked
`APP_KEY`: it encrypts and signs session cookies and queued payloads, so a leak
turns into session forgery (impersonation of any user) and, where encrypted
values are unserialized, RCE via phpggc gadget chains. Debug tooling
(Ignition, Telescope, Horizon) is the second high-value family: left enabled in
production it leaks requests, queries, and environment fragments, and older
Ignition versions are directly exploitable.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Session/cookie encryption | `laravel_session`, `XSRF-TOKEN`, `remember_*` cookies | AES-256-CBC + MAC keyed by `APP_KEY`; forgeable once the key leaks |
| Ignition debug handler | `/_ignition/*` (health-check, execute-solution) | RCE on vulnerable versions (CVE-2021-3129); env fragments otherwise |
| Telescope | `/telescope` panels (requests, queries, dumps, cache) | Logs every request incl. auth headers, tokens, SQL |
| Horizon | `/horizon` dashboard + `/horizon/api/*` | Queue job payloads (serialized) and failures |
| Route model binding | `{user}`-style route params | Resolves by id; ownership is a separate, often-missing check |
| Eloquent mass assignment | `$model->fill/update/create($request->all())` | `role`/`tenant_id`/`is_admin` writable without `$fillable` |
| Blade templating | `{!! !!}` raw output | Grep-able stored XSS sink vs the safe `{{ }}` |
| Signed URLs | `signed` middleware on unsubscribe/export links | Signature/expiry only enforced if middleware is applied |
| Queue payloads | `jobs`/`failed_jobs` table, `dispatch()` | Serialized command objects; user-influenced payloads → deserialization |
| Password reset links | built from the request host when `APP_URL` is not forced | Host-header poisoning of reset emails |

## High-Value Targets

- `/.env`, `/.env.bak`, `/.env.example` — direct `APP_KEY` and DB credential leak
- `/_ignition/execute-solution` — debug RCE endpoint (Ignition ≤ 2.5.2 / Laravel ≤ 8.4.2, CVE-2021-3129)
- `/telescope/requests`, `/telescope/queries`, `/telescope/dumps` — request/SQL/dump history
- `/horizon` and `/horizon/api/jobs/failed` — queue payloads and stack traces
- `storage/logs/laravel.log` via a docroot that serves the project root
- Export/billing endpoints behind `signed` URLs — signature-bypass candidates
- Admin routes registered without a policy/gate (grep-able pattern: controller method with no `authorize`/FormRequest)

## Reconnaissance

1. **Cookie names**: `laravel_session` and `XSRF-TOKEN` are the primary fingerprint; `remember_web_...` confirms the auth guard.
2. **Ignition**: force an error (bad parameter, malformed JSON body) and read the error page — Ignition's Whoops-style page with solution cards is a direct version indicator.
3. **Static assets**: `/vendor/telescope/app.css`, `/vendor/horizon/...` resolve when the packages are installed even if the dashboard route is renamed.
4. **Error oracle**: Laravel validation errors echo attribute names and rule text ("The otp must be 6 digits") — feed unknown fields and read the diff to enumerate hidden columns and constraints.
5. **CSRF meta**: `<meta name="csrf-token">` plus `{{ }}`-escaped echoes in HTML confirm Blade.

## Key Vulnerabilities

### APP_KEY leak chains

| Step | Action | Evidence |
|---|---|---|
| 1 | Leak `APP_KEY` (env file, debug page, git, info disclosure elsewhere) | The key line itself, captured |
| 2 | Forge a session cookie for a known admin id | A valid, MAC-verified session as that id |
| 3 | (older apps / when encrypted input is unserialized) craft a phpggc payload, encrypt with the key, feed where the app calls `Crypt::decrypt` then `unserialize` (queue payloads, remember-me cookies on some versions) | Code execution marker |

Report the leak at the highest chain you can actually prove: forged admin session > plain key disclosure > env exposure without key.

### Ignition debug RCE (CVE-2021-3129)

`POST /_ignition/execute-solution` on Ignition ≤ 2.5.2 allows log-file poisoning
via the `file`/`viewFile` solution arguments combined with PHP filter chains; the
classic chain writes a payload into `storage/logs/laravel.log` then includes it
through `php://filter` conversion. Confirm the endpoint first
(`/_ignition/health-check` returns JSON); proof minimum is a benign marker
(echo of a unique string) captured in the response, not a shell.

### Telescope/Horizon exposure

Default gates restrict both to `local` environments, but production exposure
happens through misconfigured gates and missing auth middleware. Impact is data
disclosure at scale: request bodies, bearer tokens in headers, SQL with bound
parameters, variable dumps. Horizon additionally lists serialized job payloads.
Prove with a request/response showing another session's token or SQL row.

### Mass assignment

- Send `user[is_admin]=1` / `role=admin` / `tenant_id=<other>` on profile, signup,
  and import endpoints; the control is the same endpoint with a neutral field.
- Nested JSON (`{"name":"x","role":"admin"}`) and `_method` spoofing
  (`?_method=PUT`) to reach update paths behind verb-filtering proxies.
- The framework only guards when `$fillable`/`$guarded` is set and the controller
  passes `$request->all()`; both are application decisions.

### Route model binding IDOR

`Route::get('/invoice/{invoice}')` with implicit binding resolves the model by
id and hands it to the view — the ownership check is the controller's job.
Two-principal A/B differential with own-object control is the proof; chain per
`chain-building` (idor) into PUT/DELETE/export variants.

### Host-header password reset poisoning

When `APP_URL` is not set and `TrustProxies` is loose, reset links are built from
the request host. Send a password reset for a controlled account with a poisoned
`Host` and see whether the emailed link points at your domain (capture via the
platform's mail-test account). Chain: poisoned reset link → victim reset →
account takeover.

### Blade raw output

`{!! $user->bio !!}` prints unescaped; find the sink by grepping rendered HTML
for unencoded reflections after submitting a marker, then submit a payload that
executes in the page context. Stored variant: prove write request + read request
+ execution.

## Bypass Techniques

- **Signed URLs**: the `signed` middleware is opt-in — an endpoint whose URL
  carries `?expires=&signature=` but whose route lacks the middleware ignores
  both; strip the query and compare.
- **Rate limiting**: `throttle` keys on a request fingerprint (route+IP). With
  `TrustProxies` set to `*`, `X-Forwarded-For` is attacker-supplied and rotates
  the bucket.
- **CSRF**: check `VerifyCsrfToken::$except` style exemptions on state-changing
  API/JSON routes — token-less POSTs to those succeed by design.
- **Method spoofing**: `_method` rewrites the verb after middleware keyed on the
  original method in some proxy stacks; test the same body with and without.

## Testing Methodology

1. Fingerprint (cookies, Ignition, telescope assets) and record the version band.
2. Probe the exposure family: `/.env`, `/_ignition/health-check`, `/telescope`,
   `/horizon`, `storage/logs/laravel.log`.
3. Enumerate hidden fields via validation-error oracle; test mass assignment on
   every write endpoint with a role/tenant/is_admin candidate.
4. Two-principal differential on every `{model}` route (idor chain).
5. Host-header test on password reset and any emailed link.
6. If `APP_KEY` leaked, attempt the forgery chain against a controlled account
   first; only report chains you reproduced end to end.

## Corpus-Derived Attack Patterns

| Pattern | Entry signal | Chain | Typical outcome |
|---|---|---|---|
| Env file exposure | `/.env` 200 with `APP_KEY=` | forge session / queue deserialization | Account takeover to RCE |
| Ignition RCE | `/_ignition/execute-solution` reachable | CVE-2021-3129 filter chain | Pre-auth RCE |
| Telescope token leak | `/telescope/requests` 200 | replay a captured bearer token | Full account access |
| Reset-link poisoning | reset email link follows `Host` | poisoned reset → victim click | Account takeover |
| Mass assignment to admin | signup/profile accepts `role` | self-promote | Privilege escalation |

## Validation Requirements

- Key/credential leak: the leaking exchange plus proof the material is current
  (a forged session accepted, or the token replayed).
- RCE classes: a benign unique marker echoed back, with the triggering request
  captured; never a shell or persistence.
- IDOR/mass assignment: two-principal differential with a same-endpoint control
  on both sides.
- Reset poisoning: the received email content or its capture, showing the
  attacker-controlled host inside the link.

## Related Skills

- `insecure-deserialization` (phpggc chains once APP_KEY is held)
- `idor`, `bola-systematic-enumeration` (route-binding differentials)
- `host-header-injection` (reset poisoning mechanics)
- `authentication-jwt` (session/remember-me forgery comparisons)
