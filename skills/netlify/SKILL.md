---
name: netlify
category: technologies
aliases: ["netlify", "netlify-functions"]
description: "Netlify attack surface: function environment exposure, redirect rule handling, deploy previews, identity widget trust, and _redirects parsing"
depends_on: [api-security, business-logic]
---

# Netlify

Netlify splits an application across three trust zones: the published static
content, the functions (serverless, with env-bound secrets), and the platform
layer (redirects, identity, deploy previews). The findings come from zone
confusion: auth living in a redirect rule the request can bypass, deploy
previews exposing functions with production secrets, and identity tokens
trusted by functions that never validate them.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Functions | `/.netlify/functions/<name>` | Env secrets ambient; auth is per-function code |
| `_redirects` / `netlify.toml` rules | edge config | Auth-by-redirect (302 to login) is bypassable by direct hits |
| Deploy previews | `<hash>--<site>.netlify.app` | Every PR gets a full-stack deployment incl. functions |
| Identity | the identity widget + JWTs | Tokens issued by Netlify Identity, trusted by functions |
| Headers/edge logic | custom headers, edge functions | Header injection and cache-key mistakes |
| Form handling | `/.netlify/forms/*` | Form submissions and spam/abuse surface |

## Reconnaissance

1. Fingerprint: `x-nf-request-id` header (also a support/debug handle),
   `server: Netlify` shapes, `/.netlify/functions/` 404 bodies.
2. Function inventory: the frontend JS calls functions by name (`fetch('/.netlify/functions/x')`
   in bundles) — enumerate from source; probing names blind is low-yield.
3. Deploy previews: pull-request URLs from the site's blog/changelog
   (preview links leak into public content), or the engagement's own PRs;
   the `*--*` hostname grammar maps every preview.
4. Redirect rules: behaviors observable via forced-301/308s and shadowing
   (a redirect existing where content does not).

## High-Value Tests

### Redirect-rule auth bypass
- Rules that "protect" by rewriting/redirecting (`/admin/* /login 302!`)
  guard nothing: hit the underlying asset/function directly (the real
  location the rewrite targets, or the function route). Proof: the protected
  content served on the direct path with the redirect-path control.
- Shadow/splat handling: `/admin/*` matched with the splat passed to a
  function — splat-encoded segments (`%2fadmin`, `//admin`) that match the
  rule differently than the function routes.

### Deploy preview drift
- Full battery on a preview deployment: functions answering with production
  env (test with your test-account flows; markers only), preview CORS
  wide open, and preview-only debug endpoints. The killer pair: production
  function requires auth, the preview copy of the same function code runs
  with stale or missing auth.
- Secrets through preview: any preview endpoint that reflects env (debug
  routes, error pages) — the marker-reflection rule (never print real
  secrets).

### Identity trust
- Functions trusting the identity JWT's presence rather than validating
  signature/audience: take your token, alter non-signature claims where the
  function reads them (role, app_metadata) — only when the function
  actually reads them (the request still needs valid signature, so test
  claim-*handling*, not forgery: functions that decode without verify are
  found by sending garbage-JWTs that decode).
- Role confusion: app_metadata roles writable by the user profile
  self-service (the classic Netlify Identity self-service metadata bug
  pattern) — with your own account, set a role claim and observe a
  role-gated function honoring it.

### Function env and internals
- Env leak surfaces: debug/query params, verbose error modes, `/__netlify`
   internal routes on stale deployments.
- Function-to-function calls: internal service endpoints expected to be
  called only by other functions, reachable directly (the service-binding
  trust pattern; probe the route battery with and without auth headers).

### Header/edge injection
- Custom headers from `netlify.toml` interpolated with request values
  (edge functions setting headers from query params): reflected-header
  injection into downstream consumers (cache poisoning interaction).

## Proof Minimum

- Redirect bypass: protected content on the direct path + the redirect
  behavior capture.
- Preview drift: the same function call on production (denied) and preview
  (accepted) with both responses.
- Identity claim handling: the request carrying the altered claim and the
  function's authorization decision (two-account differential).
- Env reflection: the marker echo only, with the endpoint identified.

## False Positives / Kill Criteria

- Functions all validating identity correctly on both prod and previews:
  the platform parity holds.
- Redirects that are pure UX (no protected target): cosmetic routing, not
  auth.
- Preview deployments with separate non-production env: the drift surface is
  intentionally sandboxed.

## Related Skills

- `api-security` (function HTTP discipline)
- `authentication-jwt` (token validation discipline)
- `cache-poisoning` (header injection payoff)
- `cloudflare-workers` (the sibling edge-function platform)

## Bypass Catalog (quick reference)

| Pattern | Working bypass |
|---|---|
| `_redirects` auth (`/admin/* /login 302!`) | direct hit on the function/asset the rewrite hid |
| Preview parity | same function on the preview host with stale auth |
| Splat forwarding | `%2f`/`//` segment forms matching the rule differently than the function routes |
| Identity decode-only | functions that `jwtDecode` without verify — garbage-JWT probe |
| Env reflection | debug routes/error paths that echo `context.env` shapes |

## Related Skills

- `api-security`, `authentication-jwt`, `cache-poisoning`,
  `cloudflare-workers` (sibling edge platform)
