---
name: next-js
category: technologies
aliases: ["next-js", "nextjs"]
description: "Next.js attack surface: middleware authorization bypass (x-middleware-subrequest), Server Actions SSRF and deserialization RCE, Image Optimizer SSRF, ISR cache poisoning, API route IDOR, RSC payload leakage"
depends_on: []
---

# Next.js

Next.js (App Router or Pages Router) is the dominant React framework. The
highest-value surfaces are the ones the framework makes easy to get wrong:
authorization in middleware (bypassable wholesale via a header on unpatched
versions), Server Actions (SSRF and, on React 19 with unpatched Next 15/16,
pre-auth RCE through payload deserialization), the Image Optimizer (SSRF), and
ISR caching (personalized content served cross-user).

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Middleware | `middleware.ts` matchers, auth gates | Framework-level bypass via `x-middleware-subrequest` on unpatched versions; matcher gaps on all |
| Route handlers | `/api/*` dynamic routes | No automatic ownership check on `[id]` params |
| Server Actions | POST with `$ACTION_ID` / encoded action ids | Missing per-action auth → privileged execution; SSRF via redirect handling; deserialization RCE with React 19 |
| Image Optimizer | `/_next/image?url=&w=&q=` | Server-side fetch of caller-chosen URL |
| ISR / data cache | `x-nextjs-cache: HIT`, `revalidateTag/Path`, `force-cache` | Personalized responses cached and served to others |
| RSC payloads | `?_rsc=1` (App Router), `__NEXT_DATA__` (Pages) | Server-rendered props, sometimes server-only state |
| Build metadata | `x-powered-by: Next.js`, `/_next/static/<buildId>/` | Exact-version pinning for CVE matching |

## High-Value Targets

- Any path protected only by middleware (admin panels, dashboards, `/api/admin`)
- Server Actions on unauthenticated or role-confused pages (profile updates,
  file imports, anything redirecting to a relative `/` path)
- `/_next/image` with `url=` pointing at internal hosts, metadata IPs, or
  redirect chains
- Cached pages or route handlers that render per-user data (name, email,
  balances, API keys)
- `_next/data/<buildId>/*.json` on Pages Router for JSON variants of SSR content

## Reconnaissance

1. **Version pin**: `x-powered-by` (often disabled), the `buildId` in
   `/_next/static/<buildId>/_buildManifest.js` paths, and `__NEXT_DATA__`'s
   `buildId`. Map the buildId to a release via changelogs before trusting
   version-gated conclusions.
2. **Cache behavior**: compare response headers `x-nextjs-cache` (HIT/MISS/STALE)
   and `age` across two principals on the same URL.
3. **RSC probe**: request a page with `?_rsc=1` and diff the payload against the
   HTML render — the payload sometimes includes props stripped from the DOM.
4. **Middleware matchers**: fuzz the matcher edges — trailing slashes, `//`,
   `/%2e`, uppercase paths — and watch which variants skip the gate (403 vs
   render/redirect).

## Key Vulnerabilities

### Middleware authorization bypass (CVE-2025-29927)

Next.js before 12.3.5 / 13.5.9 / 14.2.25 / 15.2.3 treats a crafted
`x-middleware-subrequest` header as an internal subrequest loop and skips
running middleware entirely — auth checks living there are bypassed pre-auth.

```http
GET /admin HTTP/1.1
Host: target.com
x-middleware-subrequest: middleware
```

Probe every middleware-protected path with the header (values tried in the wild:
`middleware`, `middleware:middleware:middleware:middleware:middleware`). Proof:
the protected resource body returned unauthenticated, with the same request
without the header as the control (403/redirect).

### Server Actions SSRF via Host header (CVE-2024-34351)

Self-hosted Next.js 13.4-14.1.0 where a Server Action redirects to a relative
path starting with `/`: the redirect is resolved against the attacker-controlled
`Host` header, so the server itself requests `http://<attacker-host>/...`.
Proof: an outbound callback (DNS/HTTP) from the target's egress plus the
captured action POST. Internal-host redirection (169.254.169.254, internal
names) escalates to full SSRF impact.

### Server Function deserialization RCE (CVE-2025-55182)

React Server Components 19.0.0-19.2.0 (react-server-dom-webpack/parcel/turbopack)
unsafely deserialize payloads POSTed to Server Function endpoints — pre-auth
RCE ("React2Shell", CISA KEV). Fixed in React 19.x patched releases shipped via
Next.js 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, and 16.0.7.
Version-gate first (React 19 fingerprint + Next 15/16 buildId); prove with a
benign unique marker in the response, never a shell. Only test where
authorization and a live engagement scope are established.

### Image Optimizer SSRF

`/_next/image?url=http://169.254.169.254/latest/meta-data/&w=128&q=75`. The
`remotePatterns` allowlist is enforced after URL parsing, so test parser
differentials: userinfo (`http://allowed@169.254.169.254/`), encoded hosts,
IPv6 forms, and chained redirects (an allowed host that 302s to internal).
Proof: non-image content or a metadata byte pattern in the optimized response,
or a callback from the server for a redirected variant.

### ISR / data-cache cross-user leakage

Pages or route handlers that render per-user data but are cached (default
`force-cache` on GET route handlers in App Router before Next 15; `revalidate`
set on personal pages; `revalidateTag` on a user-controlled tag). Prime the
cache as principal A (data in body/headers), then request the same URL as
principal B and diff. A `x-nextjs-cache: HIT` with A's data in B's response is
the finding; the control is B's uncached equivalent.

### Route handler IDOR

`/api/users/[id]`-style handlers resolve the id with no framework ownership
check. Standard two-principal A/B differential with own-id control; chain per
`chain-building` (idor) into PATCH/DELETE/export siblings and batch
endpoints.

### RSC payload exposure

`?_rsc=1` responses serialize the server component tree including props —
occasionally server-only values (internal flags, other-user fields when
authorization was pushed client-side). Diff payload vs rendered HTML for
content that appears in neither the DOM nor the API responses.

## Bypass Techniques

- `x-middleware-subrequest` (CVE-2025-29927) on unpatched versions — the
  wholesale middleware skip.
- Matcher gaps: middleware matchers are literal config; request variants
  (`//admin`, `/admin/`, `/%2fadmin`, mixed case on case-insensitive hosts)
  that miss the matcher skip the gate even on patched versions.
- `_next/data/<buildId>/...` on Pages Router carries a different route shape
  than the page itself — matcher rules written for page paths can miss it.
- `skipTrailingSlashRedirect` and custom `redirect()` handling can expose
  open-redirect pairs from `next.config.js` `redirects()` with `has` captures
  on referer/host values.

## Testing Methodology

1. Pin the version (buildId + release notes) before any version-gated probe.
2. Middleware surface: enumerate protected paths; try the header bypass, then
   matcher-variant bypasses on each path.
3. Server Actions: enumerate `$ACTION_ID`/encoded ids from the HTML; test
   missing per-action auth (invoke privileged actions unauthenticated), then
   the Host-redirect SSRF shape, then (React 19 + scope) the deserialization
   probe.
4. Image Optimizer: allowlist differential battery, then internal/metadata and
   redirect chains.
5. Cache: two-principal prime-and-read across cached pages/handlers; look for
   user data in HIT responses.
6. IDOR battery over all `/api/*` dynamic routes.

## Corpus-Derived Attack Patterns

| Pattern | Entry signal | Chain | Typical outcome |
|---|---|---|---|
| Middleware header bypass | auth gate lives in middleware, version < fix | CVE-2025-29927 | Full admin access pre-auth |
| Action auth gap | `$ACTION_ID` reachable without session | invoke privileged action | Privilege escalation |
| Optimizer SSRF | `/_next/image` 200 for internal URL | metadata/redirect chain | Cloud credential theft |
| Cache cross-user leak | per-user data on a cached route | prime as A, read as B | PII/token disclosure |
| Server Function RCE | React 19 + unpatched Next 15/16 | CVE-2025-55182 | Pre-auth RCE (KEV) |

## Validation Requirements

- Middleware bypass: protected body returned with the header, 403/redirect
  without — both captured.
- SSRF: outbound evidence (callback or metadata bytes) tied to the triggering
  request, not just a status code.
- Cache leak: A-primed content in B's HIT response, with B's uncached control.
- IDOR: two-principal differential with own-object control on the same endpoint.
- RCE: unique benign marker echoed; version pin recorded; no shell/persistence.

## Related Skills

- `api-security` (route handler depth)
- `idor`, `bola-systematic-enumeration` (dynamic route differentials)
- `cache-poisoning` (web-cache mechanics beyond ISR)
- `ssrf` (optimizer and action-redirect chains)
