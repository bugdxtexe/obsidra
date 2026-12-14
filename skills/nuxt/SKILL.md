---
name: nuxt
category: technologies
aliases: ["nuxt", "nuxtjs"]
description: "Nuxt attack surface: SSR state leakage through __NUXT__ and payloads, server routes/middleware authorization, nitro handler exposure, and source maps"
depends_on: [api-security, auth-bypass]
---

# Nuxt

Nuxt renders server-side and ships the server's state to the client with the
page: the `__NUXT__`/payload globals carry whatever the server composed,
server routes (`/server/api/*`, nitro handlers) are full backend endpoints,
and middleware runs in two contexts (client and server) whose authorization
differences are the bypass surface.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| SSR payload | `window.__NUXT__` / `_payload.json` | Server-composed state incl. non-rendered fields |
| Server routes | `/server/api/**`, `/server/routes/**` (nitro) | Real endpoints with their own auth code |
| Middleware | route middleware, `server/middleware/*` | Client vs server execution split; guards that only run on one side |
| Form actions / composables | `useFetch` targets, RPC-ish endpoints | Server-embedded handlers reachable directly |
| Source maps | `.map` on built output | Server-route source structure and inline secrets |
| Runtime config | `runtimeConfig` public/private split | Private keys leaking into the public config object |

## Reconnaissance

1. Fingerprint: `__NUXT__` global / `/_nuxt/` asset paths / payload JSON
   (`?_payload.json` or `/_payload.json` per route); Nuxt 2 vs 3 shapes
   differ (`window.__NUXT__` vs `useNuxtApp` payloads) — the version
   decides the probe set.
2. Route + payload inventory: every route's payload JSON — the
   server-composed state per route is the leak surface.
3. Server-route discovery: frontend `useFetch`/`$fetch` calls in bundles
   name the API paths; `/_nuxt/builds/*` metadata on dev-shaped builds.

## High-Value Tests

### SSR state leakage
- Diff rendered HTML vs payload JSON per route: fields in the payload the
  page never renders (server-only data composed in but unneeded — other
  users' data in list pages, internal flags, tokens).
- Authenticated vs anonymous payload diff (two accounts): user-scoped
  fields the server composes regardless of render context.

### Server route authorization
- Direct hits on every discovered `/server/api/*` endpoint, unauthenticated
  and with each role's token: the frontend gate (route guard) means
  nothing to a direct request — the classic Nuxt bypass shape.
- Two-account differentials on id-carrying endpoints (the standard BOLA
  battery via `chain-building` idor).

### Middleware split
- Route middleware that runs `process.client`-only logic (guards written
  for the SPA feel): the guarded route renders server-side without the
  check — probe the route directly with the guard's condition false.
- `server/middleware` that sets headers/context used for auth: header
  injection shapes where client-controlled input reaches the auth context
  (spoofed identity headers — see `http2-desync` header-trust patterns).

### Runtime config split
- `runtimeConfig` keys intended private (`serverRuntimeConfig`) appearing
  in the public client config (build misconfiguration): the payload/HTML
  carrying the private object — bundle grep for key shapes +
  `source-secret-detection` verification.

### Source maps and dev artifacts
- `.map` files served: server-handler source structure + inline secrets
  (own finding when secrets exist).
- Dev-mode leakage on prod builds: `/_nuxt/builds/latest.json`, Vite
  devtools globals.

## Proof Minimum

- Payload leak: the payload JSON with the non-rendered/foreign fields +
  the rendered page as the control.
- Route bypass: direct endpoint hit with the frontend-guard capture as
  contrast.
- Middleware split: the SSR-rendered route without the guard's redirect vs
  the client-side behavior.
- Config split: the public payload/object location + the verified key.

## False Positives / Kill Criteria

- Payload fields the page renders conditionally (visible on some state):
  inspection confirms — no leak.
- Server routes all enforcing auth directly: the frontend guards are
  cosmetic and the server is right; kill.
- Source maps absent and public config clean: the shortcut surface closes.

## Related Skills

- `api-security` (server-route discipline)
- `auth-bypass` (guard split)
- `next-js` (sibling SSR framework; distinct middleware-bypass CVEs)
- `source-secret-detection` (config/key hunting)

## Worked Deep-Dive: The payload Census (Nuxt 3)

The equivalent of the Gatsby page-data walk: every route serves its
serialized server state (`?_payload.json` or the embedded
`__NUXT_DATA__`), and the server composes it for *whoever asks*:

1. Route inventory (sitemap, router manifest in the bundle).
2. Per route: fetch the payload unauthenticated and with each role token.
3. Diffs: unauthenticated payload vs authenticated (user data composed
   regardless of session), payload vs rendered DOM (fields the template
   hides), and cross-account payloads on id-bearing routes (the BOLA
   battery in payload space — second-account rows in a list payload).

The payload census is quieter than API probing (one GET per route) and
frequently leaks the same data the API would: the load function composed
it from the API without re-checking the audience.

## Worked Deep-Dive: The Guard-Split Pair

A Nuxt middleware written for SPA-mode (`definePageMeta` middleware running
client-side) on an SSR app: the server render skips it. The proof pattern
the report needs: (a) the browser capture showing the guard redirecting
unauthenticated navigation; (b) the direct request to the same route —
server-rendered content without redirect; (c) the data consequence: the
guarded route's payload (`_payload.json`) or its API calls answering the
same unauthenticated request. Pair (a)+(b) is the bypass; (c) is the
impact.

## Evidence and Recording

Payload findings bind the payload URL + field paths. Guard-split findings
bind the redirect capture + direct-request response. Config-split findings
bind the public-config location + verified key. Everything through the
recording proxy; server-route testing continues into `api-security`
discipline for the deeper authorization battery.
