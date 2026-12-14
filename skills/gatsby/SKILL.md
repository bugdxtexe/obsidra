---
name: gatsby
category: technologies
aliases: ["gatsby", "gatsbyjs"]
description: "Gatsby attack surface: page-data enumeration, build-time secrets baked into the static output, client-only routes, and source-map exposure"
depends_on: [api-security, source-secret-detection]
---

# Gatsby

Gatsby bakes everything into static output at build time: pages, page-data
JSON, and any secret that leaked into the build environment. The attack
surface is therefore *what got baked*: unpublished content in page-data,
build-time tokens in bundles, and the client-only routes whose "auth" is
just routing. Behind the static front, the source APIs (CMS/graph) are the
sibling surfaces.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| page-data JSON | `/page-data/<route>/page-data.json` | Per-route data incl. fields the page renders conditionally |
| Static pages | pre-rendered HTML | Everything the build had: draft leaks, internal links |
| Client-only routes | `@reach/router` client segments | Auth-by-routing: the data they load is in page-data/API anyway |
| Build-time secrets | bundles + page-data | CMS tokens/API keys that rode the build env into output |
| Source maps | `.map` files on output | Full source incl. anything inlined at build |
| `__NEW_RELIC__`/telemetry globals | build-injected runtime config | Internal endpoints and keys in globals |
| Source APIs | the CMS/backend behind | `sanity`/`contentful`/custom — their own skills |

## Reconnaissance

1. Fingerprint: `/page-data/` paths + `.gatsby-image-wrapper` markup +
   `/_gatsby/` asset paths; the build id in page-data responses.
2. Route inventory: sitemap + `app-data.json` (the deferred-route index)
   — every route's page-data follows mechanically.
3. Bundle inventory: `/app-<hash>.js`, chunk names; source maps present
   (`.map` 200s) — when present, the full source map is the recon shortcut.

## High-Value Tests

### page-data enumeration
- Walk every route's page-data; diff page-rendered HTML vs the JSON: fields
  present in JSON but not rendered (conditionally-hidden data: drafts,
  internal statuses, unpublished items the build included).
- Unreleased content: routes for scheduled/unpublished posts existing in
  page-data before their release time (build-time content leak).

### Build-time secrets
- Bundle + page-data grep for token shapes (`source-secret-detection`
  battery): CMS preview keys, API keys, service tokens that the build env
  carried. Verify with a benign authenticated GET to the key's audience;
  report the artifact location + the verified audience.
- Source maps when deployed: they expose the same inline secrets *and*
  the source structure — map presence is its own finding when secrets
  exist in source.

### Client-only route auth
- Routes rendered client-side (dashboard shapes): their data comes from
  page-data or the backend API — request the *data* directly (page-data
  JSON / API endpoint), bypassing the client-side auth redirect. The proof
  pair: the route redirecting unauthenticated + the data endpoint serving
  without auth.

### Stale builds
- Deploy skew: page-data older than the CMS's current state (scheduled
  content released but the static output still carries the pre-release
  state — or worse, the reverse: output built from a draft state).

## Proof Minimum

- Page-data leak: the JSON response with the hidden/draft fields, plus the
  rendered page showing they're absent (the differential is the finding).
- Secrets: artifact location + verified benign use of the token.
- Client-only route: redirect capture + direct-data capture.
- Stale build: page-data content vs the current CMS content timestamps.

## False Positives / Kill Criteria

- page-data fields that are legitimately rendered (inspection confirms):
  no leak.
- Source maps absent: the shortcut closes; bundle grep only.
- Client routes whose data endpoint enforces auth: the routing was cosmetic
  and the server is correct — kill.

## Related Skills

- `source-secret-detection` (build-time token hunting)
- `api-security` (the backend the routes call)
- `sanity`/`contentful` (the CMS source surfaces)
- `next-js` (sibling React framework with distinct server surfaces)

## Worked Deep-Dive: The page-data Census

The mechanical walk that finds most Gatsby leaks:

1. Build the route list: sitemap.xml + `app-data.json` (the deferred-route
   index) + any discovered page links.
2. For each route: fetch `/page-data/<route>/page-data.json` (trailing
   slash normalized) as unauthenticated.
3. Diff three ways: page-data vs rendered HTML (fields hidden by
   conditional render), page-data vs the CMS state (draft/scheduled
   content baked at build), and page-data across roles (authenticated
   fetch of the same page-data URL — does the server vary it? it usually
   does not: the *same* JSON serves everyone, which is exactly why
   user-specific fields in it are leaks).
4. The report rows: route, hidden field, content class (draft/PII/internal
   flag), and the differential that proves each.

Scale discipline: the census is one request per route; a 500-route site is
500 quiet GETs at the standard rate ceiling.

## Worked Deep-Dive: Secret Provenance

Build-time secrets arrive in output through three doors, each with its own
fix and its own finding statement: (a) the build env carried a secret that
a template inlined — grep the bundles AND page-data (page-data holds JSON
values, bundles hold string literals); (b) the source CMS's GraphQL
response included a secret field that the page query selected — visible in
page-data as a structured field; (c) runtime config globals — visible in
the HTML head. Distinguish the door before reporting: the fix and the
severity differ (env-leak vs schema-exposure vs config-misconfig).

## Evidence and Recording

Page-data findings bind the JSON response (the route + field path in the
finding text). Secret findings bind artifact location + the verified
audience GET. Stale-build findings bind the timestamp pair.
