---
name: strapi
category: technologies
aliases: ["strapi", "strapi-headless-cms"]
description: "Strapi attack surface: public role permissions, API tokens, populate/deep-query leakage, admin exposure, and the users-permissions plugin trust model"
depends_on: [api-security, business-logic]
---

# Strapi

Strapi is a headless CMS whose security model is one decision repeated per
route: which role can do what to which content type. The dangerous defaults
are the *public* role (read on everything by design, write on some by
accident), API tokens whose permissions drift, and query features
(`populate`, deep filters) that expose relations the frontend never shows.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Content API | `/api/<content-type>` + `/api/<ct>/:id` | Public role read-by-default; write misconfig exposes CMS CRUD |
| Users-permissions | `/api/auth/*` (register, login, reset) | The auth plugin: JWT role claims, confirmed-account rules |
| Populate/relations | `?populate=*` and nested filters | Whole-graph reads including admin-only and user-relation fields |
| API tokens | `Authorization: Bearer <token>` | Scoped tokens, but scope vs route mismatches are common |
| Admin panel | `/admin` | Compromised admin = RCE via plugin/code injection paths |
| Uploads | `/api/upload` | File type/path control on media writes |
| Webhooks/settings | admin-configured | Signature and trust checks on inbound hooks |

## Reconnaissance

1. Fingerprint: `Strapi` in error bodies and the admin panel's JS bundle;
   version via `/admin/project-type` or the init payload (major versions
   differ: v4 `/api/*` vs v3 `/` prefix — the surface names shift).
2. Content-type discovery: `/api/<ct>?populate=*` probing plus the public
   `/api/content-type-explorer`-style endpoints when enabled; every type
   found is a table in the CMS.
3. Public role mapping: GET every discovered type unauthenticated — the
   readable set is the *intended* leak surface; the reportable set is what
   readable fields *contain* (relations to users, draft content, PII).
4. Admin exposure: `/admin` reachable (auth wall); version-pinned CVE match
   (historical RCEs in admin code-injection and content-type exploits —
   fingerprint first, then the tech-skill CVE battery applies).

## High-Value Tests

### Public role write drift
- POST/PUT/DELETE on each content type with *no* auth: the correct default
  denies; the common misconfig grants create/update on a type someone once
  needed for a form.
- `users-permissions` writes: `/api/users/:id` as an authenticated *normal*
  user — the plugin's own routes respect role permissions, but custom
  controllers overriding them forget the check.
- Draft/publish states: `?publicationState=preview` as public — draft content
  (unreleased products, internal notes) readable.

### Populate leakage
- `?populate=*` on public types: relations load one level; `populate[nested][on]`
   syntax reaches deeper. Compare *your own user record's* relations (second
  account) with what a public populate of an exposed type returns: password
  hashes/emails of the *author* relation (users-permissions exposes
  `users`-type relations with field-level filtering that defaults wrong on
  custom controllers).
- Filters as injection: `?filters[field][$eq]=value` with operators
  ($startsWith, $contains, $or) — beyond data exposure, custom routes that
  build raw queries from filter params are the injection surface.

### Token scope confusion
- Tokens come in flavors (read-only, full, custom per-type). Test the
  narrowest token you're issued against write routes and admin routes: scope
  checks that validate "is there a token" instead of "is the action in the
  token's permission matrix".
- Token in URL (`?token=`) on some integrations — credential leak surface.

### Reset/confirmation flow
- `/api/auth/forgot-password` enumeration behavior: account-existence oracle
  in response shape/timing.
- The reset token: JWT in older v3 (signed but not checked for expiry/
  single-use) vs one-time token in v4 — replay a used reset token
  (your second account) and test unexpired-but-used acceptance.

### Upload abuse
- `/api/upload` POST with a polyglot/PHP-in-image when the upload writes to
  a public path (`/uploads/*` served by the web server): content-type
  filtering is metadata-based by default; extension control and path
  traversal in `file.name` are the two gates to test.

## Proof Minimum

- Public write: the unauthenticated POST captured plus the same request
  denied on a correctly-scoped route (control).
- Populate leak: the relation read (second-account data) with your own-record
  control, both via the recording proxy.
- Token confusion: the token's documented scope (settings screenshot/quote)
  against the accepted action.
- Reset replay: the replayed token accepted with the original-use capture.

## False Positives / Kill Criteria

- Public GET on content the frontend already renders: intended; only
  field-level surprises (drafts, relations, non-public types) count.
- `populate=*` on a type with no sensitive relations: kill after mapping the
  schema's relation fields.
- Admin routes rejecting your tokens cleanly: the wall holds; the finding
  needs the version-CVE angle instead.

## Related Skills

- `api-security` (the general API discipline)
- `api-recon` (finding custom controllers)
- `bola-systematic-enumeration` (per-record authorization differentials)
- `insecure-file-uploads` (upload gate analysis)
