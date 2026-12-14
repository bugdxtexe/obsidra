---
name: contentful
category: technologies
aliases: ["contentful"]
description: "Contentful attack surface: management tokens, preview keys, space enumeration, webhook trust, and the delivery-vs-preview boundary"
depends_on: [api-security, source-secret-detection]
---

# Contentful

Contentful's security is two keys and two audiences: the **delivery API**
(published content, public-by-key) and the **preview API** (drafts,
preview-key). The findings: preview keys shipped where delivery keys belong,
management tokens (full space control) leaked into clients, space
enumeration across environments, and webhook receivers trusting unsigned or
loosely-verified deliveries.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Delivery API | `cdn.contentful.com/spaces/<id>/entries` | Published content; the *content types* decide what leaks |
| Preview API | `preview.contentful.com/spaces/<id>/entries` | **Draft content**; preview key guards it |
| Management API | `api.contentful.com` + management token | Full space control incl. webhooks and users |
| Spaces/environments | space ids + `environments/<name>` | Content drift between environments; enumeration |
| Webhooks | space-configured | Signed with an HMAC secret; receivers skipping verification |
| GraphQL | `graphql.contentful.com` | Per-audience endpoints mirroring the REST split |

## Reconnaissance

1. Space id + delivery key discovery: the frontend embeds both by design
   (`cdn.contentful.com/spaces/<id>/entries?access_token=<delivery-key>`).
   The delivery key is public; the **space id is the enumeration unit**.
2. Content-type inventory: `?content_type=` shapes from frontend calls;
   pull one entry per type and inspect fields for non-public data (author
   emails, internal flags, PII fields the model grew).
3. Environment probing: `?environment=master` default; siblings
   (`staging`, `dev`) sometimes exist with looser content.

## High-Value Tests

### Preview/delivery key confusion
- The preview API key shipped in a client (bundle grep for
  `preview.contentful.com` + token): drafts readable client-side — verify
  with a preview GET of a known draft (unreleased content as proof).
- Delivery responses including draft states: `?include=...` + `sys.`
  projections that leak revision/staged fields.

### Management token exposure
- Management tokens in bundles/configs/envs (`source-secret-detection`):
  full space control — verify with a benign management GET
  (`/spaces/<id>/entries?limit=1`), never a mutation. Token scopes
  (content-only vs full) decide the severity line.

### Space/environment enumeration
- Space ids are not secret but cross-space reference abuse is real: entries
  referencing other spaces (cross-space links) — a public space linking
  into a private space's entry when the link resolves with the public key.
- Environment drift: staging environment carrying production-shaped PII
  (test users seeded with real data) — probe environments for
  production-looking content.

### Webhook trust
- Contentful signs webhook deliveries (custom HMAC secret per webhook):
  receivers that verify nothing accept forged deliveries — test against
  your own receiver first; report the unsigned acceptance with the forged
  delivery's effect.

## Proof Minimum

- Key confusion: the bundle location + the preview GET returning draft
  content.
- Management token: the artifact + the benign GET; scope noted from the
  token's profile.
- Cross-space/environment: the entry reference or environment response
  with the production-shaped data.
- Webhook: forged delivery effect on your receiver.

## False Positives / Kill Criteria

- Delivery key in the frontend: by design; only the *content types* it
  exposes matter (published marketing content is intended).
- Preview key never client-side: the draft boundary holds.
- Single `master` environment: no drift surface.

## Related Skills

- `api-security` (API discipline)
- `source-secret-detection` (token hunting)
- `sanity`, `ghost` (sibling headless-CMS boundary shapes)
- `business-logic` (environment/audience boundary reasoning)

## Worked Deep-Dive: The Three-Key Model in Practice

The confusion matrix to test on any Contentful integration:

| Key found in | Intended audience | Finding when |
|---|---|---|
| Frontend bundle, `cdn.contentful.com` calls | Delivery (published) | intended — check content types only |
| Frontend bundle, `preview.contentful.com` calls | Preview server-side | **drafts client-readable** |
| Build/config artifacts | Management (CI-side) | expected location — severity from artifact exposure (public repo, deploy logs) |
| Frontend bundle, management-shaped | Management | **space takeover client-side** |

The preview-key-in-client case is the most common: staging builds ship the
preview key and get promoted. The proof: the preview GET returning draft
entries (capture one unpublished title verbatim, redact body), plus the
bundle location line. The management case proves with the benign space GET
and reports at the token's actual scope.

## Space/Environment Drift Walkthrough

1. From the frontend: space id + `?environment=` values used per
   environment (staging frontend → staging env).
2. Query the delivery API with the production key for each environment
   name discovered (`master`, `staging`, `dev`): environments the delivery
   key can read.
3. The drift finding: an environment carrying production-shaped user data
   (real emails in a `staging` space) — the report pairs the environment
   query + the data shape, gated on PII being genuinely present.

## Evidence and Recording

Key-confusion findings bind the bundle location (file + line) and the
verifying GET. Environment findings bind the query per environment. All
requests through the recording proxy; the token values themselves are
never written into findings (shape/length only).
