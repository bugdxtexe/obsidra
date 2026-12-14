---
name: sanity
category: technologies
aliases: ["sanity", "sanity-cms"]
description: "Sanity attack surface: public datasets, write tokens, preview drafts, GROQ projections, webhooks, and CORS on the query API"
depends_on: [api-security, graphql]
---

# Sanity

Sanity splits content into a **public dataset** (queried by anyone with the
project id — by design) and content that must never land there. The findings
come from exactly that boundary: user/PII documents in the public dataset,
draft leakage through preview/gratuitous-draft projections, write tokens
exposed client-side, and webhook trust gaps.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Query API | `https://<project>.api.sanity.io/v1/data/query/<dataset>` | Public by design; GROQ filters are the only guard on public docs |
| GROQ projections | `*[_type == "user"]{...}` and dereferences | Field-level leaks through projections and references into private fields |
| Drafts | `drafts.**` documents | `includeDrafts` / preview audiences leaking unreleased content |
| Write tokens | `SANITY_API_WRITE_TOKEN` in client builds | Dataset write = content injection across the site |
| Preview | `preview.sanity.io` / Live content | Draft exposure behind weak preview auth |
| Webhooks | projection/webhook config | Signed delivery verification; SSRF on receivers |
| CORS | project settings | Wildcard origins on the query API with credentialed data |

## Reconnaissance

1. Project id discovery: the frontend embeds it (`<project>.api.sanity.io`,
   `sanityProjectId` in bundles, image CDN URLs
   `cdn.sanity.io/<project>/...`).
2. Dataset names: default `production`; probe `/v1/data/query/<ds>?query=*[]{_id,_type}`
   — variants (`private`, `staging`, `drafts`) sometimes exist beside it.
3. Schema discovery: query `*[_type]` groups (the type list is the site's
   document model), then per-type field shapes from one document.

## High-Value Tests

### Public-dataset drift
- Enumerate types; for each user-ish type (`user`, `author`, `member`,
  `order`, `submission`) pull one document and inspect for PII/credentials:
  emails, phone, tokens, internal flags. The *existence* of the type in the
  public dataset is often the whole finding; the content proves it.
- Field-level guards: the dataset can expose a type but not a field via
  GROQ only if the app filters client-side (which the raw query bypasses) —
  query the projection with the field explicitly:
  `*[_type=="user"]{email, apiKey}`.

### Draft leakage
- `*[_id match "drafts.*"]` on the public endpoint: drafts in a public
  dataset leak unreleased content by design-accident.
- Projections with dereferences that cross the boundary:
  `*[_type=="post"]{...,author->{email,notes}}` — reference deref pulling
  private fields of referenced docs into a public projection.

### Write token exposure
- Client bundles carrying `SANITY_API_WRITE_TOKEN` (the build-time
  misconfiguration that ships the studio's write access to every browser):
  source-map/bundle grep for token-shaped constants; if found, verify with a
  **benign** mutation on a test document you created (or a
  no-op patch on your own test dataset when the engagement provides one) —
  never mutate the target's content.

### Webhook and CORS
- Webhook receivers (integrations visible in the site's flow): Sanity signs
  projections/webhooks; receivers skipping verification accept forged
  deliveries (double-observe: your own receiver first).
- CORS: query API responses' `Access-Control-Allow-Origin` — wildcard +
  credentialed content = cross-site read primitive for any user's session
  the browser can attach.

## Proof Minimum

- Dataset drift: the raw query + the leaked document body (redact PII to
  shapes in the report), plus the type inventory showing where it sits.
- Draft leak: the `drafts.*` query result with unreleased content.
- Token: the bundle location + the benign mutation result + immediate
  revert, all through the recording proxy.

## False Positives / Kill Criteria

- Public marketing content in the public dataset: the design; only
  non-public content types count.
- Drafts absent from the public endpoint: the preview boundary holds; kill
  the drafts angle.
- Token absent from bundles: studio write stays server-side; the
  configuration is correct.

## Related Skills

- `api-security` (the query API discipline)
- `source-secret-detection` (write-token hunting in bundles)
- `strapi` (sibling headless-CMS class for comparison)
- `business-logic` (projection/dereference boundary reasoning)

## Worked Deep-Dive: The Projection Boundary

A travel site keeps its editorial content in the public dataset and its
user accounts in what it believes is a private one — same project, two
datasets. The query API's dataset is a path segment, and GROQ references
cross datasets only via configured cross-dataset references. Two boundary
failures occur in practice:

1. **The private content landed in the public dataset anyway**: migration
   or backfill scripts writing user documents (`_type: "user"` with email,
   phone, travel-document numbers) into `production`. The test:
   `*[_type == "user"][0...5]{email, phone}` against the public endpoint —
   any rows mean the boundary was organizational, not technical.
2. **A public projection dereferences into private-linked fields**: the
   post document's `author` reference resolves into fields the public
   content API technically serves (`author->{email}`) because the reference
   target type lives in the same dataset with permissive field visibility.

Report shape: the dataset row inventory (types × counts), the leaked
document shape (PII redacted to field names + formats), and which boundary
failed (content placement vs projection deref). Remediation differs
completely between the two.

## Evidence and Recording

Every query runs through the platform's recording proxy where possible;
the raw query string is the artifact (it IS the proof — anyone can re-run
it). Findings bind the query + the response. Dataset inventories are
recorded as facts so the planner can weigh "public dataset holds PII-type
documents" across all downstream intents.

## Chains

Per `chain-building` (info-disclosure): dataset drift → user-document
read → enumeration of ids (the `_id` grammar is queryable) →
`bola-systematic-enumeration` on the app's own endpoints using the leaked
ids. Draft leakage chains into `business-logic` (pre-release content
arbitrage) only when a demonstrable pre-release window exists.
