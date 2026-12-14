---
name: ghost
category: technologies
aliases: ["ghost", "ghost-cms"]
description: "Ghost attack surface: admin API keys, member/subscriber flows, preview draft exposure, webhook SSRF, and the Ghost-Admin header trust"
depends_on: [api-security, auth-bypass]
---

# Ghost

Ghost separates a public content API from an admin API whose key is a single
`Authorization: Ghost <id>:<secret>` pair, and a member/subscriber system on
the public side (newsletters, paid tiers). The findings: admin key leakage
(content + config control), member-tier authorization gaps on member
endpoints, draft/preview exposure, and webhook SSRF on the admin side.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Content API | `/ghost/api/content/...` | Public key auth; posts/pages/tags/members-ish types readable |
| Admin API | `/ghost/api/admin/...` | `Ghost <id>:<secret>` key; content + settings + users control |
| Member flows | `/members/...`, newsletter signup, account links | Tier gates (free vs paid) enforced per endpoint |
| Preview | `/p/<uuid>`, preview links | Draft exposure through preview links |
| Webhooks | admin-configured | SSRF: admin-side webhook URL fetch (with the key holder) |
| Session/SSO | `/ghost/api/admin/session` | Staff auth; magic-link reset |

## Reconnaissance

1. Fingerprint: `/ghost/api/content/posts/?key=` shapes in the frontend
   calls (the public content key is embedded by design), `X-Powered-By:
   Ghost` (older), the Ghost admin login page at `/ghost/`.
2. Public key + types: pull `/ghost/api/content/posts/?key=<public>` and the
   other content endpoints (`pages`, `tags`, `authors`, `tiers`): the type
   inventory; note which member-adjacent types appear.
3. Preview grammar: `/p/` links on unpublished posts use a uuid — the
  link form is the enumeration surface.

## High-Value Tests

### Member-tier authorization
- Paid-member endpoints (newsletter issues, member-only content,
  `/members/api/...`): free-tier account vs paid-tier account
  (engagement-provided) differential — the free account reading
  member-only content is the classic.
- Self-service member data: `/members/...` self endpoints — another
  member's id/email in any parameter (own-data control), and the member
  session's portability (session token from account A accepted for
  account B's reads).

### Admin key leakage
- The admin key is one high-value secret: bundles/configs/env leaks
  (`source-secret-detection`) — content APIs embed the *public* key (fine);
  the *admin* key in any client artifact is a critical finding. Verify
  with a benign admin GET (`/ghost/api/admin/posts/?limit=1`) — read-only,
  never a mutation.
- Admin key privileges include webhook creation: the SSRF shape — an
  attacker with the key (or an admin session) points a webhook at internal
  URLs; on authorized engagements prove with your own receiver first, and
  internal reach only with an in-scope internal vantage.

### Draft and preview exposure
- `/p/<uuid>` enumeration: uuid form (v4 random — enumeration dead if so;
  test the link-leak paths instead: preview links in public RSS/sitemap/
  social-card fetches, or sent to non-staff).
- Content API `status: draft` filters on public key (the `filter`
  parameter reaching drafts when the public audience is misconfigured).

### Session and reset
- Magic-link resets: link token entropy, single-use enforcement (replay a
  used link from your second account), and delivery-target trust after an
  email change.
- Staff session cookie scope: admin session accepted on member endpoints
  with member context confusion (staff-as-member privilege weirdness).

## Proof Minimum

- Tier bypass: free vs paid two-account differential with the paid-content
  response captured.
- Admin key: the leaking artifact location + the benign GET response.
- Draft: the preview/draft content with the query or link that produced it.
- Webhook SSRF: your-receiver callback (and internal callback only with the
  internal vantage held).

## False Positives / Kill Criteria

- Public content API exposing published posts: the design.
- `/p/<uuid>` v4 links never leaking anywhere: enumeration dead; kill after
  the leak-path battery (RSS/sitemap/cards) runs empty.
- Admin key absent from client artifacts: clean; the admin surface is
  behind staff auth only.

## Related Skills

- `api-security` (API discipline)
- `auth-bypass` (tier/member gates)
- `source-secret-detection` (admin key hunting)
- `ssrf` (webhook fetch shapes)

## Worked Deep-Dive: The Member-Tier Differential

Setup: an engagement with a free account A and paid account B (both
provided). The member-only newsletter issues sit behind `/members/`
endpoints that the theme renders for paid sessions.

1. Capture B reading one member-only issue (the response shape, the
   endpoint the theme actually calls).
2. Replay the same request with A's member session: the differential is
   the finding — 200 with content (bypass) vs 402/redirect (control).
3. Extend honestly: a single endpoint bypass is tier-bypass on that
   surface; check the sibling endpoints (archive search, RSS feed with
   member token, email-content API) before writing the scope of the
   finding — the report states which endpoints bypass and which enforce.
4. Common root causes behind the differential: tier checks in theme
   templates (server-skipped when the raw API is hit), tier middleware on
   some routes only, or caching that serves B's content to A (the
   cache-poisoning interaction — the `x-cache` headers decide).

## Worked Deep-Dive: Admin-Key Severity Line

The admin key finding's severity is the key's scope: content-admin keys
(content mutation, no settings) vs full keys (settings, users, webhooks).
The benign verification GET tells you which; the report quotes the scope,
and the impact statement stops at the demonstrated read + the quoted scope
("with this key an attacker could X" where X comes from the scope, not
imagination). Webhook-SSRF under a leaked full key is a stated chain
(prequiring the key), not a separately-proven one.

## Evidence and Recording

Member differentials bind both session requests through the proxy. Admin
key verification is the benign GET transcript. Webhook SSRF proofs use
your own receiver first; internal reach only with the internal vantage
per `prerequisite-validation`.
