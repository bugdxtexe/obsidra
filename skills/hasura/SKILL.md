---
name: hasura
category: technologies
aliases: ["hasura", "hasura-graphql"]
description: "Hasura attack surface: admin secret exposure, anonymous role, action/webhook handler trust, console and metadata endpoints, remote schema stitching"
depends_on: [graphql, api-security]
---

# Hasura

Hasura turns a Postgres (and stitched remote) schema into a GraphQL API where
every table, relationship and custom action becomes a queryable field. The
security is layered: an admin secret, per-role query limits and row
permissions (Hasura's version of RLS), and the handlers behind actions and
remote schemas. Any layer left at default is the break: no admin secret, the
anonymous role with read-all, or a webhook handler that trusts Hasura's
internal call.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| GraphQL endpoint | `/v1/graphql` (and `/v1beta1`, `/v1alpha1/graphql`) | Per-role permissions decide every resolver |
| Admin secret | `X-Hasura-Admin-Secret` header | Full access when leaked or unset; bypasses all permissions |
| Console | `/console` | Metadata editor = database control + code exec via event actions |
| Actions | custom handlers (webhooks) | `forward_headers` and the internal handler trust model |
| Remote schemas | stitched external GraphQL | Permissions of the remote apply; stitching mistakes cross them |
| Metadata API | `/v1/metadata` | Schema/permission configuration — admin-gated by default |
| Event triggers | webhook deliveries | Signature/secret handling on outbound calls |
| JWT webhook | `/v1/auth` mode (or custom auth) | Role claim source and fixation |

## Reconnaissance

1. Fingerprint: `/v1/graphql` with a minimal query — Hasura's error shape and
   version-telling behaviors (v1/v2/v3 paths differ);
   `X-Hasura-Role` headers accepted on anonymous probes indicate role-based
   mode; `x-hasura-` headers echoed in errors.
2. Admin secret check: query with and without `X-Hasura-Admin-Secret` —
   the *same* query succeeding both ways is the headline finding; 401 both
   ways and you know the wall is up.
3. Introspection: full schema when allowed; when blocked, persisted-query ids
   and the frontend's operation names.
4. Table mapping: `user`, `users_*`, `orders`, `sessions` tables appear as
   queryable roots; the relationships (`user { orders { items } }`) map the
   join paths.

## High-Value Tests

### Anonymous role and permission drift
- Query each root as anonymous (`X-Hasura-Role: anonymous` or no auth): the
  default project templates often grant select-all to anonymous on
  user-facing tables — read second-account rows through your own query
  (two-account differential), and check argument-based row scoping (the
  permission's row filter referencing `x-hasura-user-id` session variables —
  test with another account's id in the argument the filter compares).
- Mutation drift: insert/update/delete on tables where anonymous only should
  read; `update_<table>` with row-filter confusion (the filter checks the
  *old* row, the set clause writes fields beyond it — update_by_pk with
  argument id from another account).
- Aggregate/permission gap: permission set on `select` for columns, but
  `aggregate` roots (`<table>_aggregate { count }`) granted separately —
  count-based oracles over rows you cannot read (enumeration primitive).

### Admin secret paths
- Header-fixation: requests where client-supplied `x-hasura-*` headers are
  forwarded into the auth webhook's payload (role spoofing when the webhook
  trusts them).
- The secret in logs/referrers/config (`source-secret-detection` discipline
  when found).
- `/v1/metadata` and `/console` without the secret — one 200 from either is
  the full compromise (metadata can add tables, actions with arbitrary
  handler URLs, and event triggers: DB read/write pivots).

### Action handler trust
- Actions call *your* (the operator's) webhook with the session variables.
  From the outside you test: the handler's own exposure (is it public?
  Does it verify the Hasura-internal header/secret when it exists?), and
  action arguments reaching the handler unvalidated (the handler building
  SQL/shell from them — `sql-injection`/`command-injection` discipline at
  the handler).
- `forward_headers` configured to send auth headers to the handler: the
  handler becomes a token-exfiltration point if it is attacker-reachable or
  logs them.

### Remote schema stitching
- Remote fields under weak permissions: Hasura permissions apply to the
  stitch point, but the remote's own permissions apply beneath — test
  cross-role objects (anonymous query reaching remote admin fields through
  the stitched path when only the outer layer was configured).

### Depth/complexity abuse
- `query_depth`/`allow list` settings absent: deep self-referential queries
  (user -> friends -> friends...) as DoS-class probes (rate-limited, your own
  data only).

## Proof Minimum

- Anonymous drift: the two-account query differential with own-row control.
- Admin surface: the unauthenticated `/v1/metadata` or `/console` capture.
- Handler trust: the handler request you caused (captured at a receiver you
  control when testing forward-header leakage) or the handler's injection
  response.
- Role spoofing: the spoofed-role query succeeding with the header
  transcript.

## False Positives / Kill Criteria

- Intended public roots (reference data): designed; only cross-account rows
  and mutations count.
- Admin secret rejecting every probe: the wall holds; the surface narrows to
  anonymous-role drift and handler trust.
- Introspection disabled and no operation-name sources: the schema stays
  dark; kill the table-root battery after error-shape probing.

## Related Skills

- `graphql` (resolver discipline generally)
- `postgrest` (the sibling Postgres-API surface)
- `api-security` (the API discipline)
- `source-secret-detection` (admin secrets when they leak)
