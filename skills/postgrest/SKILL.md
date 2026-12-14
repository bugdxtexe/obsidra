---
name: postgrest
category: technologies
aliases: ["postgrest"]
description: "PostgREST attack surface: anonymous table access, RLS bypass via views and functions, JWT role claims, and the schema behind the API"
depends_on: [api-security, sql-injection]
---

# PostgREST

PostgREST exposes a Postgres schema as a REST API, wholesale: every table and
function in the exposed schema becomes a route, and the security is whatever
database-level controls (row-level security, role grants, JWT claims) were
configured around it. A wrong schema exposure or one missing RLS policy turns
the whole database into a public API.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Table routes | `/`, `/<table>`, `/<table>?select=...` | The schema IS the route list |
| Row filters | `?id=eq.5&field=like.x*` | Client-side "WHERE" — authorized by RLS or by nothing |
| Embedding/relations | `?select=*,other_table(*)` | Whole-graph joins; relations bypass per-table exposure if granted |
| RPC | `/rpc/<function>` | Database functions with their own grants; the SQL-injection escape hatch when they build dynamic SQL |
| JWT roles | `Authorization: Bearer` + `role` claim | The claim decides the database role; claim forgery/fixation is the authz break |
| OpenAPI | `/` (root, with accept) | The full route/schema map on default installs |

## Reconnaissance

1. Fingerprint: root `GET /` returns the OpenAPI on stock installs (schema,
   tables, columns — the entire test plan). When disabled, error-body shapes
   and `?select=` echoes confirm the engine.
2. Role model: unauthenticated role (commonly `anonymous` or the authenticator
   role's default) — test `/` and each table both unauthenticated and with
   your issued JWT; decode the JWT's `role` claim (it is often the exact
   database role name).
3. Table inventory: from OpenAPI when present; from frontend network traffic
   otherwise (the frontend's `select=` calls name tables and columns
   directly).

## High-Value Tests

### Anonymous/grant drift
- Every discovered table, unauthenticated: `GET /<table>?limit=1`. Read is
  the default grant mistake; write (`POST`, `PATCH`, `DELETE` with
  `Prefer: return=representation`) is the severe one.
- Column-level: `?select=<suspicious_column>` — grants can be per-column
  (password_hash, tokens); a 404-vs-403 shape difference tells you which
  layer denied.

### RLS bypass
- RLS protects rows only when the *connecting role* has it enforced: test
  with your JWT (role A) reading rows you should not see (second-account
  rows in user-ish tables). `?select=*` on the users table without RLS is
  the classic.
- **Views over protected tables**: a view created by the *owner* role often
  bypasses the underlying table's RLS (security definer semantics); find
  view-backed routes (OpenAPI marks them) and read through them.
- **RPC as RLS escape**: `SECURITY DEFINER` functions run as their owner —
  their grants, not the caller's RLS. `/rpc/<fn>` with arguments that
  return/modify rows the anonymous role could not reach directly.
- `set role`-style claim confusion: JWTs where the `role` claim is
  attacker-influenced (sign-up flows that let you pick a role, or tokens
  minted with a claim copied from the profile table).

### Filter/embedding abuse
- Embedding walks granted foreign keys: `?select=*,orders(*)` on a public
  "products" table reaches "orders" when the FK grant exists — per-table
  exposure bypassed via the join path.
- Filters are not injection (parameterized) on stock PostgREST — the
  injection surface is RPC functions building dynamic SQL from arguments:
  probe `/rpc/<fn>?arg=<marker'` shapes and read the error bodies
  (`sql-injection` discipline for the rest).

### Write primitives
- `POST /<table>` with a valid row; `PATCH /<table>?id=eq.<foreign>` with
  RLS either absent or permissive; `DELETE` likewise. Upsert
  (`Prefer: resolution=merge-duplicates`) as the duplicate-key primitive
  (`race-conditions-methodology` where upsert and select race).

## Proof Minimum

- Read drift: unauthenticated/JWT GET returning second-account rows, with
  own-row control; bind both via the recording proxy.
- Write: the PATCH/POST on a foreign row plus the same on your own row
  (control) — never destructive values (benign field write, restore after).
- RLS bypass: the same row read failing on the table route and succeeding on
  the view/route path — the pair is the bypass proof.
- Role confusion: the JWT payload decoded (role claim visible) plus the
  action it enabled.

## False Positives / Kill Criteria

- Intended public tables (reference data, catalogs): readable by design;
  only PII/user tables count.
- 403s on all tables unauthenticated and with JWT: grants are tight; move to
  the RPC surface.
- OpenAPI disabled with no frontend traffic to mine: the table list stays
  unknown — kill after error-shape probing finds nothing.

## Related Skills

- `api-security` (general API discipline)
- `sql-injection` (the RPC dynamic-SQL escape)
- `hasura` (the sibling Postgres-API with different defaults)
- `bola-systematic-enumeration` (row-level differentials)
