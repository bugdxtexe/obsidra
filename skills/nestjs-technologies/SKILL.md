---
name: nestjs-technologies
category: technologies
aliases: ["nestjs"]
description: "NestJS attack surface: guard bypass by route registration order, DTO mass assignment, validation-pipe scope gaps, Swagger exposure, and interceptor trust"
depends_on: [api-security, business-logic]
---

# NestJS

NestJS is decorators as architecture: guards, pipes, and interceptors
attach per-controller/per-route, and every finding is an attachment that
missed. The catalog: guards skipped on new routes, whitelist validation
leaking fields through, Swagger exposing the route surface, and interceptrs
trusting request-derived context.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| Guards | `@UseGuards`, `APP_GUARD` global | Per-route attachment; the new route without the guard is the classic |
| Validation pipes | global `ValidationPipe` vs per-route | `whitelist: true` scope; transform behavior |
| DTOs | `class-validator` decorated classes | Mass assignment through undecorated fields, nested-object bypass |
| Interceptors | `@UseInterceptors` | Request-derived data into response/context paths |
| Swagger | `/api-docs`, `/swagger` (or custom path) | Full route + DTO surface map; sometimes credentials |
| ReflectMetadata | decorators carrying roles/scopes | Role metadata mismatches (decorator says admin, handler does user) |

## Reconnaissance

1. Fingerprint: `X-Powered-By: Express` + Nest response envelope shapes;
   Swagger at `/swagger`, `/api-docs`, `/api/swagger` — the route inventory
   gift when present (DTO field lists included).
2. Route inventory from Swagger or frontend calls; group by controller
   (controller names in error messages: `Cannot GET /x` shapes).
3. Guard model inference: which routes 401/403 unauthenticated vs which
   answer — the attachment map.

## High-Value Tests

### Guard coverage
- Route-pair battery: same verb, adjacent routes (admin vs user variants)
  — hit every route unauthenticated and with each role token; any state-
  changing route answering is a candidate guard miss.
- Registration-order shapes: routes added later in a module inheriting no
  guard while sibling routes carry explicit ones — observable as the
  inconsistent 401/200 pattern per route.

### DTO mass assignment
- Undecorated fields: post a DTO with extra keys (`role`, `tenantId`,
  `isActive`) — `whitelist: true` strips them (quiet 200 identical to
  control); the *absence* of stripping (field persisted: verify via a read
  of your own record showing the new value) is the finding.
- Nested objects: `@ValidateNested()`-less DTOs accept arbitrary nested
  shapes (`user: {role: "admin"}`) — the nested path is the classic gap.
- Transform quirks: `transform: true` coercing string `"true"`/`"1"` into
  booleans/ids past type-checked business logic.

### Validation scope
- Global pipe with `forbidNonWhitelisted: false` (default): silent strip —
  see above; *per-route* pipes overriding globals with weaker config
  (`skipMissingProperties`) on specific routes: route-pair differential
  with the same invalid payload.

### Interceptor trust
- Interceptors deriving identity/tenant from request data
  (`req.headers['x-tenant']`-style): spoofable header shapes when the
  interceptor is the authz source — the two-account differential with a
  spoofed tenant header.
- Logging/cache interceptors reflecting request content into responses
  (cache poisoning paths).

### Swagger exposure
- Present in prod with full schemas: the route+DTO map (recon gift, its
  own hygiene finding when programs care); sometimes worse — try-it-out
  enabled with server credentials in examples, or staging base URLs
  naming internal hosts.

## Proof Minimum

- Guard miss: the unauthenticated/under-role state-changing call + the
  sibling guarded route as control.
- Mass assignment: your record read-back showing the injected field + the
  DTO shape evidence.
- Interceptor trust: spoofed-header call accepted vs control denial.
- Swagger: the route/schema dump capture.

## False Positives / Kill Criteria

- Whitelist stripping confirmed (field absent on read-back): the pipe is
  right; kill.
- Guards consistent across the battery: architecture holds; move to
  business logic.
- Swagger absent or credential-free: recon gift only.

## Related Skills

- `api-security` (the general discipline)
- `business-logic` (nested/transform bypass reasoning)
- `swagger`-style exposure via `api-recon`
- `auth-bypass` (guard-miss framing)

## Worked Deep-Dive: The Guard-Coverage Census

The NestJS pattern that produces real findings: controllers grown by
accretion. Enumerate every route (Swagger when present; else the frontend
call inventory), then the census:

| Route | Unauthenticated | Role token A | Role token B | Verdict |
|---|---|---|---|---|
| POST /users/:id/role | 200 (!) | 200 | 403 | no-auth guard miss |
| GET /admin/audit | 401 | 403 | 200 | correct |
| POST /orders/:id/cancel | 401 | 200 | 200 | check ids (BOLA) |

Every 200 in the unauthenticated column on a state-changing route is a
report candidate; the sibling-route control (same module, guarded) makes
the miss legible to the triager. The census table itself is the finding's
evidence artifact.

## Worked Deep-Dive: The Nested-DTO Bypass

The whitelist pipe validates top-level decorated fields; nested objects
pass through unless `@ValidateNested()` + `@Type()` decorate them. The
bypass pair: `{"name":"x"}` (clean) vs `{"name":"x","user":{"role":"admin"}}`
(persisted role — read back your record). The read-back IS the proof: a
200 alone could be silent stripping. Escalation shapes: the nested object
reaching a `save()` path directly (the ORM accepts the shape), or the
nested write landing through a different handler that validates
top-level only.

## Evidence and Recording

Guard findings bind the census rows (requests + responses). Mass
assignment binds the read-back showing the injected field. Swagger
findings bind the schema dump. All requests through the recording proxy
with role tokens labeled per account.
