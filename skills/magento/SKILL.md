---
name: magento
category: technologies
aliases: ["magento", "adobe-commerce"]
description: "Magento attack surface: REST/GraphQL authorization, guest cart IDOR, admin routes, form keys, and the module surface beneath"
depends_on: [business-logic, graphql]
---

# Magento

Magento (Adobe Commerce) is a heavyweight commerce platform with three
distinct API surfaces (REST, GraphQL, SOAP), a guest-cart model keyed by
masked quotes, an admin panel whose routes historically relied on form-key
discipline, and a module ecosystem where one weak extension reopens the
store. The high-value classes: authorization gaps between the API surfaces,
guest-cart takeover, and price/logic abuse in checkout.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| REST API | `/rest/V1/...` (and `/rest/all/V1`) | Integration-token auth; anonymous self-permission on customer endpoints |
| GraphQL | `/graphql` | Per-query authz on resolvers; introspection maps the whole surface |
| Guest cart | quote/masked-id endpoints | Guessable or leaked masked ids = cart takeover and checkout hijack |
| Admin panel | `/admin_*` (customized path) | Form-key/CSRF discipline on state-changing admin routes |
| Checkout/payment | quote totals, shipping, payment methods | Price arithmetic and method-confusion abuse |
| Modules | `/app/code`, `/vendor/<vendor>` fingerprints | Each installed module adds routes; the classic entry |
| Publish/subscribe | message queues, cron | Async logic races |

## Reconnaissance

1. Fingerprint: `X-Magento-Cache-Debug`, version in `/magento_version`,
   static asset paths (`/static/frontend/<theme>/...`,
   `/pub/static/...`), `SearchSpring`/module headers. Edition (Open Source vs
   Commerce) changes the surface list.
2. Admin path discovery: `/admin` default vs renamed — the rename is thin
   obscurity; common renames (`/admin_*`) fall to wordlists, and
   `/rss/catalog/notif` style leaks and 404-vs-302 differences confirm the
   hit.
3. GraphQL introspection: `/graphql` with an introspection query — the
   resolver map (customer, cart, wishlist, checkout resolvers) is the test
   plan. Where introspection is disabled, schema words from error messages
   and the frontend's persisted-query ids.
4. REST namespace enum: `/rest/V1/` returns route listings on default
   installs (or errors that confirm registration); check the anonymous
   customer endpoints (`/rest/V1/customers/me` unauthenticated = shape leak).
5. Module inventory: `/pub/static/frontend/.../requirejs-config.js` and the
   bundled JS name modules; each `<Vendor>_<Module>` is a candidate CVE
   lookup.

## High-Value Tests

### Guest cart takeover
- The guest quote is masked (`masked_quote_id_`), not secret-by-design: find
  every place it travels (frontend state, order email previews, REST
  responses to your own session) and every place it is *derived* (cart id
  arithmetic).
- Test: create two guest carts (two browser sessions), then attempt cart B's
  operations using cart A's masked id with A's cookie removed — the auth
  model is "masked id IS the credential", so leakage of the id from any
  other context (email to the customer, support tool, log exposure) is the
  finding.
- Checkout hijack variant: guest cart + shipping-step email overwrite —
  can a second session redirect the order's owner (confirmation email to
  attacker) by mutating the quote's email field before order placement?

### Cross-surface authorization
- Same operation on three surfaces: customer order read via REST
  (`/rest/V1/orders/<id>`), GraphQL (customer resolver), and the frontend
  order-view URL. Implementations differ; test each with your customer token
  against *another customer's* id (your second account).
- GraphQL depth: resolvers behind `isLoggedIn` checks but not owner checks
  (the "logged in ≠ owner" gap); persisted queries hide the resolver names —
  the frontend bundle contains them.

### Admin route discipline
- State-changing admin routes (`/admin_<path>/...` POSTs): missing form key
  (`form_key` cookie/field), form key not validated server-side (drop the
  field), or CSRF exemptions on JSON routes that still mutate. Requires the
  engagement's admin account for honest probing (two admin-role accounts
  where possible).
- Mass-action endpoints (product grid bulk operations) applying beyond the
  posted selection (id-list handling).

### Price and checkout logic
- Quote-total recompute: submit a checkout where the *server* must recompute
  totals (coupon, shipping, qty change) and observe whether the client's
  submitted total is trusted. The classic: qty/price fields in the payment
  step accepted as-is.
- Shipping method confusion: select method A, submit with method B's rate —
  negative or zero shipping when the two disagree.
- Currency/scope confusion on multi-store installs: store A's currency token
  with store B's price (`store` cookie/param swap).

## Module-Level Patterns

- Extension REST controllers extending base controllers without re-adding
  the ACL (`_isAllowed` missing) — admin-session-only checks on routes that
  should be public, and vice versa.
- GraphQL resolvers in modules doing raw SQL with id interpolation (your
  order id into their query) — the module's own injection surface.
- Uninstall gaps: disabled modules whose routes still resolve.

## Proof Minimum

- Cart takeover: the masked-id operation from a foreign session with the
  owner-session control captured.
- Authorization gaps: two-customer differential on the exact request that
  leaked, plus the same request with own-id control.
- Admin CSRF: the state-changing request without form key succeeding, plus
  the same request with an invalid key (proving the check exists for other
  routes/fields).
- Logic abuse: zero/negative total checkout in the engagement's sandbox
  payment mode, full sequence captured.

## False Positives / Kill Criteria

- Masked ids that are 32-char random and never emitted anywhere else: the
  credential model is sound; only a demonstrated leak reopens it.
- GraphQL introspection disabled and resolver guessing without any schema
  source: kill after the error-message battery yields nothing.
- Admin routes behind a VPN/IP allowlist you're outside: out of engagement
  scope unless the allowlist bypass is itself the test.

## Related Skills

- `business-logic` (checkout invariant discipline)
- `graphql` (resolver authorization method)
- `bola-systematic-enumeration` (order/customer id differentials)
- `race-conditions-methodology` (quote/total recompute races)
