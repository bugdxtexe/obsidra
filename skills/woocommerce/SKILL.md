---
name: woocommerce
category: technologies
aliases: ["woocommerce"]
description: "WooCommerce attack surface: REST API keys, order IDOR, coupon logic, webhook signatures, and the WordPress base beneath"
depends_on: [wordpress, business-logic]
---

# WooCommerce

WooCommerce puts money and inventory handling on top of WordPress: orders,
coupons, payment flows and REST endpoints become the high-value surface, while
everything WordPress-level (`wordpress`) still applies
underneath. The findings that pay are object-level authorization on
order/customer endpoints, price and coupon logic abuse, and webhook signature
verification gaps.

## Attack Surface

| Surface | Where | Why it matters |
|---|---|---|
| REST API v3 (`/wp-json/wc/v3/...`) | orders, products, customers, coupons | Consumer-key/secret auth; wrong scopes or missing auth = data plane |
| Order lookup endpoints | `/order-received`, order email links | Sequential order ids + weak key = cross-customer reads |
| Coupon engine | checkout apply/discount logic | Stack, replay, and cross-cart abuse |
| Webhooks | delivery URLs + signatures | HMAC(X-Signature) over body; missing verify = forged deliveries |
| Payment gateway callbacks | gateway-specific endpoints | Amount/status confusion, replay |
| Store API (`/wc/store/...`) | cart and checkout blocks | Different auth model than v3; session-keyed, sometimes keyed by guessable values |
| WordPress core + plugins | everything under `/wp-*` | The base: see `wordpress` |

## Reconnaissance

1. Fingerprint WooCommerce: `/wp-json/` namespace listing (`wc/v3`, `wc/store`,
   `wc-analytics` visible when REST enabled), `X-WC-` headers, cart page HTML,
   readme/version leaks (`/wp-content/plugins/woocommerce/readme.txt`).
2. Auth model discovery: hit `/wp-json/wc/v3/orders` unauthenticated — the
   response shape (401 vs 403 vs data) tells you whether consumer keys are
   enforced and which roles map to which scopes.
3. Order-link grammar: place a test order (test-account checkout or the
   engagement's sandbox payment) and read the `order-received` URL — its key
   form (numeric id? id+key hash?) decides the enumeration test.
4. Webhook presence: `/wp-json/wc/v3/webhooks` and checkout-flow responses.

## High-Value Tests

### Order/customer IDOR
- `GET /wp-json/wc/v3/orders/{id}` and `/wp-json/wc/v3/customers/{id}` with
  your authenticated key at the narrowest scope: other ids should 403.
- The frontend path: `/checkout/order-received/{order}/?key=wc_order_XXXX` —
  vary the key (predictable prefix? short hex?) and the id (±1 from yours).
  Sequential ids with a weak order key are the classic cross-customer
  exposure (names, addresses, purchased items).
- Store API cart: `/wc/store/v1/cart` keyed by session; test whether a second
  session's cart token (from your second account) grants read/write on the
  first.

### Coupon logic
- Apply → remove → re-apply one coupon in a single checkout (per-transaction
  limit not enforced per-session?). Use two of your own carts.
- Stack a fixed-amount coupon until the cart goes negative (missing
  floor-check on stacked discounts) — proof at zero-value checkout with the
  platform's sandbox payment.
- Usage limits: create a coupon (admin-capable test install) or use the
  engagement-provided one and burn the usage limit across two accounts;
  over-limit application is the finding. On real programs, test only coupons
  provided to you.
- Cross-cart: a coupon minted for product A applied to product B when the
  restriction check happens client-side (verify by sending the
  server-rejected combination through the raw REST apply call).

### Webhook signature
- WooCommerce signs payloads with the webhook's delivery secret:
  `X-WC-Webhook-Signature` = base64 HMAC-SHA256(body, secret). Find receivers
  (the store's own integrations visible in config, or partner endpoints) and
  test: unsigned delivery accepted? Signature over the URL instead of body?
  Constant-time compare absent (unobservable — report only with a delivered
  forgery you caused to your own receiver)?
- Replay: re-deliver a captured legitimate payload; counters/timestamp checks
  absent means replay works (double-inventory, double-shipping).

### Payment callback confusion
- Sandbox/test-mode gateway callbacks still trusted in production mode
  (callback endpoint accepts sandbox gateway's "paid" flag).
- Amount source: does the callback carry the amount, or does the server
  re-derive it from the order? Callback-carried amounts = forgery target when
  signatures are weak.
- Order-status race: callback processing vs concurrent cancel
  (`race-conditions-methodology` for the mechanics).

## Bypass Techniques

- Consumer-key scope confusion: keys scoped to `read` used on write endpoints
  when the scope check compares the wrong capability name.
- Basic-auth-in-URL consumer keys (`ck_/cs_`) appearing in logs/referrers —
  credential leak surface (`source-secret-detection`).
- REST disabled at the settings level but the routes still registered (probe
  directly; the flag gates UI, sometimes not routing).

## Proof Minimum

- IDOR: two-customer differential (order key A reading order B) with
  own-order control; bind responses via the recording proxy.
- Coupon abuse: the discounted-to-zero checkout in sandbox with the exact
  request sequence captured.
- Webhook: the forged/replayed delivery reaching a receiver you control and
  its effect (log line, state change) captured.
- All commerce flows on the engagement's sandbox/test payment mode — never
  real payment rails.

## False Positives / Kill Criteria

- `order-received` with a 32+ random-char key rejecting guesses: the key
  model is the control; kill the enumeration angle.
- Coupons correctly validated server-side: client-side "restrictions" you
  bypassed via raw REST but the server rejected — the restriction UI is
  cosmetic only when the server also accepts.
- Webhook receivers on hosts you cannot test (out of scope): report the
  unsigned-delivery acceptance only from your own receiver evidence.

## Related Skills

- `wordpress` (the base surface)
- `business-logic` (cart/coupon invariant discipline)
- `race-conditions-methodology` (callback races)
- `bola-systematic-enumeration` (order/customer id differentials)
