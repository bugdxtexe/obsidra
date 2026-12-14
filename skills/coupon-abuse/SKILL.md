---
name: coupon-abuse
category: vulnerabilities
description: "Executable coupon and promotion abuse procedure: prove repeated, stacked, cross-account or race-won redemption and discount-value extraction, with a code inventory, exact curl and python3 probes per test, a decision tree, false positives, evidence bar, chain-to-impact and platform execution path."
depends_on: [business-logic, workflow-invariant-testing]
---

# Coupon and promotion abuse

A coupon is a priced exception: a code the server accepts as authority to reduce an amount. The
vulnerability is not the discount itself. It is a redemption rule the server does not enforce, so
one code yields more value or more redemptions than the promotion intended. Mechanism, not payload:
find the rule, find the key it is enforced on, then make the key differ from the thing being granted.

Deliverable: the code inventory with its redemption rules; the redemption series with the read-back
that shows the unintended state; the discount ledger (order total, discount amount, credit or
balance) with the arithmetic; and the named missing check (per user, per order, per tenant, global,
or value cap). A single legitimate use is not a finding, and a screen showing a discount is not
evidence.

The checkout price-integrity catalog and the impact ladder are owned by **business-logic**; the
machine, invariant and cheapest-falsifier method, and the server-state evidence standard, by
**workflow-invariant-testing**. This skill owns the promotion engine model, the redemption series
and the coupon-specific probes, and cites those owners instead of restating their models.

## Ownership and boundaries

| Neighbor skill | Owns | Used here for |
|---|---|---|
| business-logic | class catalog, price and total integrity, refund and credit arithmetic, impact ladder | T6 and T8 use its price and ledger reading; the impact ladder is its chain table |
| workflow-invariant-testing | workflow machine, invariant classes, cheapest falsifier, evidence standard | the method behind every test and the server-read evidence bar |
| race-conditions | synchronisation, window widening, single-packet technique | T7's parallel pair; this skill supplies the redemption invariant and the sequential control |
| business-logic-mapper | surface map and endpoint inventory | T1's endpoint list |
| payment-ecommerce | payment rails and settlement | T8 hands off when the refund defect is in the rail |
| idor, cross-tenant-isolation | object authorization and tenancy | T9 hands off when the code is bound to the wrong principal |
| proof-of-impact, triage-validity | severity translation and acceptance | the chain table and evidence bar feed them |

One root cause, one finding: several codes behind one missing per-user check are one finding; a
different enforcement key or a different value primitive is a different finding. Do not report the
same redemption series twice because two surfaces show it.

## Scope gate

1. Scope: `program_intel` with `action="scope"`, `platform` and `handle` confirms the storefront is
   in scope; `action="detail"` gives the summary. It returns no policy text, so the rules on
   promotions, test orders and financial steps are read from the program page and written into a
   fact first. No policy text means no financial action.
2. Identity: two researcher-owned test accounts via `obsidra_test_account` (`action="plan"` before
   `action="register"`; at most 2 per call, 8 per target, 60 s cooldown), plus one owned cart and one
   owned order per account; add a third only when a referral-loop test needs a distinct principal.
   Never a customer account, cart, code or order.
3. Codes: use codes the program supplies for testing, codes you own or can create from an owned
   account's promotion, or a code the program names in the engagement. A code found in a leak, in
   another customer's email, or in a private partner console is not yours to use.
4. Money: orders run only in a program sandbox, test merchant or test instrument. With none, the
   finding is the missing control plus the arithmetic on owned carts, never a real charge.
5. Volume: state a budget first. Six redemption attempts per hypothesis, two owned carts per
   invariant, four concurrent requests in the race test, and an enumeration cap agreed before the
   first guess (a short bounded series, not a wordlist). Stop at the first proof.
6. State and data: record every redemption, cancel the owned orders, release the credit, say what
   could not be restored, and mask codes to their last two characters so no customer email, address,
   order id or raw code reaches the report body.

## Discovery signals

| Signal | Where to find it | Why it is vulnerable |
|---|---|---|
| Code input at cart or checkout | Feature walk | Apply, remove and re-apply create distinct states |
| Code in a URL, cookie or local storage | Recorded traffic, browser session | Client-held code can be swapped, replayed or shared |
| Code constants in the JS bundle | `js_pipeline` on the client bundle | Internal or partner codes shipped to every client |
| Promo mail or in-app banner | Test mailbox, browser session | Codes bound to segments are often not bound to identity |
| Referral or invite credit | Feature walk | Self-referral and circular referral loops |
| Gift card or store credit | Feature walk | Buy, redeem and refund can form a loop |
| Subscription coupon or trial code | Plan flow | Coupon stacks on an already discounted plan |
| Admin or partner code console | Retired routes, partner docs | Weaker rule set on the older surface |
| Single-use copy in the UI | Labels, tooltips | The rule may be enforced only by the interface |
| Short code format | The code shape (4 to 6 characters) | Enumerable code space, internal codes included |
| Redemption record | Order, account or code-detail response | The record fields are the enforcement witness |
| Removed application endpoint | Archived traffic | Retired `/coupon/apply` often keeps the old rules |

## Attack surface

Endpoints: `/coupon/apply`, `/cart`, `/checkout`, `/orders`, `/orders/{id}/refund`, `/credits`,
`/referrals`, `/gift-cards`, `/subscriptions`, and the GraphQL or mobile twins of each.

Parameters and fields: `code`, `cart_id`, `cartId`, `userId`, `order_id`, `product_id`, `quantity`,
`currency`, `total`, `discount`, `credit`, `expires_at`, `used`, `usage_limit`, `per_user_limit`,
`stackable`, `exclusive`, `scope`, `tenant_id`, `promotion_id`, `referral_code`.

Surfaces: web checkout, mobile API, GraphQL mutation, admin or partner console, the retired checkout
version, the email or push deep link, and the post-purchase refund path. Every surface that prices an
order is a candidate second rule set.

## Mechanism table

| Mechanism | The assumption that breaks | Signal | Test |
|---|---|---|---|
| Per-user limit on a mutable key | The limit is keyed to a durable identity | Email case, alias or phone format resets the limit | T3 |
| Per-order limit only | The limit survives a new order | Second order accepts the same code | T2 |
| Single-use marker after a refund | A refund reverses or retains redemption correctly | Refund does not clear the marker, code reuses | T8 |
| Single-use marker written after the grant | Check and write are atomic and ordered | Duplicate submit grants twice; record shows one use | T7 |
| Apply is not idempotent | A retried request applies once | Two applications, double discount | T2 |
| Mutually exclusive codes stack | Exclusivity is enforced at redemption | A plus B both apply | T4 |
| Scope confusion | Cart and item scope are enforced as designed | Cart discount touches ineligible items | T5 |
| Cart mutation after apply | The qualifying condition is re-checked | Remove the item, discount remains | T5 |
| Threshold met then cart reduced | Minimum spend is re-checked at pricing | Drop below the minimum, discount remains | T5 |
| Discount over the subtotal | A discount never exceeds the amount it discounts | Over-100 percent becomes credit or cash | T6 |
| Negative discount value | Negative is rejected on every path | A negative amount increases the total, or refunds credit | T6 |
| Percent rounding to minor unit | The rounded parts sum to the intended discount | Residual credit from repeated rounding | T6 |
| Currency switched after apply | The discount and amount share one currency | Old discount applies to a new currency | T6 |
| Expiry checked in the client | The server decides the code is live | Expired or extended code accepted | T9 |
| Code normalisation variants | One canonical code reaches one redemption key | Case, whitespace or encoding variants each redeem | T3 |
| Code bound to a principal in the body | The binding is checked server-side | Apply with another user or tenant id | T9 |
| Cross-account redemption | A code use is spent for the redeeming principal | Account B redeems A's single-use code | T9 |
| Short code space | Codes are long enough or rate limited | Bounded guessing finds a live internal code | T10 |
| Internal or partner code leak | Secret codes are server-side only | Code in the bundle, mail or retired page | T1 |
| Referral self-invite | Referral credit needs two distinct parties | Self-referral credits the same account | T10 |
| Circular referral | Referral graph is acyclic and capped | A refers B refers C refers A, credits grow | T10 |
| Gift card buy, redeem, refund loop | Value is conserved across the three steps | Net credit after refunding the purchase | T10 |
| Refund does not apportion the discount | A refund returns what was actually paid | Full price returned on a discounted order | T8 |
| Discount survives cancel or reorder | Cancelling reverses the priced effect | Reorder carries the old discount | T8 |
| Retired surface keeps old rules | One pricing engine serves every client | Old checkout stacks what the new one blocks | T10 |
| Mass assignment on the redemption record | Server-owned fields are not writable | Apply body sets `used`, `usage_limit`, `expires_at` | T2 |
| Redemption counter race | The counter check and increment are atomic | Parallel applies each pass the check | T7 |
| Promotion on an already discounted plan | Promotion rules exclude prior discounts | Coupon stacks on the plan or trial price | T4 |

## Decision tree

```
You have a code the server accepts and one owned cart.
- Reproduce one legitimate redemption and read the redemption record: what does
  it record, keyed on what, and what limit does it count? -> T1.
- Reuse the code on a second order, or submit the apply twice -> T2.
  - Rejected -> the single-use rule holds for this key.
  - Accepted -> is the key identity, order, tenant or time? -> T3/T9.
- Change one identity axis: email case, alias, phone, tenant, session -> T3/T9.
- Add a second code or a plan discount -> T4.
- Change the cart after applying: remove the item, drop the quantity, break the
  threshold, switch currency -> T5/T6.
- Examine the amount: over-100 percent, negative, rounding, minor units -> T6.
  - Value beyond the subtotal becomes credit -> T6 and business-logic's ledger read.
- Fire the apply or checkout in parallel with a rejected sequential control -> T7.
- Refund, cancel or reorder the discounted order -> T8.
- Test expiry with the server clock and a code bound to another principal -> T9.
- Referral, gift card, trial and enumeration paths -> T10.
- Impact: value per redemption times feasible redemptions, capped by what you own.
```

## Test 1: Inventory the codes and map the enforcement key

Before spending a redemption, write what the promotion promises and what the server actually
records: code, scope, minimum spend, percent or amount, expiry, stackability, per-user and per-order
limits, and the redemption record's fields. Read the client bundle for shipped codes and the rules
the UI enforces, then pull the apply request from recorded traffic.

```bash
# One legitimate redemption, read back from three places: response, cart state, code state.
B="https://shop.example.test"; TOK="<test-account-A-token>"; CART="<owned-cart-id>"
curl -sS -o /tmp/cb-apply.json -w 'apply=%{http_code}\n' -X POST "$B/api/coupon/apply" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"code\":\"<owned-code>\",\"cartId\":\"$CART\"}"
curl -sS "$B/api/cart/$CART" -H "Authorization: Bearer $TOK" -o /tmp/cb-cart.json
curl -sS "$B/api/coupon/<owned-code>" -H "Authorization: Bearer $TOK" -o /tmp/cb-code.json
python3 -c "
import json
for n in ('apply','cart','code'):
    try: d=json.load(open(f'/tmp/cb-{n}.json'))
    except ValueError: d={'non_json':True}
    print(n, str(d)[:400])
"
```

Record the enforcement key explicitly: is the use counted against the account, the email, the phone,
the cart, the order, the tenant, the payment instrument or nothing at all? Compare the per-user,
per-order and global limits with the record, and note whether the row is created on apply or on order
completion. The answers decide which of T2, T3, T9 can work. Also grep the client bundle for shipped
codes and client-side limit copy.

## Test 2: Sequential reuse and redemptions that do not add up

The cheapest abuse: use the code again. Do it on a second owned order and by submitting the same
apply twice; then read the redemption record and the order ledger, not the response.

```bash
# Same code on two owned carts, then the read-back.
B="https://shop.example.test"; TOK="<test-account-A-token>"
for cart in "<owned-cart-1>" "<owned-cart-2>"; do
  curl -sS -o "/tmp/cb-reuse-$cart.json" -w "cart=$cart=%{http_code}\n" \
    -X POST "$B/api/coupon/apply" -H "Authorization: Bearer $TOK" \
    -H "Content-Type: application/json" -d "{\"code\":\"<owned-code>\",\"cartId\":\"$cart\"}"
done
# Then complete both orders in the sandbox and read the orders and the code detail.
curl -sS "$B/api/orders?cart=<owned-cart-1>" -H "Authorization: Bearer $TOK" -o /tmp/cb-o1.json
curl -sS "$B/api/orders?cart=<owned-cart-2>" -H "Authorization: Bearer $TOK" -o /tmp/cb-o2.json
python3 -c "
import json
for n in ('o1','o2'):
    d=json.load(open(f'/tmp/cb-{n}.json'))
    print(n, json.dumps(d)[:400])
"
```

Accepted twice is a candidate, not yet the finding: complete both orders in the sandbox and confirm
the discount settled on two orders for the same code. Then probe the record's own fields from the
apply body: `used`, `usage_limit`, `per_user_limit`, `expires_at`, `stackable`, and the owner id. A
field the form never sends but the binder accepts is mass assignment on the redemption record.

## Test 3: Identity-axis variants

If the limit is keyed to email, phone, session, tenant or any mutable field, change exactly one axis
and replay. Test the code's canonicalisation at the same time: case, surrounding whitespace, internal
whitespace, URL encoding and lookalike characters may create distinct keys or slip past a check.

```python
#!/usr/bin/env python3
# One code, one cart, one identity axis changed per series. Owned objects only.
# Usage: python3 cb_variants.py https://shop.example.test <test-token> <owned-cart-id> <owned-code>
import json, sys, urllib.request, urllib.error
URL, TOKEN, CART, CODE = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
VARIANTS = [("exact", CODE), ("upper", CODE.upper()), ("lower", CODE.lower()),
            ("space", " " + CODE), ("inner-space", CODE[:2] + " " + CODE[2:]),
            ("percent", CODE[:2] + "%20" + CODE[2:]), ("zero-width", CODE + "\u200b")]
def apply(code, account=None):
    body = {"code": code, "cartId": CART}
    if account: body["email"] = account
    req = urllib.request.Request(URL + "/api/coupon/apply",
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read(200).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace")
for label, code in VARIANTS:
    print(label, apply(code))
# Identity axis: a second owned account and a plus-address, one per series.
print("plus-address", apply(CODE, "researcher+cb@example.test"))
print("upper-address", apply(CODE, "RESEARCHER+CB@example.test"))
```

Every accepted variant needs the same read-back as T2: two settled orders, or one order with two
applications. A variant accepted but normalised to the same redemption row is the control working.
A variant accepted into a distinct row is a normalisation split and the missing canonicalisation is
the finding.

## Test 4: Stacking and exclusivity

Map which codes the policy says are mutually exclusive, then test pairs in both orders and across
scope: cart-level plus item-level, percent plus fixed amount, plan discount plus coupon, trial plus
coupon. One variable per series, and read the invoice total after each.

```python
#!/usr/bin/env python3
# Pairwise stacking matrix on one owned cart. Two owned codes only.
# Usage: python3 cb_stack.py https://shop.example.test <test-token> <owned-cart-id>
import itertools, json, sys, urllib.request, urllib.error
URL, TOKEN, CART = sys.argv[1], sys.argv[2], sys.argv[3]
CODES = ["<owned-code-A>", "<owned-code-B>", "<owned-code-C>"]
def apply(codes):
    body = {"cartId": CART, "codes": codes}
    req = urllib.request.Request(URL + "/api/coupon/apply",
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace")
for pair in itertools.combinations(CODES, 2):
    status, resp = apply(list(pair))
    total = resp.get("total") if isinstance(resp, dict) else resp
    print(pair, status, str(total)[:120])
```

Read the invoice, not just the response: two discounts on the invoice is stacking; one error with a
discount still applied is a partial-application defect. Then test the order of application and the
scope: a cart-level percent plus an item-level amount, a code applied before and after the plan
upgrade, and a code applied to a cart whose items are all ineligible for it.

## Test 5: Scope, threshold and cart mutation after apply

The discount was correct when applied; the question is what happens when the qualifying condition
changes afterwards. Remove the item, reduce the quantity, drop below the minimum spend, swap the
product for an ineligible one, and read the total each time.

```bash
# Apply to a qualifying cart, then remove the qualifying item and read the total.
B="https://shop.example.test"; TOK="<test-account-A-token>"; CART="<owned-cart-id>"
curl -sS -o /tmp/cb-apply.json -w 'apply=%{http_code}\n' -X POST "$B/api/coupon/apply" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"code\":\"<owned-code>\",\"cartId\":\"$CART\"}"
curl -sS -o /tmp/cb-remove.json -w 'remove=%{http_code}\n' -X DELETE \
  "$B/api/cart/$CART/items/<owned-qualifying-item>" -H "Authorization: Bearer $TOK"
curl -sS "$B/api/cart/$CART" -H "Authorization: Bearer $TOK" -o /tmp/cb-cart-after.json
python3 -c "
import json
d=json.load(open('/tmp/cb-cart-after.json'))
print({k:d.get(k) for k in ('subtotal','discount','total','qualifying','items') if k in d})
"
```

Repeat with quantity reduction and with a minimum-spend threshold. If the total stays discounted
after the condition is gone, or the checkout settles at the discounted price, the missing re-check
is the finding. Then check the reverse: apply to a non-qualifying cart and see whether the server
rejects it or silently accepts and reprices later.

## Test 6: Discount value, rounding and currency

The value primitive: a discount must never exceed the amount it discounts, never be negative, and
must sum to the intended total across parts. Test the extremes on one owned cart and read what the
ledger does with the residual.

```python
#!/usr/bin/env python3
# Value boundaries for one owned code. Read the cart after each apply.
# Usage: python3 cb_value.py https://shop.example.test <test-token> <owned-cart-id> "<owned-code>"
import json, sys, urllib.request, urllib.error
URL, TOKEN, CART, CODE = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def apply(overrides):
    body = {"code": CODE, "cartId": CART}; body.update(overrides)
    req = urllib.request.Request(URL + "/api/coupon/apply",
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read(200).decode("utf-8", "replace")
CASES = [("control", {}),
         ("discount-over-100", {"discount": "150%"}),
         ("negative-discount", {"discount": -1}),
         ("absurd-amount", {"discount": 10**9}),
         ("zero-percent", {"discount": "0%"}),
         ("rounding", {"discount": "33.33%"}),
         ("currency", {"currency": "IDR"})]
for label, overrides in CASES:
    status, resp = apply(overrides)
    print(label, status, str(resp)[:160])
```

A discount above the subtotal that becomes store credit or a cash-equivalent balance is the finding;
so is a negative discount that increases a refundable amount, or percentage rounding that pays a
residual each time it is applied. Compare the order total, the discount and any credit or balance
field from a second endpoint. Currency switches at apply time must reprice or be rejected; a stale
discount applied to a new currency is a value primitive in business-logic's price-integrity sense.

## Test 7: The redemption race

If the redemption counter is read, checked and written in separate steps, N parallel requests each
pass the check. The sequential control comes first: one follow-up request must be rejected, or the
code is simply unlimited and this is not a race.

```python
#!/usr/bin/env python3
# Sequential control plus a bounded parallel apply on one owned cart or one code.
# Usage: python3 cb_race.py https://shop.example.test <test-token> <owned-cart-id> "<owned-code>"
import json, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
URL, TOKEN, CART, CODE = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
def apply(_):
    body = json.dumps({"code": CODE, "cartId": CART}).encode()
    req = urllib.request.Request(URL + "/api/coupon/apply", data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read(160).decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read(160).decode("utf-8", "replace")
print("controls:", apply(1), apply(2))
with ThreadPoolExecutor(max_workers=4) as pool:
    print("parallel:", list(pool.map(apply, range(4))))
```

Race the apply, and separately the checkout carrying the code, then read the redemption record and
the order totals from a different endpoint than the one raced.
Two settled discounts for one single-use code, or a redemption count that exceeds the limit by the
number of accepted parallel requests, is the finding. Keep the run minimal: four requests, no load
anywhere, stop at first proof. The synchronisation theory and window-widening rules are owned by
**race-conditions**; the invariant and the sequential control are the ones specified here.

## Test 8: Reversal: refund, cancel and reorder

A redemption that grants value must be reversed when the order is refunded or cancelled, and a
refund must return what was actually paid. Test the three-step loop on one owned discounted order.

```bash
# Discounted order, then refund, then re-apply the same code.
B="https://shop.example.test"; TOK="<test-account-A-token>"; OID="<owned-discounted-order-id>"
curl -sS "$B/api/orders/$OID" -H "Authorization: Bearer $TOK" -o /tmp/cb-paid.json
curl -sS -o /tmp/cb-refund.json -w 'refund=%{http_code}\n' -X POST "$B/api/orders/$OID/refunds" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d '{"reason":"test"}'
curl -sS -o /tmp/cb-reapply.json -w 'reapply=%{http_code}\n' -X POST "$B/api/coupon/apply" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d "{\"code\":\"<owned-code>\",\"cartId\":\"<owned-cart-id>\"}"
python3 -c "
import json
paid=json.load(open('/tmp/cb-paid.json')); ref=json.load(open('/tmp/cb-refund.json'))
for k in ('subtotal','discount','paid_total','refunded','total'):
    if k in paid or k in ref: print(k, paid.get(k), ref.get(k))
"
```

Read the order ledger: refunded amount versus paid amount, and whether the redemption row was
released or kept. Then cancel and reorder the same items: a reorder that carries the old discount, or
a cancel that leaves the credit, is the reversal defect. The refund arithmetic itself belongs to
**business-logic**; this test is its coupon-specific reversal case.

## Test 9: Expiry, clock and cross-account binding

Expiry is a server decision and the code belongs to a principal. Test both with owned objects: a
code whose expiry you can observe, and a second test account.

```bash
# Expiry: apply after the stated end with the server clock, and with a client-supplied time.
B="https://shop.example.test"; TOK="<test-account-A-token>"; CART="<owned-cart-id>"
for body in \
  "{\"code\":\"<expired-owned-code>\",\"cartId\":\"$CART\"}" \
  "{\"code\":\"<expired-owned-code>\",\"cartId\":\"$CART\",\"now\":\"2020-01-01T00:00:00Z\"}" \
  "{\"code\":\"<owned-code>\",\"cartId\":\"<owned-cart-of-account-B>\",\"userId\":\"<account-B-id>\"}"; do
  curl -sS -o /tmp/cb-exp.json -w 'case=%{http_code}\n' -X POST "$B/api/coupon/apply" \
    -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" -d "$body"
  python3 -c "import json;d=json.load(open('/tmp/cb-exp.json'));print(str(d)[:200])" 2>/dev/null || true
done
```

An expired code accepted at the server is the finding; a client-supplied `now` that changes the
verdict is a client-authority finding. For binding, apply with A's token against B's cart or a body
`userId`/`tenant_id`, and read whether the discount lands on B's object. If the code is single-use and
B redeems it, the redemption series plus B's order is the evidence; that defect belongs to the
authorization neighbours, and the coupon-specific part is which principal the redemption is keyed to.

## Test 10: Promotion loops, enumeration and the older surface

Promotion systems grow loops: referral credit, gift cards, free trials, plan coupons. Each loop is
mintable value when the steps are individually legitimate.

```bash
# Self-referral on owned accounts: A invites A's alias, then read both balances.
B="https://shop.example.test"; TOK="<test-account-A-token>"
curl -sS -o /tmp/cb-ref.json -w 'invite=%{http_code}\n' -X POST "$B/api/referrals" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d '{"email":"researcher+cb@example.test"}'
curl -sS "$B/api/credits" -H "Authorization: Bearer $TOK" -o /tmp/cb-credit-a.json
curl -sS "$B/api/credits" -H "Authorization: Bearer <test-account-B-token>" -o /tmp/cb-credit-b.json
python3 -c "
import json
for n in ('a','b'):
    try: d=json.load(open(f'/tmp/cb-credit-{n}.json'))
    except ValueError: d={'non_json':True}
    print(n, str(d)[:240])
"
```

The loop tests: self-referral with a second owned account and an alias of the first; a circular graph
A refers B, B refers C, C refers A, checking the credit cap at each hop; a gift-card buy at a
discount, redemption at face value and refund of the purchase; a trial coupon replayed by recreating
the tenant. For enumeration, agree a cap first: a short bounded series against a short code format,
with the rate-limit key documented, and never a wordlist. For the older surface, replay the same cart
through the retired checkout route or the mobile client and compare the rules: the archived endpoint
often keeps the weaker stacking and limit checks.

## Validation

1. The code inventory records what the promotion promises and what the server enforced: scope,
   minimum spend, value, expiry, stackability, and the per-user, per-order, per-tenant and global
   limits with the key each is enforced on.
2. The redemption series exists: every request, its status, its redemption row and the resulting
   order or credit, in order, with a sequential control that was rejected.
3. The unintended state is read from the server after the series: two settled orders, a second
   redemption row, a credit balance, or an invoice whose discount exceeds the rule.
4. The arithmetic is shown: value per redemption times the redemptions you actually made, capped by
   the identity limit and the owned objects.
5. A second session or endpoint agrees, and a fresh redemption still reproduces the defect.
6. Every cart, order, account and code is researcher-owned, the budget was respected, and the changed
   state is restored or explained.
7. The missing check is named: the enforcement key, the write that is not atomic, the scope that is
   not re-checked, the canonicalisation that splits the code, or the surface that skips the rule.

## False positives

- A legitimate single use is not abuse, and a code that works is not a finding.
- A discount policy that explicitly permits stacking is product behaviour; read the terms first.
- A second order rejected by the server is the control working, not a defect.
- A client-side message saying the code was applied, with the total unchanged, is not evidence.
- An expired code shown as expired at checkout is the control; an expired code settling an order is
  the finding.
- A cart total recomputed at payment is the server doing its job; the finding is the price that
  settles.
- A duplicate response with one order is not duplication; count durable orders and redemptions.
- A rounding difference that favours the merchant, or never persists, is not a finding.
- A code found in the bundle proves exposure, not abuse; abuse needs a redemption the rules forbade.
- A cross-account attempt rejected after authentication is the control; one rejected after a partial
  write is a different finding.
- A race disproved by the sequential control is not a race; it is an unlimited code, which may still
  be a finding on the limit itself but is a different claim.
- A promotion limited to one per household with no identity signal is a policy gap to report as a
  question, not as a proved abuse.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Repeat redemption | One code, two settled orders, discount on both | Medium to high with the number of repeats |
| Identity split | Variant identity or code form yields a fresh redemption limit | Medium; grows with each axis |
| Stacking | Mutually exclusive codes both settle | Medium to high with the stacked value |
| Cart mutation | Discount survives the qualifying condition ending | Medium; the settled price is the loss |
| Value extraction | Discount above subtotal becomes credit or balance | High when the credit is spendable |
| Rounding residual | Repeated percentage rounding pays a residual each run | Medium to high with repetition |
| Race | Parallel applies each pass the single-use check | High; N redemptions for one code |
| Reversal | Refund or cancel leaves the code reusable or the credit intact | High when the loop repeats |
| Cross-account | A's single-use code redeemed by B | High: the boundary is the impact |
| Referral loop | Circular or self-referral credit grows | High when the credit withdraws or pays out |
| Gift card loop | Buy at a discount, redeem at face, refund the purchase | High when net value is positive |
| Enumeration | Short code space yields a live internal code | Medium to high with the code's value |

## Evidence bar

- The code inventory: code shape, scope, value, thresholds, expiry, stackability and the stated
  per-user, per-order, per-tenant and global limits, plus the source of the code.
- The redemption series: each apply, its status, the redemption row it wrote, the resulting order or
  credit, and the sequential control that was rejected.
- The read-back from the server after the series: orders, redemption rows, invoice, ledger or credit
  balance, with the endpoint named.
- The arithmetic: value per redemption times the redemptions made, capped by the identity limit.
- The named missing check and the surface that skips it.
- The second-read proof: a fresh session or a second endpoint showing the same state.
- The restore statement: orders cancelled, redemptions released, credits reversed, requests spent.
- Codes masked to the last two characters in the report body; raw values only in the recorded fact.

Rejected: a UI banner or an applied toast; a code echoed by the API; one discount with no settled
order; a second account claimed without its order read; a race with no sequential control; a credit
claim with no ledger; an enumeration claim without the live code's redemption; a policy violation
you inferred without a redemption. No invented volume: state the demonstrated frequency and the cap.

## Platform execution path

1. `chain-building` with `vulnclass="coupon-abuse"` before the first apply for the chain skeleton
   and proof bar; `text` with the finding summary, `family="vulnerabilities"` for siblings.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the storefront is in
   scope, `action="detail"` for the scope summary. It returns no policy text, so the promotion rules
   and the test-order permission are read from the program page and written into a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url` before registration;
   `action="register"` with `max_accounts=2` and `roles` for the two principals; `action="list"` for
   ids; `action="reveal"` with `reveal=true` only when a login needs the credential;
   `action="email_check"` with `subject_contains`, `link_regex` or `otp_regex` for a promo mail;
   `action="delete"` at engagement end.
4. `traffic_search` with `host`, `contains` for paths (`coupon`, `promo`, `discount`, `cart`,
   `checkout`, `referral`, `gift`, `credit`) and `body_contains` for fields (`code`, `coupon`,
   `discount`, `usage`, `redeem`, `promotion`), `limit` at most 10, paging with `page`;
   `traffic_get` with the row `id`; `traffic_blob` with the `hash` for a truncated body.
5. `browser_session` with `action="open"`, `action="navigate"` with the cart url, `action="checkpoint"`
   around apply and checkout, `action="screenshot"` for the applied-code surface, and `action="har"`
   to import the flow. The checkout UI is a renderer; the order record is the evidence.
6. `js_pipeline` on the storefront bundle for shipped code constants, client-side limit copy, the
   discount maths and the canonicalisation of the code string.
7. `recon_run` with `source="wayback"` or `source="commoncrawl"` and the exact `target` for retired
   checkout and coupon endpoints; `resume` continues a paged run.
8. `insert_assets` with one `endpoint` asset per action: `url`, `method`, `params` shaped as
   `{location: "body"|"query"|"header", name, value, type}`; `list_assets` first to dedupe.
9. `record_fact` once per verdict: `summary`, `detail` with the code inventory and redemption series,
   `evidence` one line per apply with status and body hash, `confidence` `observed` or `inferred`,
   `facts[]` for batched series. A negative result is a fact too.
10. `report_finding` with `vulnclass="coupon-abuse"`, `severity`, `summary`, `evidence`,
    `description` (root cause in deliverable prose), `impact`, `remediation`, `asset_ids`,
    `intent_id` and `traffic_refs` with roles `baseline`, `proof`, `verification`, `supporting`;
    `name` at class plus endpoint within 96 characters.
11. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs`, then
    `get_finding_traffic` before `update_finding_report` with the `evidence_version` read;
    `list_findings` first; `honeypot_check` before an apply loop; `add_task_hint` for a chain.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

| Id | What it establishes here |
|---|---|
| `vendor-022` | Validation and mutation in separate statements under a weak isolation level: a double-claimed coupon is named as the outcome. T7's parallel apply is that pattern. |
| `synack-067` | A check-then-write limit where each request is valid and the sequence is not. T7's sequential control and the redemption-count read. |
| `synack-003` | A client-controlled divisor and per-part rounding: the parts do not sum to the whole. T6's percentage and rounding cases. |
| `synack-045` | A priced intent that is never re-derived after the cart mutates. T5's cart mutation after apply and T6's currency switch. |
| `vendor-013` | An authorization predicate reads a stale shadow copy. A cached redemption count or an unrefreshed `used` flag is that boundary in T2 and T7. |
| `synack-049` | Limits enforced in the client through UI state and response flags. T3's variants and T10's older surface look for the missing server check. |
| `synack-036` | The binder accepts fields the form never sends. T2's apply-body probe of `used`, `usage_limit` and the owner id. |
| `given-004` | A rejected request handled before the verdict, so an error is not proof nothing ran. T8 and T9 read the record after every rejected apply. |
| `vendor-002` | The same value parsed once by the trust check and once by the routing key. T3's code canonicalisation split. |
| `vendor-030` | An opaque code treated as the authorization. T10's gift-card and referral tokens are that bearer value. |
| `synack-042` | A role granted on invite acceptance with the missing authority check one step earlier. T10's self-referral and circular referral. |
| `given-001` | Deprecation is documentation, reachability is routing. T10's retired checkout keeps the older stacking rules. |

## Pro tips

1. Read the redemption record before the code. It names the enforcement key and often the bug.
2. Apply the code, then change the cart; developers test the reverse order.
3. Test the code on a second order, not the same order twice; per-order limits hide per-user gaps.
4. Change one identity axis at a time: email case, alias, phone, session, tenant.
5. Try both request shapes: one code field and a codes array; forms and JSON.
6. Keep a rejected apply in the series: the control makes the accepted one meaningful.
7. Read the invoice and the order, not the cart widget; the settled price is the finding.
8. Refund the discounted order before claiming the code is single-use; reversal reopens it.
9. Check the older checkout and the mobile client; they often have the weaker rule set.
10. If a discount over the subtotal becomes credit, follow it to a spendable state.
11. For enumeration, agree the cap first; a bounded series with the key documented is defensible.

## Summary

Coupon abuse is a redemption-rule enforcement problem, not a discount problem. Map the code, its
scope and the key each limit is enforced on; reproduce one legitimate redemption and read the
record; then make the key differ from the grant by identity, order, cart, time, surface or
concurrency. Prove the unintended settled state with the redemption series and the server read, name
the missing check, and bound the impact by what you actually repeated. The checkout price catalog
belongs to **business-logic** and the machine method to **workflow-invariant-testing**; the
promotion engine, the redemption series and the code probes belong here.
