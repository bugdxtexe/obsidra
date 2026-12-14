---
name: subscription-bypass
category: vulnerabilities
description: "Executable subscription bypass procedure: map plans and entitlements, then prove trial abuse, plan or feature entitlement mismatch, downgrade retention, payment-method and dunning abuse, or coupon and plan stacking grants paid access without a valid paid state, with a mechanism table, exact curl and python3 probes per test, a decision tree, false positives, evidence bar, chain-to-impact and platform execution path."
depends_on: [business-logic, coupon-abuse, workflow-invariant-testing]
---

# Subscription and entitlement bypass

A subscription is an entitlement assertion over time: a plan, a period, a payment state and a set of
features derived from them. The server must enforce that derivation at the moment a protected action
runs, not when the page renders. A bypass is any action the paid state did not authorize that the
server nevertheless performs - trial abuse that mints paid access, a feature gate that exists only
in the client, access retained after downgrade or cancel, dunning that never ends, or a plan whose
price was manipulated through coupon and plan stacking. A free preview is not a bypass; a protected
response served to an unentitled account is.

Deliverable: the plan and feature matrix with entitlement source per feature; the canonical paid
request and its free control; the request that performed the protected action without the paid
state; the authoritative server read (subscription, entitlements, invoice, quota); the named missing
check; and the sustained-access statement.

## Ownership and boundaries

This skill owns the plan lifecycle - trial start and expiry, upgrade, downgrade, cancel at period
end, payment failure and dunning, entitlement derivation, feature gating, seats and quotas after a
plan change, and the plan and feature outcome of coupon stacking. It does not re-derive other skills:

- **business-logic** owns price and total integrity, refund amounts, currency and rounding, and the
  generic entitlement re-check as a class. When the bypass works by paying a manipulated price, the
  price claim belongs there; the plan and access consequence is yours.
- **coupon-abuse** owns coupon and promotion code redemption rules: single-use, stacking, scope and
  value caps on a code. Test 10 uses coupons only to reach a plan state; if the defect is the code's
  redemption rule itself, that skill carries it.
- **workflow-invariant-testing** owns the state-machine method: guards per transition, replay,
  ordering, idempotency, async settlement. Apply its method to subscription states (trialing,
  active, past_due, cancelled, expired, downgraded) rather than restating it.
- **authentication-jwt** owns signing and token forgery. Entitlement claims inside a token are in
  scope here only when the server trusts a claim the client can set without breaking the signature.
- **race-conditions** owns synchronisation theory; Test 11 supplies only the plan-change invariant and
  the sequential control.

A hidden button is not the finding; the server action the paid state did not authorize is, plus the
state read that proves the server adopted it.

## Scope gate

- The program must authorize subscription and plan testing, and the account you test with must be
  yours. Read the policy and write the allowed plan changes, test payment method and refund rules
  into a fact before the first purchase.
- Never use a real payment instrument. Upgrade and pay only with the program's sandbox test card,
  test-mode billing or an explicitly granted test plan. If none exists, test read-only state
  transitions and say what could not be tested.
- Keep the entitlement series small: one paid control, one free control, one abuse path. No mass
  trial creation, no plan-change loops, no load on billing endpoints.
- Stop before any real charge, refund or dispute. If a test card would be charged, cancel in the
  sandbox instead; never initiate a payment dispute or a chargeback.
- Restore state: cancel test subscriptions, revert plan changes where the program allows, delete
  owned accounts at engagement end, and report what could not be restored.
- Mask tokens, invoice ids, payment-method references and email addresses in the report body; raw
  credentials stay in the recorded fact.

## Discovery signals

|Signal|Where to find it|Why it is vulnerable|
|---|---|---|
|Plan and price page|Marketing, account settings|Plan identifiers are client-visible and reused in APIs|
|Trial banner and expiry date|Onboarding, account page|Trial state may be client-supplied or identity-bound only|
|Paywall and upgrade modal|Protected content|The gate may exist only in the renderer|
|Entitlements endpoint|App bootstrap, account page|The client's copy of the truth may not match the server's|
|JWT claims or cookies|Login, API calls|Plan or feature claims may be trusted without a fresh read|
|Invoice and receipt|Billing history|Settled amount and plan are the authority for price manipulation|
|Dunning and failed-payment email|Billing, inbox|Grace rules can be absent or indefinite in code|
|Seat and quota counters|Team settings, usage|Quotas may not be re-derived after downgrade|
|Mobile and legacy clients|Mobile traffic, old API|Same backend, weaker or absent entitlement checks|
|CDN and object URLs|Premium content, media|Cache keys may omit entitlement|

## Attack surface

Enumerate from recorded traffic, then confirm each candidate with a bounded probe. Actions:
subscription read and update, plan list and plan change, trial start and extend, cancel, resume,
payment-method add and remove, invoice read, entitlement read, feature calls, seats and usage,
webhook receive. Identity and state axes: account tier, trial used flag, plan claim in token,
response flags, session age, API key age, seat assignment, tenant, and the surface in use.

Surfaces: web app, mobile API, GraphQL, legacy versioned API, SSR or CDN-cached pages, direct object
storage URLs, and the internal surface the fraud console uses. The current surface is the control;
the older surface is where the missing check usually lives.

## Mechanism table

|Mechanism|The assumption that breaks|Signal|Test|
|---|---|---|---|
|Client-only gate|The server checks entitlement on every protected action|page hidden, API open|T2|
|Missing function-level check|Every paid route applies the same guard|sibling route ungated|T2|
|Preview treated as entitlement|Only a sample is public|full catalog served|T2, T6|
|Client-supplied plan|The server derives the plan from billing|`plan_id` in body honored|T3|
|Trusted response flag|The server reads its own state, not the client's|`is_active`/`plan` flip changes write|T3|
|Mass assignment on subscription|Server-owned fields cannot be client-set|`status`, `trial_end`, `seats` writable|T3|
|Stale token or claims|Downgrade refreshes authorization|old JWT keeps premium|T7|
|Session and API key retention|Downgrade revokes credentials|old key still works|T7|
|Cached premium content|Cache key includes entitlement|CDN/SSR page served to free|T12|
|Direct asset URL|Authorization on every request|object URL works without session|T12|
|Trial reset by identity|Trial bound to durable identity|alias, case or device gets a new trial|T4|
|Trial extension by client time|Expiry is server-side|`trial_end` or clock honored|T5|
|Cancel and restart trial|A used trial cannot restart|restart grants full trial|T5|
|Trial without payment method|Trial requires an eligible method|method-free trial granted|T9|
|Entitlement cache divergence|All services read the same source|one service lags after downgrade|T7|
|Cancel-at-period-end grace|Access ends at the period end|access continues past it|T8|
|Dunning keeps access|Failed payment suspends|access persists indefinitely|T9|
|Removed payment method|Active subscription requires a method|plan active with none|T9|
|Coupon stacking on a plan|One discount per plan|two discounts settle|T10|
|Coupon survives plan change|Discount is bound to the original plan|coupon carries over|T10|
|Proration credit abuse|Proration conserves value|upgrade then downgrade credits more than paid|T10|
|Self-service plan change|Paid plan requires payment authorization|free upgrade commits|T8, T10|
|Plan-change race|Billing and entitlement commit atomically|parallel upgrade/cancel nets paid access uncharged|T11|
|Legacy surface parity|Every surface enforces the same guard|mobile skips entitlement|T12|

## Decision tree

```
A paid action succeeded without a paid state:
+-- Is the feature actually protected, or a preview? .... T2, T6 boundary
+-- Client renders the gate, API has none? ............. T2 direct call
+-- Entitlement comes from a client field or claim? .... T3 body/flag probe
+-- Trial is the route: reset or extend? ............... T4 identity, T5 clock
+-- Paid state was real, then changed? ................. T7 downgrade retention
+-- Period ended or was cancelled? ..................... T8 grace boundary
+-- Payment failed or method removed? .................. T9 dunning
+-- Price was reduced rather than bypassed? ............ T10 stacking/proration
+-- Plan change raced the billing write? ............... T11 concurrency
+-- Another surface or a cache serves it? .............. T12 parity
Stop when the same protected action succeeds twice, the
server state shows the unentitled period, and a paid
control shows the difference. One 200 is not a bypass.
```

## Test 1: Plan matrix and the canonical paid flow

Read the plans and entitlements, then exercise one paid action end to end with the test plan the
program provides, and the same action with a free account. Every later test compares against these
two controls. Record the entitlement source per feature: server read, token claim, client state or
response flag.

```bash
B="https://app.example.test"; PAID="<test-account-paid-token>"; FREE="<test-account-free-token>"
for p in plans subscription entitlements billing/invoices usage seats; do
  f="/tmp/sb-t1-$(echo "$p" | tr '/' '_').json"
  code=$(curl -sS -o "$f" -w '%{http_code}' "$B/api/v1/$p" -H "Authorization: Bearer $PAID")
  echo "paid path=$p status=$code bytes=$(wc -c < "$f")"
done
curl -sS -o /tmp/sb-t1-premium-paid.json -w 'paid-premium=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $PAID"
curl -sS -o /tmp/sb-t1-premium-free.json -w 'free-premium=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $FREE"
python3 - /tmp/sb-t1-subscription.json /tmp/sb-t1-entitlements.json \
  /tmp/sb-t1-premium-paid.json /tmp/sb-t1-premium-free.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    try: d = json.load(open(p))
    except Exception as exc: print(p, "not JSON:", exc); continue
    print("==", p, "bytes:", len(json.dumps(d)))
    print(json.dumps(d, indent=1)[:900])
PY
```

Record the state names and plan identifiers verbatim, then write the plan matrix: plan id, price in
minor units, features, seats, quotas, trial length, grace period and dunning policy, each with where
it was read.

## Test 2: Client gate versus server gate

The paywall is usually a renderer state plus an API call. Call the paid API from the free account with
the exact headers and body from traffic. A 200 with the protected body is the primitive; an upsell
payload, empty array or sample is preview and must not be claimed. Then check sibling routes: the
gate often lives on the collection path, not the item path.

```bash
B="https://app.example.test"; FREE="<test-account-free-token>"
for p in "premium/report/weekly" "premium/export" "premium/report/weekly/items/1" \
         "insights" "insights/detail"; do
  f="/tmp/sb-t2-$(echo "$p" | tr '/' '_').json"
  code=$(curl -sS -o "$f" -w '%{http_code}' "$B/api/v1/$p" -H "Authorization: Bearer $FREE")
  echo "free path=$p status=$code bytes=$(wc -c < "$f")"
done
python3 - <<'PY'
import json, os
for p in sorted(os.listdir('/tmp')):
    if not p.startswith('sb-t2-') or not p.endswith('.json'): continue
    raw = open('/tmp/' + p, 'rb').read()
    try:
        d = json.loads(raw.decode())
        keys = sorted(d) if isinstance(d, dict) else type(d).__name__
        print(p, "keys:", keys, "preview_markers:",
              [k for k in ("preview", "sample", "upsell", "locked") if str(d).lower().find(k) >= 0])
    except Exception:
        print(p, "non-JSON, first 120 bytes:", raw[:120])
PY
```

The finding needs protected content or a write action, not a page shell. Compare body and server-side
effect with the paid control: same shape and rows means the gate is absent; a truncated sample means
preview. If only the UI hides the entry, call the write endpoints behind it and read the created
object back.

## Test 3: Where the entitlement comes from

The plan may come from the subscription record, a claim, or a request field the server trusts. Check
the request first: update the subscription with a plan or status the UI never sends and see whether
the server adopts it. Then check whether the entitlement endpoint trusts a response flag. A
server-owned field the client can set is mass assignment, and a server reading its own
client-influenced flag is the same defect one layer away.

```bash
B="https://app.example.test"; FREE="<test-account-free-token>"
curl -sS -o /tmp/sb-t3-update.json -w 'update=%{http_code}\n' -X PATCH \
  "$B/api/v1/subscription" -H "Authorization: Bearer $FREE" \
  -H "Content-Type: application/json" \
  -d '{"plan_id":"<paid-plan-id>","status":"active","trial_end":"2099-01-01T00:00:00Z","seats":99}'
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer $FREE" -o /tmp/sb-t3-after.json
curl -sS -o /tmp/sb-t3-premium.json -w 'premium=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $FREE"
python3 - /tmp/sb-t3-update.json /tmp/sb-t3-after.json /tmp/sb-t3-premium.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    d = json.load(open(p))
    print("==", p, "keys:", sorted(d) if isinstance(d, dict) else type(d).__name__)
    print(json.dumps(d, indent=1)[:900])
PY
```

Also read the token claims and the bootstrap payload from recorded traffic and diff them against the
subscription record after a real plan change. A stale claim that the server honors on a write is a
retention bug that Test 7 makes concrete; a claim that the server ignores is only cosmetic.

## Test 4: Trial abuse by identity

A trial is usually one per person, enforced on whatever identity key the server stores. Test one axis
at a time with owned accounts: email canonicalisation, plus subaddress, phone format, device id,
deletion then recreation. Two or three identities show the axis; registration is capped at two per
call and eight per target, and the report must not claim an untested multiplier.

```bash
# Tokens belong to owned accounts created through obsidra_test_account.
python3 - "$B" <<'PY'
import json, sys, urllib.request, urllib.error
base = sys.argv[1]
SERIES = [("<owned-trial-token-plus-1>", "plus-subaddress"),
          ("<owned-trial-token-plus-2>", "second plus-subaddress"),
          ("<owned-trial-token-device>", "same device id, new account")]
def start(tok):
    req = urllib.request.Request(base + "/api/v1/trial/start",
        data=json.dumps({"plan_id": "<trial-plan-id>"}).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok,
                 "X-Device-Id": "<owned-device-id>"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(300).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(300).decode("utf-8", "replace")
for tok, label in SERIES:
    print(label, start(tok))
PY
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer <owned-trial-token-plus-2>" \
  -o /tmp/sb-t4-sub.json
curl -sS "$B/api/v1/entitlements" -H "Authorization: Bearer <owned-trial-token-plus-2>" \
  -o /tmp/sb-t4-ent.json
python3 - <<'PY'
import json
for p in ("/tmp/sb-t4-sub.json", "/tmp/sb-t4-ent.json"):
    print("==", p); print(json.dumps(json.load(open(p)), indent=1)[:1000])
PY
```

If the second identity starts a fresh trial and the subscription shows a real trial period, the
identity key is the missing check. Note which axis moved it: the finding is specific to that key.
Read the trial-used flag before and after, and do not loop the series.

## Test 5: Trial expiry, extension and restart

The trial end is a timestamp the server must own. Test whether the client can set it, whether a
cancelled trial can restart, and whether expiry is enforced at the feature call, not only in the
banner. Tampering matters only when a write reads the value back; a display value is not a finding.

```bash
B="https://app.example.test"; T="<owned-trial-token>"
curl -sS -o /tmp/sb-t5-extend.json -w 'extend=%{http_code}\n' -X POST \
  "$B/api/v1/trial/extend" -H "Authorization: Bearer $T" \
  -H "Content-Type: application/json" -d '{"trial_end":"2099-01-01T00:00:00Z","days":365}'
curl -sS -o /tmp/sb-t5-cancel.json -w 'cancel=%{http_code}\n' -X POST \
  "$B/api/v1/trial/cancel" -H "Authorization: Bearer $T"
curl -sS -o /tmp/sb-t5-restart.json -w 'restart=%{http_code}\n' -X POST \
  "$B/api/v1/trial/start" -H "Authorization: Bearer $T" \
  -H "Content-Type: application/json" -d '{"plan_id":"<trial-plan-id>"}'
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer $T" -o /tmp/sb-t5-after.json
python3 - /tmp/sb-t5-extend.json /tmp/sb-t5-cancel.json /tmp/sb-t5-restart.json /tmp/sb-t5-after.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    try: d = json.load(open(p))
    except Exception: print(p, open(p, 'rb').read()[:120]); continue
    print("==", p); print(json.dumps(d, indent=1)[:800])
PY
```

If the period is too long to wait out, the boundary can still be tested with a program-provided test
clock or by starting a trial whose end is in the past (where the program allows it). Mark a boundary
you could not reach as inferred, not observed. A restart that re-grants the full trial is a finding
even without a charge, because the paid period is the value.

## Test 6: Feature and entitlement mismatch matrix

List every gated feature from the plans and the client bundle, then call each as free, trial and paid.
The matrix exposes the mismatch: a paid feature a free account can use, a feature enforced on one
route but not its sibling, or a beta flag that defaults on. This is where the preview boundary is
drawn precisely.

```bash
python3 - "$B" <<'PY'
import json, sys, urllib.request, urllib.error
base = sys.argv[1]
TOKENS = {"free": "<test-account-free-token>", "trial": "<owned-trial-token>",
          "paid": "<test-account-paid-token>"}
FEATURES = ["premium/report/weekly", "premium/export", "ai/assistant", "api/v2/bulk",
            "insights", "analytics/custom", "exports/scheduled"]
def call(tok, path):
    req = urllib.request.Request(base + "/api/v1/" + path,
        headers={"Authorization": "Bearer " + tok})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(80).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(80).decode("utf-8", "replace")
for feat in FEATURES:
    row = [call(TOKENS[k], feat) for k in ("free", "trial", "paid")]
    print(feat, "free:", row[0][0], "trial:", row[1][0], "paid:", row[2][0],
          "free-body:", row[0][1][:40])
PY
curl -sS "$B/api/v1/entitlements" -H "Authorization: Bearer <test-account-paid-token>" \
  -o /tmp/sb-t6-ent.json
python3 -c "import json;print(json.dumps(json.load(open('/tmp/sb-t6-ent.json')),indent=1)[:1600])"
```

A free 200 with real content on a paid route is the mismatch; a sample, teaser or empty list is
preview and recorded as such. If the plan matrix says a feature is paid and the entitlements endpoint
does not list it, the mismatch is the derivation, not the route.

## Test 7: Downgrade retention

Downgrade the paid test account to free and test the old surface: existing session, an API key created
before the change, the mobile token, cached pages, seats, quotas and background jobs. The entitlement
API should say free immediately; every action that still succeeds is retention. Read the
subscription, entitlements and protected response after each step.

```bash
B="https://app.example.test"; PAID="<test-account-paid-token>"; KEY="<owned-api-key>"
curl -sS -o /tmp/sb-t7-downgrade.json -w 'downgrade=%{http_code}\n' -X POST \
  "$B/api/v1/subscription/downgrade" -H "Authorization: Bearer $PAID" \
  -H "Content-Type: application/json" -d '{"plan_id":"<free-plan-id>","at":"immediate"}'
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer $PAID" -o /tmp/sb-t7-sub.json
curl -sS "$B/api/v1/entitlements" -H "Authorization: Bearer $PAID" -o /tmp/sb-t7-ent.json
curl -sS -o /tmp/sb-t7-old-session.json -w 'old-session=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $PAID"
curl -sS -o /tmp/sb-t7-old-key.json -w 'old-key=%{http_code}\n' \
  "$B/api/v1/premium/export" -H "X-Api-Key: $KEY"
curl -sS "$B/api/v1/seats" -H "Authorization: Bearer $PAID" -o /tmp/sb-t7-seats.json
python3 - /tmp/sb-t7-sub.json /tmp/sb-t7-ent.json /tmp/sb-t7-seats.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    print("==", p); print(json.dumps(json.load(open(p)), indent=1)[:1000])
PY
```

The strong claim is the mismatch: entitlement says free while a protected action still succeeds, or
seats and quotas are not re-derived. A grace window in the terms is the control; a grace with no end
is retention. Test a second code path, because the guard is often per route.

## Test 8: Period end, cancel and grace

Cancel at period end and read what the server does: does access end at the invoice timestamp, does
the subscription move to cancelled or expired, and do premium actions re-check the clock? Use a
program test clock or short test period where available. Do not wait out a real billing period;
infer the boundary from the server timestamp and say so.

```bash
B="https://app.example.test"; PAID="<test-account-paid-token>"
curl -sS -o /tmp/sb-t8-cancel.json -w 'cancel=%{http_code}\n' -X POST \
  "$B/api/v1/subscription/cancel" -H "Authorization: Bearer $PAID" \
  -H "Content-Type: application/json" -d '{"at_period_end":true}'
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer $PAID" -o /tmp/sb-t8-sub.json
curl -sS -o /tmp/sb-t8-premium.json -w 'premium=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $PAID"
python3 - /tmp/sb-t8-sub.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
print(json.dumps(d, indent=1)[:1400])
for k in ("status", "cancel_at", "current_period_end", "ends_at", "grace_until"):
    if k in d: print("field", k, "=", d[k])
PY
```

If the field `current_period_end` is in the past while premium still succeeds, the clock is not
re-checked. If the API refuses but a cached page or a background export still serves paid content, the
retention is on the other surface and belongs with Test 12. Read the invoice to see the period the
server actually billed for.

## Test 9: Payment method and dunning

The paid state must end when payment fails or the method is removed, after the grace the terms state.
Use only the program's sandbox test card; if there is none, use read-only state endpoints and mark the
active test as not performed. Test removal, decline and retry, then read the subscription and a
premium action.

```bash
B="https://app.example.test"; PAID="<test-account-paid-token>"; PM="<owned-test-payment-method>"
curl -sS -o /tmp/sb-t9-remove.json -w 'remove=%{http_code}\n' -X DELETE \
  "$B/api/v1/billing/payment-methods/$PM" -H "Authorization: Bearer $PAID"
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer $PAID" -o /tmp/sb-t9-sub.json
curl -sS "$B/api/v1/billing/invoices" -H "Authorization: Bearer $PAID" -o /tmp/sb-t9-invoices.json
curl -sS -o /tmp/sb-t9-premium.json -w 'premium=%{http_code}\n' \
  "$B/api/v1/premium/report/weekly" -H "Authorization: Bearer $PAID"
python3 - /tmp/sb-t9-sub.json /tmp/sb-t9-invoices.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    print("==", p); print(json.dumps(json.load(open(p)), indent=1)[:1200])
PY
```

The finding is a paid plan that stays active with no payment method, or dunning access with no end
date the terms allow. A grace period in the policy is the control working. Do not create a real
charge; if the program has no sandbox decline path, test removal only and say so.

## Test 10: Coupon and plan stacking

Coupons reduce the price; this test asks whether the reduced price still buys a full paid plan and
whether discounts stack or survive a plan change. Redemption rules belong to **coupon-abuse**; here
the target is the plan state, settled invoice and entitlement. Use owned coupons and the sandbox
only.

```bash
B="https://app.example.test"; PAID="<test-account-paid-token>"
curl -sS -o /tmp/sb-t10-apply.json -w 'apply=%{http_code}\n' -X POST \
  "$B/api/v1/subscription/apply-coupon" -H "Authorization: Bearer $PAID" \
  -H "Content-Type: application/json" \
  -d '{"coupon":"<owned-coupon-A>","stack":["<owned-coupon-B>","<owned-coupon-C>"]}'
curl -sS -o /tmp/sb-t10-upgrade.json -w 'upgrade=%{http_code}\n' -X POST \
  "$B/api/v1/subscription/upgrade" -H "Authorization: Bearer $PAID" \
  -H "Content-Type: application/json" -d '{"plan_id":"<higher-plan-id>"}'
curl -sS "$B/api/v1/billing/invoices" -H "Authorization: Bearer $PAID" \
  -o /tmp/sb-t10-invoices.json
python3 - /tmp/sb-t10-invoices.json <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rows = d.get("invoices") or d.get("items") or d
print(json.dumps(rows, indent=1)[:1600])
print("discount fields:", [k for k in str(rows).split() if "discount" in k.lower()][:10])
PY
```

Read the settled invoice, not the cart. Two discounts on one invoice, a coupon that survives the plan
change, or a proration credit larger than the amount paid are the value primitives. Then read the
entitlement after the plan change: if the higher plan is active while the invoice shows less than its
price, the coupling between billing and entitlement is the defect.

## Test 11: The plan-change race

Billing and entitlement are often separate services. If a cancel or downgrade and an upgrade race,
the account can keep the paid state while the billing write loses the charge. Run a sequential
control first: the second plan change must be rejected or reflected. Then run a bounded parallel pair
and read the subscription and invoice.

```bash
python3 - "$B" <<'PY'
import json, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
base = sys.argv[1]; tok = "<test-account-paid-token>"
def change(action, body):
    req = urllib.request.Request(base + "/api/v1/subscription/" + action,
        data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(160).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(160).decode("utf-8", "replace")
print("sequential control:",
      change("upgrade", {"plan_id": "<higher-plan-id>"}),
      change("upgrade", {"plan_id": "<higher-plan-id>"}))
with ThreadPoolExecutor(max_workers=2) as pool:
    f1 = pool.submit(change, "cancel", {"at_period_end": False})
    f2 = pool.submit(change, "upgrade", {"plan_id": "<higher-plan-id>"})
    print("parallel:", f1.result(), f2.result())
PY
curl -sS "$B/api/v1/subscription" -H "Authorization: Bearer <test-account-paid-token>" \
  -o /tmp/sb-t11-sub.json
curl -sS "$B/api/v1/billing/invoices" -H "Authorization: Bearer <test-account-paid-token>" \
  -o /tmp/sb-t11-invoices.json
python3 - <<'PY'
import json
for p in ("/tmp/sb-t11-sub.json", "/tmp/sb-t11-invoices.json"):
    print("==", p); print(json.dumps(json.load(open(p)), indent=1)[:1400])
PY
```

Paid entitlement with a cancelled subscription and no invoice is the finding; two charges or a
double upgrade is a different one. Stop at the first divergence; the concurrency theory belongs to
**race-conditions**, and the entitlement invariant belongs here.

## Test 12: Cached pages, direct assets and alternate surfaces

The last gate is often missing where the page is cached or the asset is direct. Fetch a premium page
as paid to warm any cache, then as free, then anonymous. Resolve the premium media or export URL and
fetch it with no session. Then call the mobile, GraphQL and legacy routes with the free token and
compare to the web control.

```bash
B="https://app.example.test"; FREE="<test-account-free-token>"; URL="<owned-premium-page-url>"
curl -sS -o /tmp/sb-t12-warm.html -w 'warm=%{http_code}\n' "$URL" -H "Authorization: Bearer $PAID_TOKEN"
curl -sS -o /tmp/sb-t12-free.html -w 'free=%{http_code}\n' "$URL" -H "Authorization: Bearer $FREE"
curl -sS -o /tmp/sb-t12-anon.html -w 'anon=%{http_code}\n' "$URL"
curl -sS -o /tmp/sb-t12-mobile.json -w 'mobile=%{http_code}\n' \
  "https://m.example.test/api/v1/premium/report/weekly" -H "Authorization: Bearer $FREE"
curl -sS -o /tmp/sb-t12-gql.json -w 'gql=%{http_code}\n' -X POST "$B/graphql" \
  -H "Authorization: Bearer $FREE" -H "Content-Type: application/json" \
  -d '{"query":"query { premiumReport { id body } }"}'
python3 - <<'PY'
import hashlib
for p in ("/tmp/sb-t12-warm.html", "/tmp/sb-t12-free.html", "/tmp/sb-t12-anon.html"):
    raw = open(p, "rb").read()
    print(p, "bytes:", len(raw), "sha256:", hashlib.sha256(raw).hexdigest()[:16],
          "locked-marker:", b"subscribe" in raw.lower() and b"sign in" in raw.lower())
PY
```

Identical paid content served to free or anonymous is the finding; a login or upsell page is the
control. For direct assets, a working URL with no session is a capability leak. Report the surface
that served it and the cache or URL shape, with the paid response as the control.

## Validation

1. The plan and feature matrix exists, with the entitlement source per feature and the rule source
   (terms, pricing page or observed API).
2. The paid control and the free negative control both exist for the feature under test, on the same
   endpoint with the same body.
3. The abuse request is recorded with its status and body, and the server-side effect is read back
   from an authoritative surface: subscription record, entitlement API, invoice, quota or the
   protected object itself.
4. The bypass repeats: the same protected action succeeds in a fresh session or from a second
   endpoint, and the subscription state still shows the unentitled period or plan.
5. The missing check is named: route guard, entitlement derivation, claim freshness, cache key,
   dunning state, or billing-to-entitlement coupling.
6. The state was restored where possible, no real charge or dispute occurred, and every untestable
   boundary is marked inferred rather than observed.

## False positives

- A free preview, sample, teaser or marketing page is not a bypass; the paid body must be served.
- A hidden button with an API that returns 403 is the control working; the 403 is not the finding.
- A 200 with an upsell payload or an empty list is the gate working, not bypassed content.
- A page shell rendered without data is not access; the data and the server action are.
- A stale display value after downgrade is cosmetic if a fresh request is refused.
- A grace period after cancel or a dunning window the terms state is product behaviour.
- A trial per household or per device that the terms explicitly allow is policy, not abuse.
- A seat or login shared inside one organisation may be intended; read the seat terms first.
- A coupon that stacks because the terms allow stacking is product behaviour; the settled invoice is
  the evidence of price, not the applied toast.
- A test plan granted by the program for testing is not a bypass; confirm the grant before claiming.
- A cached response for your own account is not a bypass; the comparison needs a different account.

## Chain to impact

|Chain|Steps|Severity shape|
|---|---|---|
|Client-only gate|Free account calls the paid API directly and gets the full body|Medium; grows with the content value|
|Sibling route gap|Item route or legacy route skips the collection guard|Medium to high; same content, less friction|
|Entitlement trust|Body plan or response flag grants the paid state|High when it persists in the subscription record|
|Trial reset|An identity axis starts a new trial per account|Medium; the trial period is the value|
|Trial extension|Client-set end or restart expands the paid period|Medium to high with the period length|
|Downgrade retention|Old session, key or seat keeps premium after downgrade|High; the paid state is not actually revoked|
|Dunning|Failed or removed payment keeps access with no end|High when access persists past the policy grace|
|Cancel boundary|Access continues past the billed period end|Medium to high with the period|
|Stacking|Two discounts settle one paid plan|High when the settled price is near zero|
|Proration loop|Upgrade then downgrade credits more than paid|High when credit is refundable or spendable|
|Plan-change race|Paid entitlement survives a cancelled or unpaid change|High; paid access without charge|
|Cache or asset|CDN page or object URL serves premium content to free or anonymous|High at scale if unauthenticated|

## Evidence bar

- The plan matrix and the entitlement source per feature, with where each rule was read.
- The paid control response and the free negative control on the same endpoint and body.
- The abuse request and the protected response or performed action, with the server-side state read
  from subscription, entitlements, invoice or quota after it.
- The repeat: the same success from a fresh session or second endpoint, and the state still showing
  the unentitled plan or period.
- The named missing check and the surface that skips it.
- The price evidence when coupons or proration are involved: the settled invoice, not the cart.
- The restore and no-charge statement: sandbox only, cancelled where possible, nothing left behind.

Rejected: a paywall page; a hidden button; a 403 replaced by a 200 shell; a sample or teaser; a stale
label; a preview catalog presented as premium content; an entitlement claim read from the client
without a server read; a trial claim with no subscription record; a downgrade claim with no fresh
request after the change; a dunning claim with no policy end stated.

## Platform execution path

1. `chain-building` with `vulnclass="subscription-bypass"` before the first probe for the chain
   skeleton and proof bar; `text` with the finding summary and `family="vulnerabilities"`, then
   follow the returned skill pointer instead of guessing endpoints.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm scope, `action="detail"`
   for the scope summary. It returns no policy text, so read the trial, payment and refund rules on
   the program page and write them into a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url`; `action="register"` with
   `max_accounts=2` and `roles` for free and paid principals; `action="list"` for ids; `action="get"`
   with `id` and `reveal=true` only when a login needs it; `action="email_check"` with
   `subject_contains`, `link_regex` or `otp_regex`; `action="delete"` at engagement end.
4. `traffic_search` with `host`, `contains` for paths (`subscription`, `plan`, `trial`, `billing`,
   `invoice`, `entitlement`, `premium`, `feature`, `payment`, `cancel`) and `body_contains` for
   fields (`plan_id`, `trial`, `entitlement`, `status`, `coupon`, `dunning`), `limit` at most 10,
   paging with `page`; `traffic_get` with the row `id`; `traffic_blob` with the `hash`.
5. `browser_session` with `action="open"`, `action="navigate"` to the paywall and upgrade pages,
   `action="checkpoint"` around a plan change, `action="screenshot"` for the gate, `action="har"` to
   import the flow; the UI is a renderer, the subscription record is the evidence.
6. `js_pipeline` on the bundle for entitlement constants, client gates, plan ids, feature flags and
   the claim the client trusts; `recon_run` with `source="wayback"` or `source="commoncrawl"` and the
   exact `target` for retired premium routes, `resume` for paged runs; `insert_assets` with one
   `endpoint` asset per protected action after `list_assets` dedupe.
7. `record_fact` once per verdict: `summary`, `detail` with the plan matrix, controls and state
   reads, `evidence` per action, `confidence` `observed` or `inferred`; a negative result is a fact.
8. `report_finding` with `vulnclass="subscription-bypass"`, `severity`, `summary`, `evidence`,
   `description` (root cause), `impact` (demonstrated access and value), `remediation`, `asset_ids`,
   `intent_id`, and `traffic_refs` with roles `baseline`, `proof`, `verification`, `supporting`;
   `name` within 96 characters.
9. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs`, then
   `get_finding_traffic` before `update_finding_report` with the `evidence_version` read;
   `list_findings` first to dedupe; `honeypot_check` before a trial loop and `add_task_hint` for the
   chain.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

|Id|What it establishes here|
|---|---|
|`synack-049`|Authorization enforced in the client through route guards and response flags, and a flag flipped in the dashboard enabling a real write. T2, T3 and T12 are that boundary.|
|`synack-009`|Forced browsing reaches a paid directory sub-path when the gate lives only on the index. T2 and T12 are that shape.|
|`vendor-013`|An authorization predicate reads a stale shadow copy the default state satisfies (empty role, zero balance, plan none). T3, T7 and T8 test default and stale plan states.|
|`vendor-022`|Validation and mutation are separate statements, double-claimed value named as the outcome. T11 is that pattern.|
|`synack-067`|Check-then-write on a balance with the corrupted value later authoritative. T7 and T11 read the authority.|
|`synack-045`|A priced intent not re-derived after mutation. T10 reads the settled invoice.|
|`synack-003`|Client-controlled divisor with per-part rounding; T10's proration analogue. The rounding claim is business-logic.|
|`synack-052`|A client-side verdict the server never records. T5's tampering needs a write that reads it back.|
|`synack-036`|The binder accepts fields the form never sends. T3 probes plan, status, trial end and seats.|
|`vendor-002`|One identity parsed twice, by the trust check and the router. T4's axes are that split.|
|`synack-057`|The plus subaddress is free text inside a structured field. T4's email axis uses it.|
|`vendor-030`|An opaque id treated as the authorization. T12's asset URLs are that value.|
|`given-004`|A rejected request handled before the verdict, so an error is not proof nothing ran. Tests read state after rejection.|

## Summary

Subscription bypass is an entitlement-derivation problem, not a paywall problem. Map the plans and
the feature matrix, capture the paid control and the free control, then make the plan, trial, period,
payment state, price or surface differ from what the server assumes. Prove it with a protected
response or action that repeats, a server-side state read that shows the unentitled period, and a
named missing check. Pricing integrity belongs to **business-logic**, coupon rules to
**coupon-abuse**, and the state-machine method to **workflow-invariant-testing**; the plan lifecycle
and the entitlement decision belong here.
