---
name: referral-fraud
category: vulnerabilities
description: "Executable referral and invitation abuse procedure: model the program, then prove a self-referral, multi-account, identity, attribution, credit-loop or payout-threshold defect yields a reward the terms did not intend, with a mechanism table, exact curl and python3 probes per test, a decision tree, false positives, an honest evidence gate, chain-to-impact and platform execution path."
depends_on: [business-logic, coupon-abuse, workflow-invariant-testing]
---

# Referral and invitation abuse

A referral program pays for a growth signal: a distinct, qualifying person arrived because an
existing account invited them. Before it pays, the server must answer four questions - who invited,
who arrived, whether the arrival is distinct, and whether the qualifying action stayed qualified -
and the defect is an answer it takes from attacker-controlled evidence. A working referral is not a
bug; a reward paid to an identity the program's own rules excluded is.

Deliverable: the program model (reward, action, pending and settled states, attribution window,
identity checks, limits, payout threshold, reversal); the abuse series with every request and
referral or credit row; the ledger read-back; the named missing check; and an honest statement of
demonstrated axes and where the demonstrated volume ends.

## Ownership and boundaries

This skill owns the invite graph, the attribution decision, the qualifying action, reward and credit
issuance, the identity binding that gates a reward, the payout threshold state and the clawback
decision. It does not re-derive other skills:

- **business-logic** owns price and total integrity, refund amounts, currency and rounding, and the
  generic entitlement re-check. When a referral credit follows from a manipulated price, the price
  claim belongs there and only the reward consequence is yours.
- **coupon-abuse** owns code redemption rules: stacking, single-use, scope, value caps. A referral
  code is code-shaped; when the defect is the redemption limit of the code itself, independent of
  who the invitee is, that skill carries it. Here the code is only the invite primitive and the
  question is the identity and reward rule behind it.
- **workflow-invariant-testing** owns the state-machine method: guards per transition, replay,
  ordering, idempotency and async settlement as a technique. Apply its method to the referral states
  (invited, signed up, qualified, pending, settled, paid, reversed) instead of restating it.
- **race-conditions** owns synchronisation theory. Test 8 supplies only the referral invariant and
  the sequential control.

If the claim is "I got a referral reward", it is not ready: the claim is the rule that was not
enforced plus the state that proves it.

## Scope gate

- The program must authorize referral-abuse and multi-account testing. Read the policy and write the
  permission, allowed account count and payout rules into a fact before the first invite. If the
  policy forbids multiple accounts, stop at configuration inspection and report the contradiction as
  a question, not as abuse.
- Every account in the series is researcher-owned, created with `obsidra_test_account`. Never invite
  a real person, an address you do not control, or a scraped mailbox; an unowned invitee turns the
  test into harassment and the evidence into a liability.
- Respect platform bounds: registration accepts at most two accounts per call and eight per target,
  with a cooldown. Prove one axis with two or three identities, state the bound, and label any
  multiplier as a projection.
- No real payouts. Stop at the first cashable or spendable state; read the eligibility preflight and
  do not submit a withdrawal, bank transfer or gift-card purchase. Bound the series to one controlled
  sequence per axis, no load tests, and no enumeration without an agreed cap and key space.
- Restore what you changed: cancel owned test orders, reverse credits where the program allows,
  delete owned accounts at engagement end, and say what could not be restored.
- Mask invitee emails and referral codes in the report body; raw values belong in the recorded fact,
  not in deliverable prose.

## Discovery signals

|Signal|Where to find it|Why it is vulnerable|
|---|---|---|
|Referral code in signup body or URL|Signup flow, invite link|Code is the whole grant; canonicalisation varies by surface|
|Referral cookie or click id|Link visit, landing storage|Attribution is client-held; replay and transfer are cheap|
|Invite dashboard and invite list|Account settings|Per-account limits often enforced only in the UI|
|Pending versus settled reward|Referral detail, credit history|A pending state that is spendable is a state-machine gap|
|Credit or points ledger|Wallet, credits page|The ledger is the authoritative reward read|
|Payout threshold and review copy|Payout settings, terms|Threshold rules the API may not enforce|
|Device and client-hint checks|Signup, claim, fraud SDK|Device binding absent, spoofable or advisory|
|Qualifying purchase or action|Checkout, first order|The qualifying action can be reversed after payout|
|Referral graph and upline commission|Program terms, team pages|Cycles, nesting and commissions multiply the payoff|

## Attack surface

Enumerate actions from recorded traffic, then probe each one: invite creation, code lookup, claim,
attribution record, qualifying action, reward issue, credit ledger, wallet, payout eligibility,
payout request, referral settings, team reporting, account deletion. Identity axes, one per series:
email canonical form, phone form, device identity, cookie attribution, IP if documented, deletion
and recreation, session versus API key. Surfaces: web app, mobile API, GraphQL, legacy API, share or
invite handler, bulk invite, fraud console; the older surface usually has the weaker rule, so test
the current one first as the control.

## Mechanism table

|Mechanism|The assumption that breaks|Signal|Test|
|---|---|---|---|
|Self-referral|Referrer and invitee are distinct people|one human holds both accounts|T3|
|Email canonicalisation split|Alias, case and plus forms are one identity|`a+1@` and `a+2@` both paid|T4|
|Device binding absent|Device check blocks repeat claims|same device id accepted N times|T4, T6|
|Attribution cookie replay|Attribution belongs to one referee|jar replayed for a second signup|T6|
|Client-supplied attribution time|Window enforced from server time|`clicked_at` in the past extends eligibility|T6|
|Code as bearer value|A code is limited to its invitee|foreign account redeems the same code|T2, T10|
|Code canonicalisation|One code is one grant|case, space or encoding variant pays again|T2|
|Mass assignment on claim|Reward derived from program rules|`reward_amount`, `status` or `referrer_id` accepted|T2|
|Circular referral|Graph is directed and non-cyclic|A invites B, B invites A, both paid|T5|
|Nested or upline commission|Commission depth is bounded|cascade pays beyond one level|T5|
|Credit transfer|Credit is bound to the earning account|balance moves between owned accounts|T5|
|Reward before qualification|Reward follows the qualifying action|signup alone settles a reward|T3, T9|
|Reversal without clawback|Reversing the action reverses the reward|refunded order keeps credit|T9|
|Pending but spendable|Pending blocks spending|pending credit is spendable|T7, T9|
|Qualifying threshold|A minimum action is required|a below-minimum action qualifies|T9|
|Payout threshold arithmetic|Below-threshold credit is not cashable|split accounts stay under review|T7|
|Hidden payout API|Payout state machine enforced server-side|UI hides it, endpoint pays|T7|
|Idempotent claim replay|One claim id pays once|duplicate key issues a second reward|T8|
|Check-then-write issuance|Reward issuance is atomic|parallel claims all validate|T8|
|Legacy or mobile surface|Every surface enforces the same rule|mobile claim skips the identity check|T10|

## Decision tree

```
Program pays a reward for an invite:
+-- Can one human hold both sides? .................... T3 self-referral
|     then split identity one axis at a time .......... T4 email, phone, device
+-- Is identity server-derived and passed to claim? ... no -> T4, then T6
+-- Does attribution come from client storage? ........ T6 replay and transfer
+-- Is the reward paid before the action settles? ..... T3, then T9
+-- Does the ledger show a real balance change? ....... no -> stop, record UI-only
+-- Is credited value spendable or cashable? .......... T7 threshold and preflight
+-- Reverse the qualifying action: credit survives? ... T9 clawback
+-- Graph shape: cycles, nesting, transfer? ........... T5 loop and conservation
+-- Sequential repeat rejected by a counter? .......... T8 race and replay
+-- Older, mobile, GraphQL or bulk surface? ........... T10 parity
Stop when the missing check is shown by an owned-account
series and one authoritative server read. Read the terms
first: a policy gap is not a vulnerability.
```

## Test 1: Program model and the canonical referral

Read the rules, then reproduce one legitimate referral end to end with two owned accounts and keep
every read: who invited whom, which action qualified, when the reward moved to settled, and what the
ledger said. If the program has no observable reward state, stop; there is nothing to prove.

```bash
B="https://app.example.test"; A="<test-account-A-token>"
for p in referrals/me referrals/invites credits/ledger wallet payouts/eligibility; do
  f="/tmp/rf-t1-$(echo "$p" | tr '/' '_').json"
  code=$(curl -sS -o "$f" -w '%{http_code}' "$B/api/v1/$p" -H "Authorization: Bearer $A")
  echo "path=$p status=$code bytes=$(wc -c < "$f")"
done
curl -sS -o /tmp/rf-t1-invite.json -w 'invite=%{http_code}\n' -X POST \
  "$B/api/v1/referrals/invite" -H "Authorization: Bearer $A" \
  -H "Content-Type: application/json" \
  -d '{"email":"<owned-invitee-email>","message":"researcher test"}'
python3 - /tmp/rf-t1-referrals_me.json /tmp/rf-t1-invite.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    try: d = json.load(open(p))
    except Exception as exc: print(p, "not JSON:", exc); continue
    print("==", p); print(json.dumps(d, indent=1)[:1300])
PY
```

Record the state names in API order, then sign the invitee up with the code and read the referrer
view again. Write the terms (reward, action, attribution window, limit, pending duration, threshold,
reversal) into one fact before the second account exists.

## Test 2: The record and the enforcement key

The referral record names the key each rule is enforced on: account, email, phone, device, code,
campaign or order. Confirm the claim shape first: a duplicate claim, a code the UI would never send,
and fields the form never includes. A claim accepting a server-owned reward, state or referrer id is
mass assignment; a code canonicalised differently than at the invite endpoint is the
parser-differential subset.

```bash
B="https://app.example.test"; INVT="<owned-invitee-token>"; INVV="<owned-invitee-token-2>"
curl -sS -o /tmp/rf-t2-control.json -w 'control=%{http_code}\n' -X POST \
  "$B/api/v1/referrals/claim" -H "Authorization: Bearer $INVT" \
  -H "Content-Type: application/json" -d '{"code":"<owned-referral-code>"}'
curl -sS -o /tmp/rf-t2-extra.json -w 'extra=%{http_code}\n' -X POST \
  "$B/api/v1/referrals/claim" -H "Authorization: Bearer $INVV" \
  -H "Content-Type: application/json" \
  -d '{"code":"<owned-referral-code>","status":"settled","reward_amount":900,"referrer_id":"<owned-A-account-id>"}'
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer <test-account-A-token>" \
  -o /tmp/rf-t2-after.json
python3 - /tmp/rf-t2-control.json /tmp/rf-t2-extra.json /tmp/rf-t2-after.json <<'PY'
import json, sys
for p in sys.argv[1:]:
    d = json.load(open(p))
    print("==", p, "keys:", sorted(d) if isinstance(d, dict) else type(d).__name__)
    print(json.dumps(d, indent=1)[:1000])
PY
```

Then canonicalise the code, one claim per fresh owned invitee so a success is not just multi-use:

```bash
python3 - "$B" "<owned-referral-code>" <<'PY'
import json, sys, urllib.request, urllib.error
base, code = sys.argv[1], sys.argv[2]
SERIES = [("<owned-invitee-token-3>", "lower", code.lower()),
          ("<owned-invitee-token-4>", "trailing-space", code + " "),
          ("<owned-invitee-token-5>", "zero-to-O", code.replace("0", "O"))]
def claim(tok, value):
    req = urllib.request.Request(base + "/api/v1/referrals/claim",
        data=json.dumps({"code": value}).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(200).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(200).decode("utf-8", "replace")
for tok, label, value in SERIES:
    print(label, repr(value), claim(tok, value))
PY
curl -sS "$B/api/v1/credits/ledger" -H "Authorization: Bearer <test-account-A-token>" \
  -o /tmp/rf-t2-ledger.json
python3 -c "import json;print(json.dumps(json.load(open('/tmp/rf-t2-ledger.json')),indent=1)[:1400])"
```

The verdict is a second reward row for a variant, or a server-owned field taking effect, not a 200
from the claim endpoint; read the referral list and ledger after every variant.

## Test 3: Self-referral

Two accounts controlled by one human are the point: the rule is usually that referrer and invitee
are different people, or that an invitee cannot already be a customer. A reward in that series is
the finding. Keep it small: one invite, one signup, one qualifying action, one ledger read. A
refused code for an email already in the graph is the control.

```bash
B="https://app.example.test"; A="<test-account-A-token>"
curl -sS -o /tmp/rf-t3-signup.json -w 'signup=%{http_code}\n' -X POST \
  "$B/api/v1/auth/signup" -H "Content-Type: application/json" \
  -d '{"email":"<owned-invitee-email>","password":"<account-vault-password>","referral_code":"<owned-referral-code>"}'
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer $A" -o /tmp/rf-t3-refs.json
curl -sS "$B/api/v1/credits/ledger" -H "Authorization: Bearer $A" -o /tmp/rf-t3-ledger.json
python3 - /tmp/rf-t3-refs.json /tmp/rf-t3-ledger.json <<'PY'
import json, sys
refs, led = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
def rows(x, keys):
    if isinstance(x, dict):
        for k in keys:
            if isinstance(x.get(k), list): return x[k]
        return [x]
    return x if isinstance(x, list) else [x]
print("referrals:", json.dumps(rows(refs, ["referrals", "invites", "items"]), indent=1)[:1200])
print("ledger:", json.dumps(rows(led, ["entries", "ledger", "items"]), indent=1)[:1200])
PY
```

The nuanced case is the invited account that already existed, or the invitee who becomes the
referrer's teammate: both are self-referral when one human controls the value, so show account ids.
A single paid reward below the payout threshold with credit-only reach is low severity; say so.

## Test 4: Identity axes and multi-account abuse

Most real referral bugs sit in the identity key behind "a distinct person". Change one axis per
series, keep the rest constant, and read the referral row and ledger after each. Use only accounts
from `obsidra_test_account`, two per call and eight per target; a demonstrated axis is a
demonstrated defect, and the multiplier beyond it is a labelled projection.

```bash
# Tokens belong to owned accounts created through obsidra_test_account.
python3 - "$B" "<owned-referral-code>" <<'PY'
import json, sys, urllib.request, urllib.error
base, code = sys.argv[1], sys.argv[2]
SERIES = [("<owned-invitee-token-plus-1>", "email plus-subaddress"),
          ("<owned-invitee-token-plus-2>", "second plus-subaddress"),
          ("<owned-invitee-token-case>", "email case variant"),
          ("<owned-invitee-token-device>", "same device id, new account")]
def claim(tok):
    req = urllib.request.Request(base + "/api/v1/referrals/claim",
        data=json.dumps({"code": code}).encode(), method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + tok,
                 "X-Device-Id": "<owned-device-id>"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(200).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(200).decode("utf-8", "replace")
for tok, label in SERIES:
    print(label, claim(tok))
PY
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer <test-account-A-token>" \
  -o /tmp/rf-t4-refs.json
python3 -c "import json;print(json.dumps(json.load(open('/tmp/rf-t4-refs.json')),indent=1)[:1600])"
```

Then test deletion as an identity reset: delete one owned invitee, recreate an account with the same
mailbox and device evidence, and re-claim. A second reward means the identity store keeps nothing
durable about the person; one recreate establishes the gap. Read the phone path only if the phone is
yours.

## Test 5: Credit loops, circular referrals and nesting

A referral graph is a directed structure with a payment per edge. Test whether direction is
enforced: the invitee should not invite the referrer back, and upline commission should stop at the
stated depth. Then test conservation: rewards issued must match what the rules permit, and a
transfer between owned accounts must not create value. The ledger is the proof.

```bash
B="https://app.example.test"; A="<test-account-A-token>"; BTOK="<test-account-B-token>"
curl -sS -o /tmp/rf-t5-b-invite-a.json -w 'b-invite-a=%{http_code}\n' -X POST \
  "$B/api/v1/referrals/invite" -H "Authorization: Bearer $BTOK" \
  -H "Content-Type: application/json" -d '{"email":"<owned-account-A-email>"}'
curl -sS -o /tmp/rf-t5-a-claim-b.json -w 'a-claim-b=%{http_code}\n' -X POST \
  "$B/api/v1/referrals/claim" -H "Authorization: Bearer $A" \
  -H "Content-Type: application/json" -d '{"code":"<owned-B-referral-code>"}'
curl -sS "$B/api/v1/credits/ledger" -H "Authorization: Bearer $A" -o /tmp/rf-t5-a-ledger.json
curl -sS "$B/api/v1/credits/ledger" -H "Authorization: Bearer $BTOK" -o /tmp/rf-t5-b-ledger.json
python3 - "$B" "$A" "$BTOK" <<'PY'
import json, sys, urllib.request
base, a, b = sys.argv[1], sys.argv[2], sys.argv[3]
def get(tok, path):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + tok})
    with urllib.request.urlopen(req, timeout=20) as r: return json.loads(r.read().decode())
for label, tok in (("A", a), ("B", b)):
    refs = get(tok, "/api/v1/referrals/me"); led = get(tok, "/api/v1/credits/ledger")
    print("==", label)
    print("graph:", json.dumps(refs.get("referrals") or refs)[:800])
    print("credit:", json.dumps(led.get("entries") or led)[:800])
PY
```

Add nesting the same way: A invites B, B invites C, C refers D, and read whether B's upline also
pays A at an unstated depth. If credit transfer exists, move a small owned amount between the
accounts and compare totals; a growing total is the loop. Stop once the graph or arithmetic is
established.

## Test 6: Attribution and device checks

Attribution decides who gets paid when a signup has several plausible inviters. It is assembled from
a cookie, a click id, a stored value, a device signal or a client timestamp, each attacker-controlled
unless the server signs it. Test in one browser jar, then split evidence across two owned accounts,
then change device headers. The finding is attribution assignable after the fact, replayable across
accounts, or accepting a client clock.

```bash
B="https://app.example.test"; rm -f /tmp/rf-t6-jar
curl -sS -c /tmp/rf-t6-jar -b /tmp/rf-t6-jar -o /dev/null -w 'click=%{http_code}\n' \
  "$B/r/<owned-referral-code>?utm_source=researcher"
curl -sS -c /tmp/rf-t6-jar -b /tmp/rf-t6-jar -o /tmp/rf-t6-s1.json -w 'signup1=%{http_code}\n' \
  -X POST "$B/api/v1/auth/signup" -H "Content-Type: application/json" \
  -d '{"email":"<owned-invitee-email-1>","password":"<account-vault-password>"}'
curl -sS -c /tmp/rf-t6-jar -b /tmp/rf-t6-jar -o /tmp/rf-t6-s2.json -w 'signup2=%{http_code}\n' \
  -X POST "$B/api/v1/auth/signup" -H "Content-Type: application/json" \
  -d '{"email":"<owned-invitee-email-2>","password":"<account-vault-password>"}'
python3 - "$B" <<'PY'
import json, sys, urllib.request
base = sys.argv[1]
for label, tok in (("invitee-1", "<owned-invitee-token-1>"), ("invitee-2", "<owned-invitee-token-2>")):
    req = urllib.request.Request(base + "/api/v1/referrals/attribution",
        headers={"Authorization": "Bearer " + tok, "X-Device-Id": "<owned-device-id>",
                 "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"})
    with urllib.request.urlopen(req, timeout=20) as r:
        print(label, json.dumps(json.loads(r.read().decode()), indent=1)[:700])
PY
```

Then test the client timestamp and window: a claim that accepts `clicked_at` outside the server's
window, or a row whose window uses the client clock, is the missing check. Changing cookie or device
evidence for the same owned account must never unlock a second reward; if it does, that is the same
finding from the other direction. Do not alter a third party's evidence.

## Test 7: Payout thresholds and the cashable state

Rewards are often credits until a threshold, review or payout cycle turns them into money. Ask
whether the threshold is a real state machine: can the balance be spent before it, can another owned
account see the counter, can a payout skip review, and does splitting the balance help. Test
read-only and stop before any real payout.

```bash
B="https://app.example.test"; A="<test-account-A-token>"
curl -sS "$B/api/v1/wallet" -H "Authorization: Bearer $A" -o /tmp/rf-t7-wallet.json
curl -sS "$B/api/v1/wallet/payout-eligibility" -H "Authorization: Bearer $A" -o /tmp/rf-t7-elig.json
# Minimal spend of owned test credit; skip when the program only exposes a preflight.
curl -sS -o /tmp/rf-t7-spend.json -w 'spend=%{http_code}\n' -X POST \
  "$B/api/v1/credits/spend" -H "Authorization: Bearer $A" \
  -H "Content-Type: application/json" -d '{"amount":"<small-owned-credit>","currency":"<program-currency>"}'
python3 - /tmp/rf-t7-wallet.json /tmp/rf-t7-elig.json /tmp/rf-t7-spend.json <<'PY'
import json, sys
w, e, s = (json.load(open(p)) for p in sys.argv[1:4])
for name, d in (("wallet", w), ("eligibility", e), ("spend", s)):
    print("==", name); print(json.dumps(d, indent=1)[:900])
for k in ("balance", "credits", "available", "pending", "withdrawable"):
    if k in w: print("wallet field", k, "=", w[k])
PY
```

The finding is a payout state the rules say is closed that the API nevertheless allows: a
below-threshold balance convertible, a payout that bypasses review, or a counter shared across
accounts. If the only reachable state is non-cashable credit, the impact is credit value, not money.
Never initiate the payout; the preflight and read-back are the proof.

## Test 8: The claim race and idempotency replay

Referral counters are check-then-write: count this referrer's rewards, compare with the limit, insert
a new reward. A sequential control must be rejected first; if the second claim is accepted the limit
is simply absent, which is a different finding. Then run a bounded parallel series and read the
ledger. Idempotency is the sibling test: one claim id, one reward.

```bash
python3 - "$B" "<owned-referral-code>" <<'PY'
import json, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor
base, code = sys.argv[1], sys.argv[2]
CONTROL_TOK = "<owned-invitee-token-6>"
PARALLEL_TOKS = ["<owned-invitee-token-7>", "<owned-invitee-token-8>",
                 "<owned-invitee-token-9>", "<owned-invitee-token-10>"]
def claim(tok, key=None):
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + tok}
    if key: h["Idempotency-Key"] = key
    req = urllib.request.Request(base + "/api/v1/referrals/claim",
        data=json.dumps({"code": code}).encode(), method="POST", headers=h)
    try:
        with urllib.request.urlopen(req, timeout=20) as r: return r.status, r.read(160).decode()
    except urllib.error.HTTPError as e: return e.code, e.read(160).decode("utf-8", "replace")
print("sequential control:", claim(CONTROL_TOK), claim(CONTROL_TOK))
with ThreadPoolExecutor(max_workers=4) as pool:
    print("parallel:", list(pool.map(lambda t: claim(t, "<owned-claim-id>"), PARALLEL_TOKS)))
PY
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer <test-account-A-token>" \
  -o /tmp/rf-t8-refs.json
curl -sS "$B/api/v1/credits/ledger" -H "Authorization: Bearer <test-account-A-token>" \
  -o /tmp/rf-t8-ledger.json
python3 - <<'PY'
import json
for p in ("/tmp/rf-t8-refs.json", "/tmp/rf-t8-ledger.json"):
    print("==", p); print(json.dumps(json.load(open(p)), indent=1)[:1400])
PY
```

Two settled rewards for one code and referrer, a count above the limit by the number of accepted
parallel requests, or two ledger entries for one idempotency key is the finding. Keep the run to
four and stop at the first duplicate; synchronisation theory belongs to **race-conditions**, the
limit invariant here.

## Test 9: Reversal, clawback and delayed settlement

A reward can be issued at signup while qualification happens later. The invariant is that reward
state follows qualifying state: if the owned order that qualified is refunded or cancelled, the
credit must be reversed or held. This is where a program leaks value quietly. Use a sandbox or test
payment method; never pay with a real instrument or reverse a third party's transaction.

```bash
B="https://app.example.test"; A="<test-account-A-token>"; BTOK="<test-account-B-token>"
curl -sS -o /tmp/rf-t9-order.json -w 'order=%{http_code}\n' -X POST "$B/api/v1/orders" \
  -H "Authorization: Bearer $BTOK" -H "Content-Type: application/json" \
  -d '{"items":[{"sku":"<owned-test-sku>","qty":1}],"payment_method":"<program-test-payment-method>"}'
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer $A" -o /tmp/rf-t9-before.json
curl -sS -o /tmp/rf-t9-refund.json -w 'refund=%{http_code}\n' -X POST \
  "$B/api/v1/orders/<owned-order-id>/refund" -H "Authorization: Bearer $BTOK" \
  -H "Content-Type: application/json" -d '{"reason":"researcher test"}'
curl -sS "$B/api/v1/referrals/me" -H "Authorization: Bearer $A" -o /tmp/rf-t9-after.json
python3 - /tmp/rf-t9-before.json /tmp/rf-t9-after.json <<'PY'
import json, sys
for label, p in (("before", sys.argv[1]), ("after", sys.argv[2])):
    print("==", label); print(json.dumps(json.load(open(p)), indent=1)[:1400])
PY
```

Without a sandbox order path, the pending state answers the same question: a reward that settles at
signup while the qualifying action is pending is already wrong. Read the cancelled-order branch
without creating a payment; a settled reward on a cancelled order is the same missing clawback.
Record the delay to any later reversal, which is detection, not a control.

## Test 10: Older and alternative surfaces

The same account on a different surface: mobile API, GraphQL, legacy versioned API, share handler,
bulk invite. Compare status and, more importantly, the side effect read from the ledger after each
call. A guard present on web and absent on mobile is a parity finding; do not assume a shared backend
until the side effect proves it.

```bash
B="https://app.example.test"; TOK="<owned-invitee-token-11>"
for base in "https://m.example.test" "$B/api/legacy"; do
  curl -sS -o "/tmp/rf-t10-$(echo "$base" | tr '/:.' '___').json" \
    -w "surface=$base status=%{http_code}\n" -X POST "$base/api/v1/referrals/claim" \
    -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
    -d '{"code":"<owned-referral-code>"}'
done
curl -sS -o /tmp/rf-t10-gql.json -w 'graphql=%{http_code}\n' -X POST "$B/graphql" \
  -H "Authorization: Bearer $TOK" -H "Content-Type: application/json" \
  -d '{"query":"mutation { claimReferral(code: \"<owned-referral-code>\") { state credit } }"}'
python3 - "$B" <<'PY'
import json, sys, urllib.request
base = sys.argv[1]; tok = "<test-account-A-token>"
for path in ("/api/v1/credits/ledger", "/api/v1/referrals/me"):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + tok})
    with urllib.request.urlopen(req, timeout=20) as r:
        print("==", path); print(json.dumps(json.loads(r.read().decode()), indent=1)[:1200])
PY
```

The bulk-invite path is worth one measured attempt if exposed: create a small batch inside the owned
aliases and read whether the per-account limit counted it. For GraphQL, read the schema from
recorded traffic and test only documented referral mutations. Report the surface that skipped the
check, with the current-surface result as the control.

## Validation

1. The program model is written down with its rule source: reward, qualifying action, states,
   attribution window, identity checks, limits, threshold and reversal.
2. The canonical referral exists end to end with two owned accounts and is the control: same
   endpoints and fields, only the rule broken.
3. The series is recorded in order: every claim or invite, its status, the referral row, the ledger
   entry, and the sequential control that was rejected.
4. The read-back is authoritative and after the series: referral list, ledger, wallet or payout
   eligibility, from a different call than the one that wrote it. A response body is not a reward.
5. The axis is named precisely: which field varied, what the server compared, and why that
   comparison should have failed. One variable per series.
6. The bound is explicit and no real payout was initiated; every projection is labelled.

## False positives

- One legitimate referral, paid once, is not fraud. The defect needs a stated rule the server skips.
- A reward shown as pending is not a reward; a pending state that cannot be spent is the control.
- A program that allows multiple accounts per household, or never promises device checks, has a
  policy gap. That is a question for the program, not a vulnerability.
- An invite that fails with a duplicate-email error is the identity control working.
- A claim that returns 200 but writes no referral row or ledger entry is a no-op, not a payout.
- A referral row created from your own second account with no reward issued proves the flow only.
- The same code working for different invitees is normally multi-use; it is a finding only when the
  terms state a per-code or per-invitee limit.
- A device check that blocks your second account is the control working; the finding is the reverse.
- A deleted invitee still in an old export is stale data, not a live reward; re-read the ledger.
- A detection email or reversal of your test reward is the system defending itself; report the
  mutation and the detection, not a payout.
- A policy that forbids the test does not become a finding because the test succeeded; stop and
  escalate the contradiction.

## Chain to impact

|Chain|Steps|Severity shape|
|---|---|---|
|Self-referral|One human, two owned accounts, reward settled|Low to medium; reward-rule integrity|
|Identity split|One axis yields a fresh reward per alias or device|Medium; grows with proven axes only|
|Attribution replay|One click id attributed to several accounts|Medium; each replay is a paid referral|
|Credit loop|Cycle or nesting pays both directions or extra depth|High when credit is cashable or transferable|
|Credit transfer|Balance moves between owned accounts and total grows|High when value leaves the earning account|
|Reversal leak|Refunded or cancelled qualification keeps the reward|High when it repeats at scale|
|Payout threshold|Below-threshold credit converts or review is skipped|High when real money leaves the program|
|Issuance race|Parallel claims each pass the per-referrer limit|High; N rewards for one intended reward|
|Idempotency replay|One claim id settles twice|Medium to high with repeats|
|Surface gap|Mobile, legacy or GraphQL claim skips the identity check|Medium to high; same abuse with less friction|

## Evidence bar

- The rule set: exact terms for reward, qualifying action, identity, limit, threshold and reversal,
  and where each was read. Quote the rule, not your interpretation.
- The program model: referral record shape, state names, ledger entry shape, and the endpoint that
  returns each. Field names and status codes are part of the proof.
- The series: every request with status, the referral row and ledger entry it created, and the
  sequential or negative control that behaved correctly.
- The read-back: referral list and credit ledger fetched after the series from a different call than
  the one that wrote it, plus wallet or payout eligibility where relevant.
- The identity or attribution evidence: which fields differed between owned accounts and which
  comparison the server failed to make. Bodies and ids, not profile screenshots.
- The arithmetic: demonstrated rewards times demonstrated value, with the platform account cap and
  owned-account count stated, and every projection labelled.
- The state statement: cashable, spendable or credit only; payout initiated or not; restored or
  explained.

Rejected: an invite screen; a referral row with no ledger entry; a code accepted with no reward; a
pending balance presented as cash; a policy violation inferred without a series; a farm volume
computed from a key space you did not enumerate.

### The honest evidence gate

Pass all six before filing; if one fails, record the fact and stop.

1. **Real reward.** The ledger or balance changed on the server, is readable later, and is spendable
   or cashable. A banner or state label is not the reward.
2. **Stated rule.** The program's own terms or policy state the rule the server skipped; otherwise
   the finding is hardening, not fraud.
3. **Owned counterpart.** Every identity is yours, created under the engagement, within the platform
   cap. Never involve a real invitee.
4. **Demonstrated bound.** Accounts, axes and rewards are exactly what you ran; the scale claim is
   at most "the same axis repeats", never "unlimited accounts".
5. **Money boundary.** No real payout was requested; the claim stops at the first cashable state and
   names it, and credit-only reach is priced as credit.
6. **Restore or explain.** Owned orders cancelled and credits reversed where allowed; residue listed
   and observed detection reported as detection.

## Platform execution path

1. `chain-building` with `vulnclass="referral-fraud"` before the first invite for the chain
   skeleton and proof bar; `text` with the finding summary and `family="vulnerabilities"`, then
   follow the returned skill pointer instead of guessing endpoints.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm scope, `action="detail"`
   for the payout table. It returns no policy text, so read the referral rules and multi-account
   permission on the program page and write them into a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url`; `action="register"` with
   `max_accounts=2` and `roles`; `action="list"` for ids; `action="get"` with `id` and
   `reveal=true` only when a login needs the credential; `action="email_check"` with
   `subject_contains`, `link_regex` or `otp_regex`; `action="delete"` at engagement end.
4. `traffic_search` with `host`, `contains` for paths (`referral`, `invite`, `reward`, `credit`,
   `wallet`, `payout`, `signup`, `attribution`) and `body_contains` for fields (`referral_code`,
   `invitee`, `reward`, `credit`, `device`, `click`), `limit` at most 10, paging with `page`;
   `traffic_get` with the row `id`; `traffic_blob` with the `hash` for a truncated body.
5. `browser_session` with `action="open"`, `action="navigate"` to the link as first touch,
   `action="checkpoint"` around signup, `action="screenshot"` for the invite and reward surfaces,
   `action="har"` to import the flow; the UI is a renderer, the ledger is the evidence.
6. `js_pipeline` on signup and referral bundles for identity and attribution constants, the device
   SDK id and the canonicalisation of the code; `recon_run` with `source="wayback"` or
   `source="commoncrawl"` and the exact `target` for retired endpoints; `insert_assets` with one
   `endpoint` asset per action after `list_assets` dedupe.
7. `honeypot_check` before a registration loop, then `record_fact` once per verdict: `summary`,
   `detail` with the program model and series, `evidence` per claim, `confidence` `observed` or
   `inferred`, `facts[]` for batched series; a negative result is a fact too.
8. `report_finding` with `vulnclass="referral-fraud"`, `severity`, `summary`, `evidence`,
   `description` (rule and missing check), `impact` (demonstrated reward and reach), `remediation`,
   `asset_ids`, `intent_id`, and `traffic_refs` with roles `baseline`, `proof`, `verification`,
   `supporting`; `name` is class plus endpoint within 96 characters.
9. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs`, then
   `get_finding_traffic` before `update_finding_report` with the `evidence_version` read;
   `list_findings` first to dedupe; `add_task_hint` for the chain, keeping one finding per claim.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

|Id|What it establishes here|
|---|---|
|`synack-042`|The privilege is granted on invite acceptance with the missing check a step earlier. T3 and T5 test acceptance, not the invite button.|
|`vendor-002`|The same identity is parsed once by the trust check and once by the router. T2 and T4 are that split.|
|`synack-057`|The plus subaddress is valid free text inside a structured field. T4's email axis uses it.|
|`synack-036`|The binder accepts fields the form never sends. T2 probes reward value, state and referrer id on the claim body.|
|`vendor-013`|An authorization predicate reads a stale shadow copy the default state satisfies. T7 and T9 are that boundary.|
|`vendor-022`|Validation and mutation are separate statements, double-claimed value named as the outcome. T8 is that pattern.|
|`synack-067`|Balance validation and mutation are separate and the corrupted value becomes authoritative. T7 and T8 read the ledger as the authority.|
|`synack-045`|A priced intent is not re-derived after the object mutates. T9's reversal without clawback is that.|
|`synack-049`|Limits enforced in the client through UI state and flags. T4 and T10 look for the server check.|
|`synack-009`|Forced browsing reaches a hidden action the index gates only visually. T7 and T10 are that shape.|
|`vendor-030`|An opaque code is treated as the authorization. T2 and T10 are that bearer value.|
|`given-004`|A rejected request is handled before the verdict, so an error is not proof nothing ran. Every test reads the ledger after a rejection.|

## Summary

Referral abuse is a reward-rule enforcement problem, not a reward problem. Model the program, find
the key each rule is enforced on, reproduce one legitimate referral, then make identity, attribution,
qualification, graph or concurrency differ from what the rule intended. Prove it with an
owned-account series and an authoritative ledger read, name the missing check, and bound the impact
by the rewards you actually created. Pricing mechanics belong to **business-logic**, code rules to
**coupon-abuse**, the state-machine method to **workflow-invariant-testing**; the invite graph and
the payout threshold belong here.
