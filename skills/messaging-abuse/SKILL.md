---
name: messaging-abuse
category: telecom
description: Executable procedure to prove SMS pumping, A2P sender-ID spoofing, OTP flooding and rate-limit economics, message-content injection, and consent or unsubscribe abuse on program-provided numbers and consenting test handsets, including the measured cost or availability impact and the missing control.
depends_on: [sms-verification]
---

# SMS / OTP abuse

A messaging endpoint is three surfaces: billing, where each accepted send spends the program's
money; availability, where volume reaches a handset and a shared budget; identity, where the
sender name decides whether the recipient trusts the message. Most findings break an assumption
about who pays, who may deliver, or who may be named as the sender, not cryptography.

The procedure produces four artifacts: the sender inventory with its delivery and billing path;
the control matrix across destination, prefix, account, IP and session; the measured volume,
charge or lockout; and the named missing control with its impact. "No rate limit" without the
matrix and the consequence is a scanner note, not this class. `sms-verification` owns the generic
OTP model, `rate-limiting-bypass` the limiter matrix, `email-header-injection` the email channel,
`account-takeover` the code chain, and `sms-gateway` the test handset. This skill tests the send
path, the delivery path, and the consent and billing decisions attached to both.

## Scope gate: only program-provided numbers, no mass sending

Messages ring a real handset and can cost the program money the moment they are accepted. Run
the gate before the first send.

1. A destination may be used only when it is a test number the program provides, or a line whose
   owner gave recorded consent in the engagement. The record names the number in E.164, the
   owner, the engagement reference, the message cap and the distinct-destination cap. If you
   cannot name who authorized the number, stop.
2. A number found in recon, a leak, a support ticket, a public directory or a real customer
   account is never a test number. Your personal line is not a test number unless the program
   supplied it as one.
3. The program supplies the facility that makes economics testable: a test number range, a
   sandbox destination range, or a billing dashboard for test traffic. Without it the finding is
   the missing control plus the measured per-message charge on your test number; never a live
   send to a range you found.
4. Sender-ID tests use only identities the program authorizes: its own brand, a test brand
   string, or the sender the test facility documents. Never put a third-party brand or someone
   else's short code in the sender field.
5. Content-injection tests run against your test handset and the program's test console. Never
   inject into a message a real subscriber receives, even when the template is shared.
6. Unsubscribe and STOP tests run from the program test handset on the program's own sender, for
   a test account whose consent state you control. Never opt a real customer out or resubscribe
   anyone.
7. State the send budget before starting: six sends per hypothesis, twenty per destination and
   engagement, at most four concurrent sends. Stop at the budget, on the first sign that a real
   subscriber receives, and on any sign of unbounded spend. Write the counts into the evidence.
8. Read the delivery receipt and the billing row, not only the HTTP status: a 202 does not prove
   arrival and a 500 does not prove absence.
9. Mask destinations to the last four digits in the report body and keep raw values only in the
   recorded fact. Restore what you changed and say so in the evidence.

One resend is not a vulnerability, and a control missing on one route while a global cap still
bounds the harm is not a finding until the cap is shown not to bound it.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you see |
|---|---|---|
| SMS pumping (toll fraud) | "A message is cheap and destinations are not attacker-chosen" | Per-message charge with no destination, prefix or spend cap; destinations attacker-chosen |
| Revenue-share range | "All destinations cost the same" | A premium or revenue-share range returning part of the charge to the operator or partner |
| OTP flooding / SMS bombing | "Limits are per account and per destination" | A limit on one dimension only; rotating number, IP, session or field resets it |
| Cost shifted to the target | "The caller who triggers the message pays" | The program's billing row grows while the attacker's cost stays zero |
| Resend economics | "Resend is a convenience" | No cost cap on resend, or an attempt counter that resets per challenge |
| Segment amplification | "One request is one message" | A non-GSM or extension character, or a long body, multiplies charged segments |
| A2P sender-ID spoofing | "The network authenticates the sender" | An arbitrary sender accepted and delivered as asserted; registration not enforced |
| Sender override field | "The sender is fixed by the account" | `sender`, `from` or `originator` changes the sender for one request |
| Template evaluation | "The body template is fixed server-side" | A user field is evaluated as a template or appended raw |
| Newline and control injection | "The body is one line" | `%0a`, `%0d`, the GSM escape or a Unicode separator reaches the delivered text |
| Render-path injection | "Message bodies are data" | The body renders unencoded in a support console, admin alert or email receipt |
| Unsubscribe not honored | "STOP is a hard suppression" | A message still arrives after the STOP reply or the unsubscribe call |
| Cross-account unsubscribe | "Only the recipient changes consent" | A suppression endpoint accepts a foreign number or token |
| Replayable unsubscribe link | "The link is one-time and expiring" | The token works twice, never expires, or works for another account |
| Consent asserted by the request | "Consent is verified server-side" | `consent`, `opt_in`, `transactional` or `marketing` in the send body is trusted |
| Number normalization split | "One canonical destination is checked" | A format variant reaches a different account, route or suppression decision |
| Message-history IDOR | "Only the owner reads message status" | A message id returns another principal's body, including a live code |
| Unsigned webhook | "Callbacks come from the aggregator" | A forged callback moves billing or consent; a forged inbound message triggers an action |
| Attempt counter on the wrong key | "The code has a lockout" | The counter is per session, IP or challenge id; a new challenge resets it |
| Code not bound to account or action | "A code belongs to one account and one action" | A code minted for one test line accepts on another account or action |

## Attack surface

**Send paths**: `/otp/send`, `/otp/resend`, `/verify`, `/invite`, `/share`, `/notify-contact`,
support callbacks, alert and delivery triggers, campaign preview and import.

**Delivery and telephony**: A2P sender fields in requests and account settings; short-code,
toll-free, long-code and alphanumeric senders; email-to-SMS gateways; delivery receipts, status
callbacks, inbound-message webhooks and reply routing; the program test facility (sandbox
range, test short code, billing dashboard, message log).

**Billing and consent**: usage export, credit balance, per-message price, segment count,
suppression and unsubscribe endpoints and their tokens, consent records by number and purpose,
message history and status endpoints (which often carry the code itself).

## Decision tree

```
You have a send endpoint, a program test number and a written send budget.
|
+- Does one accepted send charge the program?
|  +- Charge visible -> per-destination cap? per-prefix cap? per-account or global cap?
|  |  +- Any missing -> Test 3 matrix, then Test 4 economics
|  |  +- All present -> Test 2 baseline only; the cap is the control
|  +- No charge visible -> availability path, Test 4 volume probe
|
+- Can you choose the sender identity?
|  +- Field changes the delivered name -> Test 5 sender matrix
|  +- Accepted but rewritten at delivery -> record the rewrite, not a finding
|  +- Rejected -> registration control works
|
+- Does a user value reach the body?
|  +- Evaluated or appended        -> Test 6 template path
|  +- Newline or second line       -> Test 6 control path
|  +- Rendered in console/receipt  -> Test 6 render path
|
+- Is consent exposed?
|  +- Send after STOP/unsubscribe  -> Test 7 enforcement
|  +- Token or number caller-supplied -> Test 7 authorization
|  +- Consent flag trusted in body -> Test 7 asserted consent
|
+- Are history, status or webhooks exposed?
|  +- Foreign message body returned -> Test 8 IDOR
|  +- Unsigned callback accepted    -> Test 8 forgery
|
+- Impact: whose money, availability, identity or code. -> chain table and evidence bar.
```

## Test 1: Map the sender, the delivery path and the billing unit

Pull the send request from recorded traffic, read the client bundle, and write down the chain:
endpoint, sender field, destination field, response billing fields, delivery receipt, billing
row. Know which field decides each before spending a message on it.

```bash
# One send to the program test number, exactly as the web client does it.
B="https://app.example.test"; N="+15550100001"
curl -sS -D /tmp/msg-start.h -o /tmp/msg-start.b \
  -X POST "$B/api/v1/verification/sms/start" \
  -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
  -d "{\"phone\":\"$N\",\"locale\":\"en-US\",\"channel\":\"sms\",\"purpose\":\"login\"}"
sed -n '1,25p' /tmp/msg-start.h; python3 -m json.tool < /tmp/msg-start.b
```

Record what the response hands back: message id, masked number, segment count, charge, credit,
retry-after, sender name. Those are the instrumentation for every later test. Then list the
messaging endpoints in flow order from a HAR.

```python
#!/usr/bin/env python3
# List messaging calls in a HAR with billing/rate/sender state fields.
# Usage: python3 har_messaging_flow.py capture.har
import json, sys

PATHS = ("sms", "otp", "verify", "message", "notify", "invite", "consent", "unsub",
         "suppress", "webhook", "shortcode", "sender")
STATES = ("cost", "price", "charge", "credit", "balance", "quota", "segments", "sender",
          "from", "status", "retry", "resend", "attempts", "expires", "consent", "opt",
          "suppressed", "delivered", "id")

def rows(path):
    doc = json.load(open(path, encoding="utf-8"))
    for e in doc.get("log", {}).get("entries", []):
        req, url = e.get("request", {}), e.get("request", {}).get("url", "")
        if not any(h in url.lower() for h in PATHS):
            continue
        body = (e.get("response", {}).get("content", {}) or {}).get("text", "") or ""
        try:
            data = json.loads(body)
            keys = [k for k in data if any(s in k.lower() for s in STATES)] if isinstance(data, dict) else []
        except ValueError:
            keys = []
        yield req.get("method", "?"), url.split("?")[0], e.get("response", {}).get("status"), keys

if __name__ == "__main__":
    for i, r in enumerate(rows(sys.argv[1]), 1):
        print(i, r[0], r[1], r[2], ",".join(r[3]))
```

Write the map with `record_fact` (summary: sender, destination field, billing and delivery
fields; detail: field names and the endpoint pair; confidence: observed).

## Test 2: Prove delivery and measure the billing unit

Establish the baseline first: one message to the program test number arrives and the charge is
visible. A send that never delivers makes later results uninterpretable.

```bash
B="https://app.example.test"; N="+15550100001"
for i in 1 2 3; do
  curl -sS -o /tmp/msg-$i.b -w "send=$i status=%{http_code} s=%{time_total}\n" \
    -X POST "$B/api/v1/verification/sms/start" \
    -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
    -d "{\"phone\":\"$N\",\"channel\":\"sms\",\"purpose\":\"login\"}"
  sleep 2
done
grep -ho '"id"[^,]*\|"segments"[^,]*\|"cost"[^,]*\|"sender"[^,]*\|"retry_after"[^,]*' /tmp/msg-*.b
```

Confirm arrival on the test handset and note delivery time, sender shown and body received.
Then measure the billing unit two ways: segment count for a long body, and segment count after
one character outside GSM-7 is introduced.

```python
#!/usr/bin/env python3
# SMS segment math. Conservative: any non-ASCII code point forces UCS-2.
# Usage: python3 segments.py "body text"
import sys

EXT = set("^{}\\[~]|")  # GSM-7 extension table, two units each

def segments(text):
    gsm = all(ord(c) < 128 for c in text)
    if gsm:
        units = sum(2 if c in EXT else 1 for c in text)
        per, multi = 160, 153
    else:
        units = len(text.encode("utf-16-be")) // 2
        per, multi = 70, 67
    return ("GSM-7" if gsm else "UCS-2"), units, (1 if units <= per else -(-units // multi))

if __name__ == "__main__":
    enc, units, n = segments(sys.argv[1])
    print(f"encoding={enc} units={units} segments={n} chars={len(sys.argv[1])}")
```

Send three bounded shapes: plain ASCII, the same text plus a non-ASCII character (encode the
body in Python so this file stays ASCII), and a body crossing the single-segment boundary.
Compare the segment, charge and billing fields; a flow that reports no segments is still
measurable through the billed amount and the handset. Record delivery time, sender, segments
and charge as the baseline fact.

## Test 3: The rate and cost control matrix

This measurement turns "no rate limit" into a finding. Vary one dimension at a time inside the
budget and record accepted count, status, retry-after and cost for each cell.

```bash
# Bounded matrix: six sends per dimension, one dimension changed at a time.
B="https://app.example.test"; N="+15550100001"
for v in base ip-a ip-b session-a field-a; do
  for i in 1 2 3 4 5 6; do
    curl -sS -o /dev/null -w "$v $i status=%{http_code} s=%{time_total}\n" \
      -X POST "$B/api/v1/verification/sms/start" \
      -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
      -H "X-Test-Variant: $v" \
      -d "{\"phone\":\"$N\",\"channel\":\"sms\",\"purpose\":\"login\",\"client\":\"$v\"}"
  done
done
```

Six sends distinguishes "accepts every request" from "blocks after N" for a small documented
limit, without exhausting a daily budget. On a 429, capture the body and retry-after and stop
that dimension. The stronger test is concurrency, because check-then-write counters are rarely
atomic.

```python
#!/usr/bin/env python3
# Four-way concurrency probe for a send counter. Test token and number only.
# Usage: python3 race_send.py URL +15550100001 TOKEN
import json, sys, urllib.request, urllib.error
from concurrent.futures import ThreadPoolExecutor

def send(a):
    url, phone, token = a
    body = json.dumps({"phone": phone, "channel": "sms", "purpose": "login"}).encode()
    req = urllib.request.Request(url, data=body, method="POST",
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + token})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return r.status, r.read(300).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(300).decode("utf-8", "replace")

if __name__ == "__main__":
    url, phone, token = sys.argv[1], sys.argv[2], sys.argv[3]
    with ThreadPoolExecutor(max_workers=4) as pool:
        out = list(pool.map(send, [(url, phone, token)] * 4))
    for status, body in out:
        print(status, body.replace("\n", " ")[:140])
    print("accepted=", sum(1 for s, _ in out if 200 <= s < 300))
```

If the documented limit is three and four are accepted, you have a counter race, not just a
missing limit. Keep the observed count, pre-state and post-state as one fact. The same probe
applies to resend and OTP attempt counters; for the attempt counter the wrong code is the
payload and the accepted count is the number of guesses the server actually permitted.

Do not brute-force a production challenge. "The counter does not increment across calls" is the
observation; the chain table does the code-space arithmetic without spending the guesses.

## Test 4: SMS pumping and the economics of a missing control

SMS pumping is a cost attack: the attacker chooses destinations that share revenue with the
operator or its partner, triggers messages the program pays for, and collects a share. The
application defect is almost always one of four missing controls: no per-destination cap, no
per-prefix or per-range cap, no account or global spend cap, or no bound on destination
cardinality from one trigger.

On a real engagement you prove the missing control and the per-message charge on the test
facility; you do not send to a range you found, and you do not need to. If the program supplies
a sandbox range, stay inside it. If not, the finding is the missing cap plus the charge per
message plus the cardinality the endpoint accepts, and the report says no live pumping ran.

```python
#!/usr/bin/env python3
# Cost model over measurements from the authorized test facility. No live send.
# Usage: python3 cost_model.py charge_per_message messages_per_destination destinations [segments]
import json, sys

def main():
    charge, per_dest, dests = float(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3])
    segs = int(sys.argv[4]) if len(sys.argv) > 4 else 1
    print(json.dumps({"messages": per_dest * dests,
                      "billing_units_at_observed_price": round(charge * segs * per_dest * dests, 4)}))

if __name__ == "__main__":
    main()
```

The honest claim is conditional and reproducible: at the observed charge, segment multiplier
and accepted destination cardinality, the model states the cost at any scale, and the program
can check it against its own billing export. If the endpoint accepts an arbitrary destination
but returns no charge, measure the billing export before and after the bounded test; the delta
is the unit. Never dress a stopped test as a completed fraud run.

## Test 5: A2P sender-ID spoofing

The sender identity is what the recipient sees and what replies route to. It is authenticated
only if the aggregator or API enforces registration; a field in the request proves nothing. The
test is whether the handset displays an identity the program did not register for you, and
whether the reply follows it.

```bash
B="https://app.example.test"; N="+15550100001"
# Field names vary by provider; the captured request names the real one.
for sender in "TESTBRAND" "ExamplePay" "+15550100099" "12345" ""; do
  curl -sS -o /tmp/sender.b -w "sender=[$sender] status=%{http_code}\n" \
    -X POST "$B/api/v1/verification/sms/start" \
    -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
    -d "{\"phone\":\"$N\",\"channel\":\"sms\",\"sender\":\"$sender\",\"from\":\"$sender\"}"
  grep -o '"sender"[^,]*\|"registered"[^,]*\|"status"[^,]*' /tmp/sender.b | head -3
  sleep 2
done
```

For each accepted sender, confirm what the handset displayed and what the log records. Three
outcomes are distinct: accepted and displayed (spoofing, if the program did not register that
identity); accepted but rewritten at delivery (validation at the aggregator, not spoofing;
record the rewrite); rejected (the control works). Then reply from the test handset and check
which thread receives it; misrouted replies are often the higher-impact half because they can
deliver a code or an opt-out to the wrong party.

A sender accepted only for the program's own brand is product behavior. The finding needs an
identity the caller is not entitled to assert, delivered to a handset, with the registration
state recorded. `vendor-016` is the same self-asserted identity mistake in another protocol.

## Test 6: Message-content injection

A body is assembled from templates, user fields and fixed branding, then delivered to a handset,
a push notification, an email receipt or a support console. Injection is wherever a user value
stops being data. Test the smallest payloads that survive each transport, on the test handset.

```bash
B="https://app.example.test"; N="+15550100001"
for p in 'hello%0aSECOND-LINE' 'hello%0d%0aSECOND-LINE' '{{7*7}}' '${7*7}' '%00tail' 'hello%0ahttps://example.test/x'; do
  curl -sS -o /tmp/inj.b -w "payload=$p status=%{http_code}\n" \
    -X POST "$B/api/v1/verification/sms/start" \
    -H "Content-Type: application/json" -H "Authorization: Bearer $TOKEN" \
    -d "{\"phone\":\"$N\",\"channel\":\"sms\",\"purpose\":\"login\",\"display_name\":\"$p\"}"
  grep -o '"body"[^,]*\|"message"[^,]*\|"rendered"[^,]*' /tmp/inj.b | head -3
  sleep 2
done
```

Read the delivered message from the handset and, where exposed, from the message log. The
observation is a delivered body that differs from the fixed template: a rendered `49` where the
template contained `7*7`, a second line, a null byte truncating the body, or an appended URL.
A payload echoed only to your own client is not this finding.

The render path is the second half. A body that appears in a support console, an agent alert
or an emailed receipt can execute there even when SMS treats it as text. Test a harmless marker
on program test data in the test console; it is a finding only when it executes in a session
that is not the sender's own.

Email-to-SMS gateways are the third path: when the flow builds an email to `number@gateway`, a
newline in a subject or header field can add a header. `email-header-injection` owns the payload
set; here check whether the SMS-looking endpoint is an email handoff (gateway host, `Reply-To`,
MIME boundary). Record each surviving payload with the request body, the delivered body and the
rendering channel. Injection with no second-party render and no delivery change is an
observation, not a finding.

## Test 7: Consent, unsubscribe and suppression abuse

Consent is a server-side predicate about a destination and a purpose. It fails when it is not
checked at send time, checked against a stale copy, supplied by the request, or changed by an
endpoint authorized only by knowledge of a token or a number.

```bash
# Unsubscribe handling with the test account's own token and the second account's token.
B="https://app.example.test"
for v in "valid:<test-token>" "empty:" "other:<second-account-token>" "replay:<test-token>"; do
  kind="${v%%:*}"; tok="${v#*:}"
  curl -sS -o /tmp/unsub-$kind.b -w "$kind status=%{http_code} bytes=%{size_download}\n" \
    "$B/api/v1/consent/unsubscribe?token=$tok"
  sleep 1
done
```

Confirm the change at the send path, not the page: trigger one message after each variant and
record whether it is accepted and delivered. A page that says "unsubscribed" while the send
path ignores suppression is the finding. Replay is a token issue; an empty token unsubscribing
the session's own account is expected; another account's token working is an authorization
finding.

Then test the consent record itself: a `consent`, `opt_in`, `marketing`, `transactional` or
`purpose` field in the send body, and a consent-update endpoint that accepts a foreign number.
Use only the two test principals: account A changes consent for B's test number and B's send
path shows the change. A trusted client consent flag is the same defect as a missing check and
is easier to show: remove the flag and see whether the send proceeds.

STOP and START are the SMS-native channel. From the program test handset, reply STOP, trigger
one message and record suppression; reply START, confirm it lifts, then STOP again to restore.
Never reply from a number that is not the program test line.

## Test 8: Message history, status and webhook surfaces

Message history is where one-time codes live, so an IDOR here is often the shortest path to
takeover. Status and inbound webhooks are where consent and billing state can be forged.

```bash
# Read the same message id as its owner and as the second test account.
B="https://app.example.test"; MID="<message-id-from-account-A>"
for who in owner other; do
  if [ "$who" = owner ]; then TOK="$TOKEN_A"; else TOK="$TOKEN_B"; fi
  curl -sS -o /tmp/msg-$who.b -w "$who status=%{http_code} bytes=%{size_download}\n" \
    "$B/api/v1/messages/$MID" -H "Authorization: Bearer $TOK"
  python3 -m json.tool < /tmp/msg-$who.b | sed -n '1,10p'
done
```

If the second account receives the body, the finding is the missing ownership check and the
impact is what the body contains. Do not enumerate ids: one foreign id plus two accounts is the
evidence. The webhook half is a signature question: a receipt callback trusted without a
signature lets a caller mark a message delivered, move a billing row or flip consent state, and
an unsigned inbound webhook lets a caller forge STOP or a verification reply.

```bash
# Signature enforcement: three cases against the program's test webhook only.
W="https://app.example.test/api/v1/webhooks/test-delivery"; MID="<test-message-id>"
for c in no-signature bad-signature unknown-id; do
  case "$c" in
    no-signature)  SIG="" ;;
    bad-signature) SIG="X-Signature: deadbeef" ;;
    unknown-id)    SIG="X-Signature: <valid-signature>" ;;
  esac
  curl -sS -o /tmp/wh-$c.b -w "$c status=%{http_code}\n" \
    -X POST "$W" -H "Content-Type: application/json" ${SIG:+-H "$SIG"} \
    -d "{\"id\":\"$MID\",\"status\":\"delivered\"}"
  head -c 160 /tmp/wh-$c.b; echo
done
```

If unsigned and signed produce the same state change, the signature is decorative. If only an
unknown id is rejected, the signature may be present but the object lookup is not, which is a
different finding. Read the moved field back from the server.

## Validation

Before the report, all of the following must be true and recorded.

1. The sender inventory exists: endpoint, destination and sender fields, billing fields,
   delivery receipt, message-log location and the authorization for the test number.
2. The control matrix is measured: one accepted series per dimension with count, status and
   retry-after or cost. "No limit" means the accepted count exceeded the documented or expected
   bound.
3. The cost or volume consequence is measured on the test facility with the arithmetic that
   projects it.
4. The sender finding is delivered, not just accepted: handset or receipt shows the asserted
   identity and the registration state is recorded.
5. Content findings are delivered or rendered in a session that is not the sender's own.
6. Consent findings are read back at the send path: a message accepted and delivered after the
   suppression state was set.
7. Every destination is program-provided or consenting, every sender identity is authorized,
   every webhook is the program test endpoint, and the budget and actual counts are recorded.
8. The negative pair exists and the restore is verified: the unmodified flow behaved as
   intended and the second account was unaffected until the cross-account request ran.

## False positives

- One resend, or a resend button that works, is not abuse. Require measured volume, charge or
  lockout against a stated bound.
- A 429 missing on one route is not a missing limit when a global or per-account cap still
  bounds the harm. Measure the cap that exists before claiming absence.
- A sender accepted by the API but rewritten by the aggregator is not spoofing. Check the
  handset and the receipt.
- An alphanumeric sender accepted only for the program's registered brand is product behavior.
- A payload echoed into your own client is self-injection. The render must happen in another
  principal's session or the delivered body must change.
- An unsubscribe page that says removed while the send path still delivers is the finding; a
  page working as intended is not.
- An unsubscribe link requiring a valid token is working. Replay, missing expiry or a
  cross-account token is the finding.
- A STOP reply that suppresses messages is the control working, not a finding.
- A delivery receipt accepted by your own test webhook is not server-side trust; the program's
  handler must act on it.
- A zero-looking cost field may be an estimate or a sandbox artefact. Confirm with the billing
  export before building a cost claim.
- A 500 or timeout after a send does not prove nothing was sent. The charge row and handset
  decide; `given-004` is the same reading mistake in another protocol.
- Multi-segment billing for a long message is normal. It is a finding only when the segment
  count is attacker-controlled without a cap and the charge is not.
- A message to your own test number is not third-party harm. The impact must name the program's
  cost, availability or a second principal.
- A number-format variant reaching the same test subscriber is a normalization observation, not
  a split. Require a different account, route or consent decision.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Unbounded OTP send | Missing per-destination and spend cap, charge measured, cardinality attacker-controlled | High when the charge is uncapped and the trigger is cheap |
| SMS pumping | Revenue-share range, no prefix or spend cap, accepted series | High when the test facility proves the unit and the missing cap |
| OTP flooding | No per-destination limit, shared budget or handset exhausted, lockout observed | Medium to high, availability and cost |
| Sender-ID spoof | Arbitrary sender delivered, reply routing follows the asserted identity | High when it impersonates a trusted brand |
| Template evaluation | User value evaluated in the delivered body | Medium, high when chained to a console or receipt |
| Console injection | Body rendered unencoded in an operator console, executes in the operator session | High |
| Consent bypass | Send after suppression or revoked consent, state read back at the send path | High when it reaches a second customer |
| Unsubscribe token abuse | Cross-account or replayable token suppresses or resubscribes a foreign destination | Medium to high |
| Message-history IDOR | Foreign id returns a live code, code completes login or reset | High, straight to takeover |
| Unsigned inbound webhook | Forged STOP, YES or command accepted, server state changes | High when the handler acts on the account |
| Unsigned status callback | Forged delivery or failure changes billing or retry state | Medium, high when it suppresses an alert |
| Attempt-counter reset | New challenge resets the counter, permitted guesses exceed the code space | High when the code protects a valuable action |

## Evidence bar

- The sender inventory: endpoint, destination field, sender field, billing fields, receipt and
  message-log location, plus the test-number authorization reference.
- The control matrix raw: per dimension, the request series, statuses, retry-after or cost, and
  the count that exceeded the bound.
- The measured consequence: charge field, billing delta or segment count, and the arithmetic
  that projects it from test-facility measurements only.
- The delivered message as received: sender, body, time, segments and the matching log row.
- The cross-principal proof where another account's code or consent is claimed: A's message and
  B's response, both ids, and evidence B's data was not otherwise reachable.
- The negative control and the restore: the boundary worked until the bypass ran, B was
  unaffected before the cross-account request, and the changed state is restored and verified.
- The send and destination counts inside the budget, with the test facility named and the
  authorization masked in the report body.
- The exact missing control: the limiter key, the route that skips it, the trusted field, or
  the state that is not re-read.

Rejected as evidence: a success screen; a 200 with no delivery and no charge; a payload echoed
only to your own client; "no rate limit" with no matrix; a sender field accepted with no
delivered message; a billing claim built on a hardcoded price table. No live code, full number,
consent token or credential in the report body: mask to the last four digits and keep the raw
value in the fact.

## Platform execution path

1. `chain-building` with `vulnclass="messaging-abuse"` before the first send for the chain
   skeleton and proof bar; `text` when the name does not resolve, `family="telecom"` for the
   sibling skills.
2. `program_intel` with `action="scope"`, `platform` and `handle` for in-scope assets and bounty
   eligibility, and `action="detail"` for asset samples. It returns no policy text, so the
   test-number authorization and send budget are read from the program page and recorded first.
3. `obsidra_test_account` with `action="plan"` and `host` (or `signup_url`) before registration;
   `action="register"` with `max_accounts=2` and `roles` for the sender and recipient principals;
   `action="list"` for ids; `action="reveal"` with `reveal=true` only when a login needs the
   credential; `action="email_check"` with `subject_contains`, `link_regex` or `otp_regex` for a
   fallback code; `action="delete"` at engagement end. Test lines are program-supplied; this
   tool does not provision numbers.
4. `traffic_search` with `host`, `contains="otp"` and `body_contains="sender"` or
   `body_contains="msisdn"`, `limit` at most 10, paging with `page`; `traffic_get` with the row
   `id` for the raw pair; `traffic_blob` with the `hash` when a body was truncated.
5. `browser_session` with `action="open"`, `action="navigate"` with `url`, `action="checkpoint"`
   around logins, and `action="har"` to import a tester HAR into recorded traffic.
6. `recon_run` with `source="wayback"` or `source="commoncrawl"` and `target` for retired SMS,
   invite and notification endpoints; `resume` continues a paged run.
7. `js_pipeline` for sender and template names, the channel selector, and any client-side rate
   or consent gate that is only a UI convention.
8. `insert_assets` with one `endpoint` asset per action: `url`, `method`, and `params` shaped as
   `{location: "body"|"query"|"header", name, value, type}`.
9. `record_fact` per verdict: `summary` the conclusion, `detail` the inventory, matrix and
   authorization, `evidence` one line with status, size and body hash per case, `confidence`
   `observed` or `inferred`, and `facts[]` for batched matrix rows.
10. `report_finding` with `vulnclass="messaging-abuse"`, a `name` of class plus endpoint within
    96 characters, `severity`, `summary`, `evidence`, `description` (root cause, no tool
    narration), `impact`, `remediation`, `asset_ids`, `intent_id` and `traffic_refs` with roles
    `baseline`, `proof`, `verification` and `supporting`.
11. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs`, then
    `get_finding_traffic` and `update_finding_report` with the `evidence_version` read. Run
    `list_findings` or `list_task_findings` before filing to avoid duplicate root causes, and
    `honeypot_check` before a send loop. Use `update_finding_escalation` and
    `confirm_finding_escalation` for a chained hop, and `add_task_hint` to continue elsewhere.

## Corpus basis

The corpus has no direct SMS-pumping case, so the table cites records whose mechanism transfers
and states what each establishes here.

| Id | What it establishes here |
|---|---|
| `synack-017` | The server decides how to verify a credential and a client field moves that decision. The send path repeats it with `channel`, `purpose`, `template_id` and `sender`; Test 1 and Test 5 look for the field that selects the check. |
| `synack-052` | The OTP verdict is returned to the client and never recorded server-side, so a tampered response advances the flow. The client-verdict row in the chain table is that case. |
| `synack-036` | Mass assignment: the UI never sends the field, the binder accepts it. Send and consent bodies accept fields the form does not send (`sender`, `consent`, `transactional`), tested in Test 5 and Test 7. |
| `synack-057` | A structured field treated as pre-sanitized, with a parser differential inside it. The message body and E.164 destination are the same trap in Test 6 and the number matrix. |
| `vendor-002` | The same address parsed once by the trust check and once by the routing layer. A destination has the same split between suppression, billing and the aggregator. |
| `vendor-022` | Validation and mutation are separate with no transactional coupling, so concurrent requests each validate the same pre-state. Test 3's four-way probe is that race on a send counter. |
| `synack-067` | A check-then-write limit where each request is valid and the sequence is not. Four accepted sends against a limit of three is that finding with the counter as post-state. |
| `given-004` | A rejected value is still handled before the verdict, so an error is not proof nothing ran. A send returning 500 may still have queued and charged; Test 2 and Test 8 read the charge row. |
| `given-001` | Deprecation is documentation, reachability is routing. Retired invite and SMS endpoints found with `recon_run` are the old route with the weaker control. |
| `vendor-030` | An opaque id treated as a capability, leaked through logs and exports. Test 8's message-history read is that bearer value with a second account as control. |
| `synack-066` | A predictable id plus a sibling endpoint without the ownership check. The message-status sibling and retired send route are that pattern in Test 1 and Test 8. |
| `vendor-016` | Identity asserted by the caller in a field the server treats as proof. The A2P sender field is that mistake; Test 5 asks what actually authenticates it. |

## Pro tips

1. Diff the valid and over-limit response first: retry-after and body reveal the limiter key,
   and that key is the matrix.
2. Measure the billing unit before the volume test; a segment multiplier changes impact with no
   extra sends. Read the billing export, not only the API, when the delta is the evidence.
3. Test resend before send: it often has its own weaker counter and is cheaper to reach.
4. Ask for the test facility in the first message; it decides whether the economics finding is
   live or conditional.
5. Try removing fields instead of adding them: a send without `consent`, `purpose` or `sender`
   is the same missing check.
6. Read the message as delivered, not as requested; templates, footers, sender rewrites and
   segment splitting live on the delivery side.
7. The support console is a second renderer; an inert SMS body can be stored injection there.
8. Check reply routing: a spoofed sender that replies to an attacker test number is the
   interception half.
9. Unsubscribe tokens are usually the cheapest IDOR; test cross-account, replay, expiry and a
   missing token before the send path.
10. Keep webhook tests on the program test endpoint with test ids; a forged callback against
    production can change state you cannot restore.
11. Restore unsubscribe state, preferences, sender settings and the test thread, and say so.

## Summary

Messaging abuse is a billing, availability and identity problem, not a cryptographic one. Map
the sender and its billing unit, prove delivery on the test handset, measure the control matrix
with a bounded series, measure the real charge, test the sender identity, test whether user
values stay data, test consent at the send path, and only then chain the code or the console to
a second principal. Every destination is program-provided or consenting, every send is inside a
written budget, every claim is backed by a charge row or a delivered message, and every state
you changed is restored.
