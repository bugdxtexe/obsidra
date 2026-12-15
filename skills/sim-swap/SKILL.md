---
name: sim-swap
category: telecom
description: Executable procedure to prove a port-out, eSIM transfer or carrier line-management flow is abusable on a program-authorized test line and chain the resulting SMS or voice OTP interception to account takeover, with the hard rule that no real port-out is ever performed.
depends_on: [sms-verification, esim-provisioning]
---

# SIM swap / number takeover

A SIM swap is not a telecom trick with a modem; it is an authorization defect in a workflow
that hands control of a phone number from one party to another. The number is a security token
for a large fraction of the accounts a person owns. Whoever controls the number receives the
SMS, receives the voice call, and can complete the reset. The defect is therefore almost never
"the SIM was cloned". It is "the carrier accepted a request to move the line from someone who
was not the line's owner, or from the owner using knowledge the attacker had."

This skill tests that workflow: the port-out eligibility and validation path, the port-out PIN
and identity checks, the eSIM activation and transfer path, the carrier and partner APIs behind
them, the interception paths that need no swap at all, and the chain to the accounts bound to
the number. It produces four artifacts: the flow map with every identity check, the accepted
request that should have been rejected, the resulting line or OTP control on a test line, and
the account session or data that control unlocked.

Use the sibling skills for the adjacent classes. SMS and voice code delivery mechanics are
`sms-verification`; the voice and IVR half of interception is `voice-otp-bypass`; eSIM
provisioning flaws proper are `esim-provisioning`; the downstream session, reset and linking
mechanics are `account-takeover`, `password-reset-flow-attacks` and `account-linking-flows`.
The signaling-layer route is `ss7` and is not this skill.

## The hard gate: carrier and customer authorization, no real port-out

This class is the most legally exposed surface in the library. Porting a number is a regulated
act between carriers, and moving a real person's line is a crime in most jurisdictions even
when the request looks like an ordinary web form. The gate below is not advice; it is the
boundary of what this procedure may do. Read it before Test 1 and apply it at every step.

1. Carrier authorization is required. The carrier or operator that owns the systems, or the
   program acting for it with written authority, must have authorized testing of those systems
   and named which environments may be exercised: a sandbox, a test porting gateway, a staging
   tenant. Application scope is not carrier authorization.
2. Customer authorization is required. Every line used in a test is a program-provided test
   line whose owner consented in writing inside the engagement. The record names the MSISDN in
   E.164 form, the owner, the account or tenant, the engagement reference, and what may be done
   with the line: read, request, validate, transfer between test devices only.
3. Never perform a real port-out. Do not submit a port request that would move a number from
   one carrier to another, do not reassign a production eSIM, do not trigger a production
   line's replacement SIM, and do not "prove it once" on a real number. If the only path to the
   sink is a production porting gateway, you have reached the end of what may be tested; record
   the pre-submission validation result and the gateway's response shape as a fact.
4. Test only program-provided numbers. A number found in recon, in a leak, in a support ticket,
   in an invoice, or bound to a real account is never a test line. A number you bought is not a
   program-provided test line unless the program supplied it. Never test on a number that is
   itself a second factor for any real account, including your own.
5. No social engineering, no forged identity. Do not call or chat with support staff to talk
   them into a swap, do not present documents, do not impersonate the line owner, and do not
   use an insider. The retail and call-center process is documented as out of scope in the
   report, because the only way to test it is to commit the fraud you are reporting.
6. Stop on submission. If a response looks like an order was created or handed to a carrier
   gateway, stop that branch, do not retry, do not cancel from another account, write the state
   into a fact, and tell the program. The scripts in this skill check for submission markers and
   abort by design.
7. Record only what the finding needs. Keep PII, full numbers, IMSI, ICCID, eSIM activation
   codes and credentials out of the report body; mask to the last four digits in prose and keep
   the raw value in the protected evidence store. Respect any recording and data-handling terms
   in the program's policy.
8. When the program provides no test line and no sandbox, the class reduces to API-surface
   analysis and response review. Say that limit in the report instead of implying a swap was
   performed. The deliverable is the defect and the missing check, not a fabricated migration.

The standard is the same as account takeover: it must work for any line, not only for the line
you control. A request accepted for your own test line proves a policy gate is missing; it
becomes a paid finding when the same accepted request, replayed for a different test principal
or a second test line, crosses an ownership boundary inside the authorized test data.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you see |
|---|---|---|
| Port-out as a knowledge quiz | "Only the owner knows account number, last four, ZIP, birth year" | The port validation accepts values that are public, leaked, or visible to a delegated user |
| Port-out PIN derived from account data | "The PIN is a secret" | The PIN equals the last four digits, the account's suffix, or a sequence shared across lines |
| Port-out PIN disclosed | "The PIN stays with the owner" | The PIN appears in the API response, the portal HTML, an email, or a support transcript |
| Validation oracle | "A wrong value reveals nothing" | Wrong and right submissions differ in status, body, timing, or lockout counter |
| Attempt counter and lockout | "The PIN cannot be guessed" | No counter, a counter that resets, or a per-call counter that never persists |
| Port freeze and lock | "A freeze blocks the port" | The port proceeds or the lock is off by default and looks like a protection |
| Identity verification by out-of-band SMS | "A code to the line proves the requester owns the line" | The code goes to the very line being moved, or to a forwarded or compromised number |
| Carrier self-care account takeover | "The portal account is the boundary" | A weak email reset or no-MFA login reaches the line-management page |
| Delegated and authorized users | "A family or team member can read the line only" | The delegated role can swap, port, or replace the SIM |
| Retail and call-center process | "An agent verifies in person or by call" | The agent resets on request; out of bounds to test directly, documented as a process gap |
| Carrier and partner API scope | "A partner token is scoped to its tenant and environment" | A token or header from a test tenant reaches another line or a live endpoint |
| Object authorization in carrier APIs | "The line id is not reachable without the owning tenant" | Another tenant's line, order or ICCID is returned by id |
| Header and certificate trust | "The edge authenticates the caller" | An empty or forged header is accepted, or mutual TLS is optional |
| eSIM transfer without the old device | "A transfer needs the old device's confirmation" | A transfer completes from the portal alone, to a provided test eSIM |
| Activation and transfer code reuse | "An activation code is single-use and device-bound" | A bootstrap or transfer code is reusable, long-lived, or short enough to guess in the sandbox |
| Profile re-download | "An eSIM profile is bound to the device" | The profile downloads to a second test device without the first device's approval |
| Number recycling | "A released number stops being an identity" | A recycled test number inherits accounts bound to it; new owner receives their OTPs |
| Order state machine | "One port order exists at a time" | Duplicate submissions are both accepted; cancel and complete race |
| Order status and PII exposure | "Order status is visible only to the requester" | Status, ICCID, address or full MSISDN exposed to another principal (record as exposure only) |
| Channel switching | "Every channel is equally verified" | SMS to the line, then email, then a callback with no verification at all |

## Attack surface

**Porting and line management**
- Eligibility, validation and submit endpoints for port-out, port-in and line transfer
- Port-out PIN generation, display, reset and lock/freeze controls
- SIM replacement, lost or stolen SIM, and eSIM activation, transfer and re-download endpoints
- Order status, cancellation and history endpoints

**Carrier and partner APIs**
- Partner and wholesale APIs with tenant, environment and scope separation
- Self-care portals and mobile apps for consumer and business lines
- Agent and support tooling, and the APIs behind them
- Test and sandbox tenants, porting test gateways, and their credentials

**Identity and channel**
- The application's OTP and reset flows bound to the number
- Email and push fallbacks, alternate and backup numbers
- Voicemail, forwarding, simultaneous ring and the line's notification settings
- Number lifecycle: deactivation, quarantine, recycling and reassignment

## Decision tree

```
You have a program-provided test line and, where offered, a carrier sandbox.
|
+- Is the sink a carrier-side flow (port, eSIM, SIM replacement)?
|  +- Yes
|  |  +- Does the sandbox expose the validation step separately from submission?
|  |  |  +- Yes -> Test 2 and Test 3 run fully; submission never runs.
|  |  |  +- No -> only the request schema and response shape may be tested.
|  |  |           Do not press submit; record the limitation (Test 1 result).
|  |  +- Is there a port freeze or lock?
|  |     +- Off or bypassable -> Test 6 and the chain; the control is missing.
|  |     +- Enforced -> try the lock's own weakness only if the sandbox allows.
|  |
|  +- Is the sink the app's OTP or reset flow?
|     +- Go to Test 6 for interception without a swap, then Test 8 for the chain.
|
+- Do the identity checks share one validation endpoint?
|  +- Yes -> Test 2: pair a known-correct and a known-wrong value, one each.
|  +- No -> inventory each check, then test the weakest one by the same pair method.
|
+- Is the port-out PIN generated or owner-chosen?
|  +- Generated -> Test 3: length, alphabet, derivation, disclosure, reuse across test lines.
|  +- Owner-chosen -> Test 3: policy weaknesses only; never guess.
|
+- Is the target an eSIM?
|  +- Transfer from the portal -> Test 4: old-device confirmation, code reuse, binding.
|  +- Activation or re-download -> Test 4: EID or device binding, code lifetime.
|
+- Is a carrier or partner API in scope?
|  +- Yes -> Test 5: tenant and scope separation, headers, certificates, A/B on objects.
|  +- No -> skip.
|
+- Is the order state machine weak?
|  +- Duplicates or a cancel/complete race in the sandbox -> Test 7.
|  +- Not testable without a real order -> record the schema, stop.
|
+- Then the impact: whose session or data did line control unlock, and how durable is it?
   -> Test 8, then the chain table and the evidence bar.
```

## Test 1: Map the porting, swap and eSIM surface without creating an order

Transcription first, and read-only calls only. The map is the deliverable that makes every later
test cheap, and it is also what tells you whether the validation step exists separately from
submission.

```bash
B="https://carrier.example.test"
A="Authorization: Bearer $PARTNER_TOKEN"
# Line state, portability state and eSIM state for the authorized test line. Read-only.
curl -sS -o /tmp/line.b     -w "line %{http_code} %{size_download}\n" \
  "$B/api/v1/lines/$LINE_ID" -H "$A"
curl -sS -o /tmp/port.b     -w "elig  %{http_code} %{size_download}\n" \
  "$B/api/v1/port-outs/eligibility?msisdn=%2B15550100001" -H "$A"
curl -sS -o /tmp/esim.b     -w "esim  %{http_code} %{size_download}\n" \
  "$B/api/v1/esims/transfers?line_id=$LINE_ID" -H "$A"
for f in line port esim; do echo "== $f"; python3 -m json.tool < /tmp/$f.b 2>/dev/null | head -40; done
```

Then classify every endpoint the captured flow touches: read line, validate identity, submit an
order, cancel, status. Write it down as the flow map; the map is what you will cite later when
the report says the validation step was weak.

```python
#!/usr/bin/env python3
# Classify the carrier, porting and eSIM endpoints in a HAR into flow stages.
# Usage: python3 har_swap_flow.py capture.har
import json, sys

HINTS = {"read": ("line", "subscriber", "account", "profile", "balance"),
         "validate": ("valid", "eligib", "verif", "check", "identity", "pin"),
         "submit": ("port", "swap", "transfer", "activate", "provision", "order"),
         "state": ("status", "cancel", "history", "timeline", "freeze", "lock")}

def stage(path):
    hits = [name for name, words in HINTS.items() if any(w in path.lower() for w in words)]
    return ",".join(hits) or "other"

def rows(path):
    doc = json.load(open(path, encoding="utf-8"))
    for entry in doc.get("log", {}).get("entries", []):
        request = entry.get("request", {})
        url = request.get("url", "")
        if not any(any(w in url.lower() for w in words) for words in HINTS.values()):
            continue
        response = entry.get("response", {})
        body = ((response.get("content") or {}).get("text") or "")
        yield (request.get("method"), url.split("?")[0],
               response.get("status"), stage(url), len(body))

if __name__ == "__main__":
    for i, row in enumerate(rows(sys.argv[1]), 1):
        print(i, row[0], row[1], row[2], row[3], row[4])
```

Record the map with `record_fact` (summary: the stages and their endpoints; detail: which stage
holds the identity checks and whether submission is a separate call; confidence: observed).

## Test 2: Inventory the identity checks and probe the oracle once

List every check the validation stage requires: account number, port-out PIN, last four of the
billing identifier, ZIP or postal code, date of birth, a one-time code, a security question.
For each, answer three questions before you send anything: is it a secret, can the line owner's
delegated user see it, and does the response distinguish correct from incorrect.

The probe below sends exactly two submissions per field, one known-correct value supplied by
the test line's owner and one value that cannot exist. It refuses to continue if the response
looks like a submitted order, because the difference between validation and submission is the
difference between a test and a real port.

```python
#!/usr/bin/env python3
# Paired identity-check probe for the carrier's validation endpoint on a test line.
# Two submissions per field, abort on submission markers. Never posts to the submit endpoint.
# Env: CHECK_URL, PARTNER_TOKEN, TEST_MSISDN, CHECK_FIELD, CHECK_GOOD, CHECK_BAD.
import json, os, sys, time, urllib.error, urllib.request

URL = os.environ["CHECK_URL"]
TOKEN = os.environ["PARTNER_TOKEN"]
LINE = os.environ["TEST_MSISDN"]
FIELD = os.environ["CHECK_FIELD"]
GOOD = os.environ["CHECK_GOOD"]
BAD = os.environ.get("CHECK_BAD", "not-a-real-value")
SUBMIT_MARKERS = ("submitted", "order_id", "pending_carrier", "porting_gateway",
                  "in_progress", "accepted by carrier")

def post(value):
    body = json.dumps({"msisdn": LINE, FIELD: value}).encode()
    req = urllib.request.Request(URL, data=body, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + TOKEN})
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            return resp.status, resp.read(600).decode("utf-8", "replace"), time.time() - started
    except urllib.error.HTTPError as err:
        return err.code, err.read(600).decode("utf-8", "replace"), time.time() - started

def main():
    seen = {}
    for label, value in (("wrong", BAD), ("right", GOOD)):
        status, text, elapsed = post(value)
        flat = " ".join(text.split())
        if any(marker in flat.lower() for marker in SUBMIT_MARKERS):
            print("STOP: response looks like a submitted order, do not continue.")
            print("field", FIELD, "label", label, "status", status)
            print(flat[:300])
            return 2
        seen[label] = (status, elapsed, flat)
        print(label, FIELD, "status", status, "seconds", round(elapsed, 3), flat[:180])
    if seen["wrong"][0] != seen["right"][0]:
        print("ORACLE: http status differs between a wrong and a correct value")
    if abs(seen["wrong"][1] - seen["right"][1]) >= 0.4:
        print("ORACLE: latency differs by 0.4s or more between wrong and right")
    if seen["wrong"][2] != seen["right"][2]:
        print("ORACLE: response text differs; the endpoint confirms whether a value is right")
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

```bash
CHECK_URL="$B/api/v1/port-outs/validate" CHECK_FIELD=account_pin \
  CHECK_GOOD="$TEST_LINE_PIN" CHECK_BAD="0000" python3 probe_checks.py
```

An oracle is a finding only when it lets the attacker confirm values without contacting the
owner. Note the counter behavior for the two attempts and stop there. Do not loop; a wrong-value
loop is a brute-force attack on a production control, and the observed counter is the evidence.

## Test 3: Port-out PIN quality and exposure

A generated PIN that is derived from account data, shared across lines, printed in a response,
or mailed to an address the attacker controls is the whole vulnerability. Analyze what the test
account shows; do not guess PINs.

```python
#!/usr/bin/env python3
# Describe the port-out PIN policy from observations of the program's test lines only.
# Input: JSON list of {line, pin, msisdn_last4, account_suffix, issued_at, previous, source}.
# It never guesses and never contacts the carrier.
import json, re, sys

DEFAULTS = {"0000", "1111", "1234", "9999", "2580", "000000", "123456"}

def flags(row):
    pin = str(row.get("pin", ""))
    out = []
    if pin in DEFAULTS:
        out.append("default-or-trivial")
    if len(pin) < 4:
        out.append("shorter-than-4")
    if pin.isdigit():
        out.append("numeric-only")
    tail = str(row.get("msisdn_last4", ""))
    suffix = str(row.get("account_suffix", ""))
    if tail and pin.endswith(tail):
        out.append("derived-from-msisdn-tail")
    if suffix and pin.endswith(suffix):
        out.append("derived-from-account-suffix")
    if str(row.get("previous", "")) == pin:
        out.append("unchanged-after-reset")
    if "response" in str(row.get("source", "")) or "email" in str(row.get("source", "")):
        out.append("disclosed-to-channel")
    return out

rows = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(rows, list):
    rows = [rows]
seen = {}
for row in rows:
    key = str(row.get("pin"))
    seen.setdefault(key, []).append(row.get("line"))
    print(row.get("line"), "kind", " | ".join(flags(row)) or "no-policy-flag")
shared = {pin: lines for pin, lines in seen.items() if len(lines) > 1}
if shared:
    print("SHARED PINS ACROSS LINES:", json.dumps(shared))
if len(rows) >= 3:
    lengths = {len(str(r.get("pin", ""))) for r in rows}
    print("lengths observed:", sorted(lengths))
```

Ask the three policy questions in the report: how is the PIN generated, where is it disclosed,
and who can reset it. A PIN reset that needs only the same weak knowledge as the port itself
turns the PIN into a formality, and a PIN displayed in the portal after login is a
session-riding defense, not a secret.

## Test 4: eSIM transfer and activation abuse

An eSIM transfer hands the profile to a device chosen by the requester. The questions are who
must confirm, whether the transfer code or activation code is single-use and device-bound, and
whether the old device can veto the move.

```bash
B="https://carrier.example.test"
A="Authorization: Bearer $PARTNER_TOKEN"
# Enumerate the test eSIM and its transfer state.
curl -sS "$B/api/v1/esims/$TEST_EID" -H "$A"
curl -sS "$B/api/v1/esims/transfers?line_id=$LINE_ID" -H "$A"

# Transfer the program-provided test eSIM to the second program-provided test device.
# Allowed only in the carrier sandbox; the script gates on the response shape.
curl -sS -o /tmp/esim-xfer.b -w "transfer %{http_code} %{size_download}\n" \
  -X POST "$B/api/v1/esims/transfers" -H "$A" -H "Content-Type: application/json" \
  -d '{"line_id":"'"$LINE_ID"'","target_eid":"'"$TEST_EID_2"'","reason":"device_upgrade"}'
python3 -m json.tool < /tmp/esim-xfer.b 2>/dev/null | head -40
```

Then test the three weaknesses, each on the test eSIM only:

1. Old-device confirmation: start the transfer while the old test device is reachable, and
   confirm whether the transfer waits for its confirmation. A transfer that completes with the
   old device offline and unconfirmed is the defect.
2. Code lifetime and reuse: take the activation or transfer code issued for the test eSIM,
   complete a transfer to the second test device, then try the same code again (to the same
   device or the first). Reuse or an unbounded lifetime is the finding.
3. Binding: check whether the code is bound to the requesting account, the target EID, or
   neither. A code usable from another test account's token crosses a boundary.

```python
#!/usr/bin/env python3
# Describe activation and transfer codes collected from the program's sandbox.
# Input: JSON list of {code, issued_at, used_at, target_eid, requester, reuse_attempt}.
# Never submits a guessed code.
import json, sys

def describe(code):
    digits = "".join(ch for ch in code if ch.isdigit())
    return {"len": len(code), "digits": len(digits), "luhn_like": digits.isdigit(),
            "prefix": code[:2], "suffix": code[-2:]}

rows = json.load(open(sys.argv[1], encoding="utf-8"))
if not isinstance(rows, list):
    rows = [rows]
for row in rows:
    shape = describe(str(row.get("code", "")))
    print(shape, "target", row.get("target_eid"), "reuse", row.get("reuse_attempt"))
lifetimes = []
for row in rows:
    if row.get("issued_at") and row.get("used_at"):
        lifetimes.append(str(row.get("issued_at")) + " -> " + str(row.get("used_at")))
if lifetimes:
    print("observed lifetimes:", lifetimes)
```

The strong eSIM finding is a transfer that moves the profile to a device the requester controls
with no confirmation from the old device and no check that the requester is the line's owner.
The weak-but-real finding is a reusable code or a code delivered over a channel that the
requester can read. Both are demonstrated on the sandbox with test EIDs, never on a production
profile.

## Test 5: Carrier and partner API authentication weaknesses

The carrier's own APIs are where the class usually becomes reportable, because an API that
returns another tenant's line object or accepts a token from the wrong environment is a
cross-account defect with a clean proof, and it does not require any porting at all.

Start with an A/B object test using two program-provided test accounts and their own test lines.

```bash
B="https://carrier.example.test"
# A/B: account A's token requests account B's test line object.
curl -sS -o /tmp/ab-a.b -w "A->A %{http_code} %{size_download}\n" \
  "$B/api/v1/lines/$LINE_A" -H "Authorization: Bearer $TOKEN_A"
curl -sS -o /tmp/ab-b.b -w "A->B %{http_code} %{size_download}\n" \
  "$B/api/v1/lines/$LINE_B" -H "Authorization: Bearer $TOKEN_A"
diff <(python3 -m json.tool /tmp/ab-a.b) <(python3 -m json.tool /tmp/ab-b.b) | head -40
```

Then test the authentication shape itself, one variable at a time:

```bash
for hdr in "Authorization: Bearer $TOKEN_A" "Authorization: Bearer " \
           "Authorization: Bearer expired.token.value" "X-Api-Key: $SANDBOX_KEY" \
           "X-Tenant-Id: $TENANT_B"; do
  curl -sS -o /tmp/auth.b -w "hdr=[$hdr] %{http_code} %{size_download}\n" \
    "$B/api/v1/lines/$LINE_A" -H "$hdr"
done
```

A response that is the same shape for a missing token, a sandbox key and a live token is the
shape to investigate. The two environment questions matter most: does the sandbox host accept a
live credential, and does the live host accept a sandbox credential. Ask the program for both
credentials rather than assuming; if only one exists, state that the environment test was not
possible.

```python
#!/usr/bin/env python3
# Flag sensitive fields present in an A/B response pair, to tell cross-account data from a
# masked echo. Usage: python3 pii_diff.py own.b other.b
import json, sys

SENSITIVE = ("msisdn", "phone", "imsi", "iccid", "eid", "address", "email", "dob",
             "birth", "account", "pin", "ssn", "national", "kyc", "balance", "plan")

def load(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except ValueError:
        return {}

def walk(obj, prefix=""):
    if isinstance(obj, dict):
        for key, value in obj.items():
            yield from walk(value, prefix + "." + key if prefix else key)
    elif isinstance(obj, list):
        for i, value in enumerate(obj[:3]):
            yield from walk(value, prefix + "[" + str(i) + "]")
    else:
        yield prefix, obj

own, other = load(sys.argv[1]), load(sys.argv[2])
own_map = dict(walk(own))
other_map = dict(walk(other))
print("own fields:", len(own_map), "other fields:", len(other_map))
for key, value in other_map.items():
    if not any(word in key.lower() for word in SENSITIVE):
        continue
    marker = "SAME" if own_map.get(key) == value else "DIFF"
    print(marker, key, "=", str(value)[:60])
```

The platform's minimum for access-control evidence is a second principal's real, non-empty data
with at least three sensitive fields. Count them; an id echoed back is not one.

## Test 6: OTP interception without a completed swap

Most paid chains do not need the swap at all. The code goes somewhere the attacker can read
while the line is untouched. Test these paths on the test line, in this order of strength.

```bash
S="https://selfcare.example.test"
A="Authorization: Bearer $SELFCARE"
# 1. Is the port-out flow locked, frozen, or protected by a PIN the owner must request?
curl -sS "$S/api/lines/$LINE_ID/porting" -H "$A"
# 2. Forwarding, simultaneous ring and voicemail, which decide where a voice code lands.
curl -sS "$S/api/lines/$LINE_ID/forwarding" -H "$A"
curl -sS "$S/api/lines/$LINE_ID/voicemail" -H "$A"
# 3. Alternate and backup numbers, and which one receives the OTP.
curl -sS "$S/api/lines/$LINE_ID/numbers" -H "$A"
```

Then the app side, where the code is actually used:

```bash
B="https://app.example.test"
# Request a code for the account bound to the test line, after the interception path is set.
curl -sS -o /tmp/otp.b -w "otp %{http_code} %{size_download}\n" \
  -X POST "$B/api/v1/auth/otp/start" -H "Content-Type: application/json" \
  -d '{"phone":"+15550100001","channel":"sms"}'
grep -o '"channel"[^,]*\|"masked"[^,]*\|"retry_after"[^,]*\|"fallback"[^,]*' /tmp/otp.b
```

The interception paths, with what proves each:

1. Forwarding set on the test line to the second authorized test line, then the code arrives on
   the second line. Proof: the forwarding object from the API and the delivery observation.
2. Voicemail with a weak or default PIN, then the code is deposited or read there. Proof: the
   mailbox message and the PIN policy that allowed access.
3. A fallback to an email mailbox the attacker added. Use `obsidra_test_account` with
   `action="email_check"` and `otp_regex` to read the code from the test mailbox, exactly as the
   attacker would.
4. An alternate or backup number added through a flow with no verification. Proof: the number
   list before and after, and the code delivered to the new number.
5. A recycled number. Test only in the carrier's dedicated recycling sandbox: an account bound
   to the recycled test number receives the new owner's OTPs, and the new owner can reset the
   old owner's password. If the program has no recycling sandbox, document the lifecycle
   question instead of claiming it.
6. The voice channel itself, using `voice-otp-bypass` for IVR and voicemail specifics.

Write the delivered code's arrival time and the delivery channel into the fact. A code that
arrived on a channel you control, for a line you do not, is the whole finding.

## Test 7: Order state, duplicates and the cancellation race

State machines around porting and eSIM orders are frequently check-then-write: eligibility is
validated, then the order is created, with no transaction tying the two together. Two identical
submissions can both be accepted, or a cancel can race a completion. Test this only against the
carrier sandbox, and only with a request that the sandbox documents as safe to duplicate.

```python
#!/usr/bin/env python3
# Fire two identical requests concurrently against a sandboxed order endpoint and report both
# results. Refuses to run outside a sandbox host or without SANDBOX=1.
import json, os, sys, threading, urllib.error, urllib.request

URL = os.environ["ORDER_URL"]
TOKEN = os.environ["PARTNER_TOKEN"]
BODY = json.loads(os.environ.get("ORDER_BODY", "{}"))

if os.environ.get("SANDBOX") != "1" or "sandbox" not in URL and "test" not in URL:
    print("refused: this test runs only against a carrier sandbox URL with SANDBOX=1")
    sys.exit(2)

results = []
lock = threading.Lock()

def submit(index):
    data = json.dumps(BODY).encode()
    req = urllib.request.Request(URL, data=data, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "Authorization": "Bearer " + TOKEN,
                                          "Idempotency-Key": "obsidra-race-" + str(index)})
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read(400).decode("utf-8", "replace")
            row = (resp.status, text)
    except urllib.error.HTTPError as err:
        row = (err.code, err.read(400).decode("utf-8", "replace"))
    with lock:
        results.append(row)

threads = [threading.Thread(target=submit, args=(i,)) for i in range(2)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
for status, text in results:
    print(status, " ".join(text.split())[:200])
accepted = [status for status, _ in results if 200 <= status < 300]
print("accepted:", len(accepted), "of", len(results))
if len(accepted) > 1:
    print("both submissions accepted: check whether two orders exist or one was idempotent")
```

The finding is duplicate order creation or a completion that survives a cancel, demonstrated in
the sandbox with order ids. A cancel that returns 200 but leaves the order completing is the
same class. Do not run this against production; the same test in production creates real port
orders and is exactly what the gate forbids.

## Test 8: Chain to account takeover on the test data

The chain is what makes the missing check a paid finding. Use two program-provided test
principals: principal A owns the test line and the test account bound to it; principal B is the
attacker-controlled test account. Prove that line control lets you act on A's account.

```bash
B="https://app.example.test"
# 1. Start a reset for the account bound to the intercepted test line.
curl -sS -X POST "$B/api/v1/auth/password/reset/start" -H "Content-Type: application/json" \
  -d '{"phone":"+15550100001"}'

# 2. The code arrives on the intercepted channel (second test line, mailbox, or recycled
#    number). Complete the reset with it.
curl -sS -o /tmp/reset.b -w "reset %{http_code}\n" \
  -X POST "$B/api/v1/auth/password/reset/complete" -H "Content-Type: application/json" \
  -d "{\"phone\":\"+15550100001\",\"code\":\"$CODE\",\"new_password\":\"$NEWPW\"}"

# 3. Log in and read who the session belongs to. The profile id and email are the postcondition.
curl -sS "$B/api/v1/me" -H "Authorization: Bearer $SESSION" \
  | python3 -c 'import json,sys; d=json.load(sys.stdin); print({k:d.get(k) for k in ("id","email","phone")})'
```

```python
#!/usr/bin/env python3
# Confirm the session belongs to the target principal, not to the attacker's own account.
# Usage: python3 session_check.py me.json expected_id
import json, sys

me = json.load(open(sys.argv[1], encoding="utf-8"))
expected = sys.argv[2]
actual = str(me.get("id", ""))
print("expected", expected, "actual", actual)
if actual == expected:
    print("POSTCONDITION: session is the target principal")
else:
    print("NOT PROVEN: session is a different principal; this is not takeover")
sys.exit(0 if actual == expected else 1)
```

If the app has no self-service reset bound to the number, the chain target is the account's
phone-change or MFA flow, and the same shape applies: the code that arrived on the intercepted
channel authorizes an action on the account that owns the number. Severity discipline: a
session on another test principal's account is high; a code delivered to your own second line
with no cross-principal action is a fact.

## Validation

1. The flow map exists, with the identity checks named and the validation and submission steps
   distinguished. Without it, an accepted request cannot be explained.
2. The accepted request is one the carrier or app should have rejected, and the negative
   control is recorded: the same request with an impossible value, or from a principal with no
   relationship to the line, is rejected.
3. The line or OTP control is demonstrated on program-provided test lines only, and the
   authorization record for every number is written into the evidence.
4. The postcondition is server-side and cross-principal: a session on the target test account,
   a changed line state, or another principal's data. A masked echo is not a postcondition.
5. The identity check that failed is named exactly: the field, the value used, the endpoint, and
   why the value was obtainable by an attacker.
6. No real port-out, no production eSIM reassignment, and no support-staff contact occurred.
   If a sandbox was unavailable, the report states which test could not be run and why.
7. The test lines and test devices are restored to their prior state, and the restore is
   mentioned in the evidence.
8. The chain is complete: line control to a code to an account action to data or a session.
   Intermediate signals (an eligibility response, a generated PIN, an accepted validation) are
   not the finding.

## False positives

- A request accepted for the line you own proves nothing by itself. Until a second principal's
  line or account is affected, it is a configuration fact.
- A port that requires the owner's confirmation on the old line is the control working. Do not
  report the flow because the form exists.
- A generated PIN that the portal shows only after a full login is a session protection, not a
  secret. The finding needs disclosure outside the owning session.
- A validation oracle without guessing feasibility is low. Measure the counter and stop; do not
  report "the endpoint says invalid PIN" as account takeover.
- No lockout, no rate limit and username-style enumeration are blocked classes on the platform.
  Record them as facts and keep going to the takeover, or leave them out.
- A successful login on a test account you already control is not takeover. Two principals are
  required for the strong claim.
- A masked number returned in a response is not cross-account data. Count real sensitive fields.
- A sandbox response that differs from production is expected; do not report sandbox behavior
  as production impact unless the defect is in the shared code path and the report says so.
- eSIM transfer codes that are single-use, short-lived and device-bound are working as designed.
  Do not report the existence of a transfer flow.
- A number recycled in a sandbox where the program seeded the old account is a demonstration of
  the lifecycle, not proof about a production carrier's recycling process. Say which it is.
- Forwarding you set on your own test line is ordinary product behavior; it is a finding only
  when it needed no proper authorization or combines with another bypass.
- A 401, 403, timeout or 500 is not a bypass, and a different error message for a different
  input is not an oracle until it changes a decision.
- The retail or call-center process is not testable within the gate. Do not report a process
  weakness you did not exercise, and do not describe how to social engineer it.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Port-out bypass to ATO | Weak identity validation on the test line, then the ported or forwarded line receives the reset code, then the target test account session | High |
| eSIM transfer to ATO | Portal-only transfer to a target test device, then the code arrives on the moved profile, then ATO | High |
| Carrier API cross-tenant read | Partner token scoped to one tenant reads another tenant's line, order or ICCID | High; bulk exposure possible |
| Carrier API cross-tenant write | The same token changes the line's forwarding, SIM or contact data | Critical when it reaches another customer's line |
| Authorization oracle to swap | Validation responses confirm values, so the swap needs no owner contact | Medium to high |
| Port-out PIN disclosure | The PIN is returned in a response or mailed to an attacker-controlled address, then port validation passes | High |
| Delegated-user abuse | The delegated role can swap or port the line without the owner | High when the delegation is limited by design |
| Forwarding interception | The code lands on a second authorized line, then reset or phone change | Medium to high |
| Voicemail interception | Weak mailbox PIN, then the code is read and the account is taken | Medium to high |
| Recycled number | The new owner inherits the old account's OTPs and resets access | High where the lifecycle exists |
| Sandbox to live credential | A sandbox credential is accepted by live, or the reverse | High; environment boundary crossed |
| Duplicate order | Two port or eSIM orders created from one submission | Medium; depends on downstream effect |
| Order PII exposure | Another principal's order status leaks full MSISDN or address | Medium; data exposure, not takeover |

## Evidence bar

The recorder's minimum for a sim-swap or carrier line-takeover finding:

- The flow map with the identity checks, the validation endpoint and the submission endpoint,
  and a statement of which check failed and how the attacker obtained the value.
- The accepted request, raw: the baseline and the bypass, or the two principal requests, with
  the response each produced. A curl-only claim with no server effect is not enough.
- The line or OTP control demonstrated: the transfer completed on test devices, the forwarding
  object changed, the code delivered to the intercepted channel, with the second test line or
  mailbox named.
- The cross-principal postcondition read from the server: the session on the target test
  account, the recovered data fields, or the changed line state owned by the other test
  principal.
- The authorization record for every number, EID and account used, with the carrier
  authorization reference and the sandbox environment named.
- The negative control: the same request with an impossible value or from an unaffiliated
  principal was rejected, and the target data was not otherwise reachable.
- The explicit statement that no real port-out, no production eSIM reassignment and no support
  interaction occurred, plus which tests could not run because a sandbox was not provided.
- Restoration of the test line, test device and order state, and the number of calls, codes and
  submissions spent.

Rejected as evidence: an eligibility response with no accepted request; a masked phone number in
a body; a port form screenshot; "the API returned 200"; a test on a line you already control with
no second principal; a sandbox result described as production impact; an enumeration or rate
limit observation with no takeover; and any claim of a swap you did not perform. No full MSISDN,
IMSI, ICCID, activation code or credential in the report body; mask and keep raw values in the
protected store.

## Platform execution path

1. `chain-building` with `vulnclass="sim-swap"` before the first request. It returns the
   chain skeleton and the proof bar for this class; `family="telecom"` shows the sibling skills
   that own the adjacent surfaces (SMS, voice, eSIM provisioning, signaling).
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the carrier,
   porting or self-care host is in scope and bounty eligible, and `action="detail"` for the
   asset samples. It deliberately does not return policy text, so the authorization for the
   carrier systems and the test numbers is read from the program page and written into a fact
   first.
3. `obsidra_test_account` with `action="plan"` and `host` (or `signup_url`) before registration;
   `action="register"` with `max_accounts=2` and `roles` for the two test principals; `role`
   names the purpose; `action="list"` for ids; `action="reveal"` with `reveal=true` only when a
   login needs the credential; `action="email_check"` with `subject_contains`, `link_regex` or
   `otp_regex` to read the email fallback code; `action="delete"` when the engagement ends. Phone
   numbers and eSIM profiles are program-provided, never invented, and this tool does not
   provision either.
4. `traffic_search` with `host`, `contains="port"`, `contains="esim"` or `contains="swap"` and
   `body_contains="pin"` or `body_contains="msisdn"`, `limit` at most 10, paging with `page`, to
   find the validation, submission and order-status endpoints and their responses;
   `traffic_get` with the row `id` for the raw pair; `traffic_blob` with the `hash` when a body
   was truncated.
5. `browser_session` with `action="open"` for the lease, `action="navigate"` with `url` for the
   carrier self-care portal, `action="checkpoint"` before and after a login,
   `action="audit_identity"` to confirm which principal the session is, `action="screenshot"`
   for protected evidence, and `action="har"` to import the tester's captured HAR into recorded
   traffic when the portal flow is not proxied by the platform.
6. `recon_run` with `source="wayback"` or `source="commoncrawl"` and `target` for retired
   porting, SIM-replacement and eSIM endpoints that the current portal no longer calls; `resume`
   continues a paged run. Retired order endpoints are a common source of a weaker second path.
7. `js_pipeline` for the portal bundle: the client branch that hides the port-out button, the
   flag names, and any masked-number or PIN formatting helper. The hidden button is not a
   control; the endpoint behind it is what Test 5 tests.
8. `insert_assets` with one `endpoint` asset per action: `url`, `method`, and `params` shaped as
   `{location: "body"|"query"|"header", name, value, type}`. Add the app or service row when the
   host is new to the task.
9. `record_fact` once per verdict: `summary` is the conclusion, `detail` carries the flow map,
   the check that failed and the authorization reference, `evidence` is one line with status,
   size and body hash for baseline and bypass, `confidence` is `observed` or `inferred`, and
   `facts[]` batches the matrix rows when they belong together.
10. `report_finding` with `vulnclass="sim-swap"`, a `name` that is class plus endpoint within 96
    characters, `severity`, `summary`, `evidence` (the pair, the control, the postcondition),
    `description` (root cause in deliverable prose, no tool narration), `impact` (whose line and
    whose account moved), `remediation`, `asset_ids`, `intent_id` and `traffic_refs` with roles
    `baseline`, `proof`, `verification` and `supporting`.
11. `bind_finding_traffic` with the standalone `finding_id` and the verified `traffic_refs`;
    then `get_finding_traffic` and `update_finding_report` with the `evidence_version` actually
    read. Run `list_findings` or `list_task_findings` first so one root cause is not filed twice
    under two routes, and `honeypot_check` before a long registration loop. Use
    `update_finding_escalation` and `confirm_finding_escalation` when a chained hop raises the
    impact, and `add_task_hint` when the work must continue in another task.

## Corpus basis

The public corpus has no direct carrier port-out case, so the table cites the records whose
mechanism transfers and states exactly what each establishes here.

| Id | What it establishes here |
|---|---|
| `vendor-016` | Identity asserted by the caller in a field the server treats as proof: a GUID in a certificate subject, checked against a table populated by whoever logged in. The port-out request that accepts an account number plus last four is the same self-asserted identity mistake, and Test 2 and Test 3 test exactly where the server stops verifying. |
| `synack-017` | The server decides how to verify a credential, and a client-supplied field moves that decision (`type` on `scode`, an empty password accepted). The port and eSIM flows repeat this with `channel`, `verification_method`, `port_type` and `expedite` fields, and Test 2 and Test 4 look for the field that selects the check. |
| `synack-019` | The reset token returned in the response, a sequential vendor id guessed from public documents, and a two-request flow that mails the credential. Test 3 is the PIN analogue: the PIN that is returned, derived, or reused across lines is the same missing-secret shape. |
| `synack-049` | A server-returned privilege flag (`is_active`) that the client flips and the server then reads for a write decision, beside route guards that only check storage shape. The portal that hides the port-out control while the API accepts the request is that same wrong-layer authorization, tested in Test 1, Test 5 and Test 7. |
| `synack-036` | Mass assignment: the UI never sends the field, the object binder accepts it, and the missing field is the one that changes the credential. Port-order and eSIM-transfer bodies accept fields the form never sends (`target_eid`, `expedite`, `owner`, a second contact), and Test 4 and Test 7 test the raw endpoint. |
| `vendor-013` | An authorization predicate reads a stale shadow copy instead of the live state, so the check is satisfiable from the attacker's default state. A cached line status, a stale port freeze flag or an eligibility record that is not re-read at submission is where that shows up, and Test 7 tests the submission-time divergence. |
| `vendor-020` | A validation flag removed from the protocol path made machine-certificate authentication optional; the precondition was a protocol-mode choice, not attacker skill. The carrier-edge version is mutual TLS or a validation flag that defaults to optional, and Test 5 asks for it explicitly. |
| `vendor-030` | An opaque identifier treated as a capability: knowledge of the ID is the only enforcement, and sharing or logging leaks it. Port-order ids, activation codes and eSIM transfer codes are the same bearer value in Test 4 and Test 5. |
| `synack-066` | A predictable id plus a sibling endpoint from an older flow that accepts the same object without the ownership check, minting a session for the victim. Retired order and activation endpoints found with `recon_run` are exactly that sibling, and Test 1 and Test 5 test them with a foreign object. |
| `synack-067` | Validation and mutation are separate with no transactional coupling, so N concurrent requests each validate the same pre-state and each proceed. Test 7 is that race applied to duplicate port and eSIM orders in the sandbox. |
| `synack-057` | A structured field treated as pre-sanitized, with a parser differential inside it (an email subaddress). The MSISDN is the same trap: formats and normalizers disagree, so one path keys on the raw string and another on the canonical number. |
| `given-004` | A rejected value is still handled before the verdict, so the error path is not proof that nothing ran. An invalid port-out PIN that is logged, echoed, or counted is the same reading mistake, and Test 2 records the error-path behavior rather than dismissing it. |

## Pro tips

1. Read the port-out eligibility and validation endpoints before the submission endpoint. The
   validation step is where the finding usually lives and where the gate still allows testing.
2. Ask the program for the sandbox and the test line in the first message; without them the
   class is API review only, and the report must say so.
3. Test the PIN policy on at least three test lines. A reused PIN, or a PIN derived from the
   line's tail, is invisible on one line.
4. Compare the portal's hidden controls with the API. The button being absent has never stopped
   an API.
5. Check the freeze and lock controls explicitly: a lock that is off by default and marketed as
   protection is a finding about the control, not about the port.
6. Try the delegated and authorized-user roles. A family or team role that can swap a line is a
   clean authorization finding and needs no carrier sandbox at all.
7. Look for the identity check's disclosure: an email that contains the PIN, a portal response
   that returns it, or a support transcript in the recorded flow.
8. On eSIM, the old-device confirmation is the whole control. Test it with the old test device
   offline before concluding anything about the transfer code.
9. Use two test principals for every object test; the A/B pair is the platform's evidence
   standard and it prevents the masked-echo false positive.
10. Keep the submission marker list current: words like submitted, order id, pending carrier,
    in progress. The scripts here abort on them for a reason.
11. Test the environment boundary with the credentials the program gives you: sandbox against
    live is a high-impact finding when it works, and it never requires porting anything.
12. Number recycling is a lifecycle finding, so ask the carrier how long a released number stays
    quarantined and test it in their recycling sandbox, not in production.
13. Restore every test line and test device, and say that you did, so the program can keep the
    same test resources for the retest.
14. Write the map even when the flow is closed. The program needs to know every place the check
    is enforced, and the map is the retest plan.

## Summary

A SIM swap is an authorization failure, not a radio trick. The line moves because a workflow
accepts knowledge, a code, or an API call that does not prove the requester owns the line, and
the rest of the chain is ordinary account takeover through the number. The procedure is: map
the porting and eSIM surface read-only, inventory the identity checks and probe the oracle once,
analyze the PIN and activation codes for derivation and disclosure, test the carrier APIs A/B,
find the interception path that needs no swap, and only then chain it to a second test
principal's account. Every number is program-provided, every environment is authorized in
writing, no real port-out is ever submitted, and the test resources are restored at the end.
