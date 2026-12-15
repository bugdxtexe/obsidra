---
name: esim-provisioning
category: telecom
description: Executable procedure to prove eSIM profile provisioning and transfer abuse on carrier-authorized test profiles - activation code and matching ID properties, profile download and re-download, transfer identity checks, carrier API object authorization and state divergence, with the hard gate that no real subscriber profile is ever touched and live provisioning needs carrier authorization.
depends_on: [sim-swap, sms-verification, carrier-api-misconfig]
---

# eSIM provisioning flaws

An eSIM is not a chip you can hold; it is a profile that a carrier's provisioning system installs
into an embedded UICC over the air. The profile is bound to a device identity (the EID), authorized by
an order or entitlement, delivered by an SM-DP+ server, discovered through an SM-DS, and installed by
the device's LPA after the user supplies an activation code or completes a transfer. Every one of
those handoffs is an authorization decision, and almost every real eSIM vulnerability lives in the
handoff rather than in the cryptography: a code that installs more than once, a matching ID that is
not bound to the subscriber, a transfer that never checks the old device, an API that returns another
tenant's activation code because the caller knew an order id.

This skill tests those decisions on a carrier-authorized test profile and a program-provided test
eUICC. It produces four artifacts: the flow map with every identity and entitlement check, the
accepted request that should have been rejected, the profile or order state that resulted on the test
environment, and the chain from profile control to an identity consequence (an SMS code intercepted,
an account reset, another tenant's data). The evidence is always a test profile on a test EID, never a
real subscriber's profile.

## The hard gate: carrier authorization, test profiles only, no live provisioning

This is the boundary of what this procedure may do. eSIM provisioning is a carrier-controlled
identity operation; moving a real profile is service theft and, for a real line, a criminal act.

1. **Carrier authorization is required.** The carrier or operator that owns the SM-DP+, SM-DS,
   provisioning API and profile pool, or a program acting for it with written authority, must have
   authorized testing and named the environment: test SM-DP+ or tenant, test profile pool, test
   eUICCs, and which operations (issue, download, re-download, transfer, delete). Application scope
   or a web-target rules of engagement is not carrier authorization for eSIM.
2. **Never a real subscriber's profile.** Every profile is a program-provided test profile, every EID
   a program-provided test eUICC, every code issued for those. Do not scan, decode, photograph,
   receive or replay a real user's QR code, do not use a code from an email, ticket, log, screenshot
   or social post, and do not install a profile not issued in the engagement.
3. **Live provisioning needs carrier authorization and is out of scope for this platform.** No step in
   this file installs a profile on a real device, moves a real line, or triggers a real SM-DP+ order.
   The installation and any transfer on the carrier side are performed by the carrier's test
   environment or by the test LPA on the test eUICC supplied for the engagement. The platform records
   and verifies; it does not provision.
4. **Test eUICC only.** Use the development eUICC or test device the program provides. Do not enrol a
   personal eSIM, do not use a personal phone's EID, and do not leave a test profile active on a
   device that is not the program's.
5. **Stop on any real-profile marker.** A response carrying an identifier outside the ledger, a code
   that is not the program-issued one, an install that would land on a non-test EID, or an order that
   looks production-bound: stop, do not retry, `record_fact`, tell the program.
6. **Do not cross the operator boundary.** Do not test another carrier's SM-DP+ or SM-DS, do not use
   production GSMA certificates to reach a production server, and do not use a test certificate
   against a production endpoint. The environment boundary is a finding if it fails, not a target.
7. **One authorization line per state change.** Reading a profile, generating a code, downloading,
   transferring, deleting, and cancelling are different operations. The authorization must name each
   one, and the ledger records it.
8. **No social engineering, no identity fraud.** Do not call or chat with carrier staff to move a
   profile, do not present documents, and do not impersonate a subscriber. The retail and call-center
   process is out of scope because testing it means committing the fraud you are reporting.
9. **Evidence handling.** Activation codes are bearer secrets: store them hashed, redact them in
   screenshots and reports, and delete test profiles and codes at the end of the engagement.

Every test starts with this gate check:

```bash
echo "auth_ref=${ENGAGEMENT_AUTH_REF:?missing engagement authorization reference}"
echo "auth_doc=${LAB_ESIM_AUTH_DOC:?missing signed authorization document path}"
echo "test_eids=${LAB_TEST_EIDS:?missing program-provided test EIDs}"
echo "test_iccids=${LAB_TEST_ICCID_PREFIXES:?missing test ICCID prefixes}"
echo "lab_endpoints=${LAB_ESIM_HOSTS:?missing carrier test endpoint allowlist}"
```

## Mechanism table: the assumption that breaks

| Mechanism | The assumption that breaks | What the lab shows |
|---|---|---|
| Activation code as a bearer secret | The code only works with the subscriber's identity | The lab SM-DP+ accepts the code from any test LPA with a test EID |
| Matching ID binding | The matching ID is tied to the order, subscriber and device | A second test device installs with the same code or a guessed ID |
| EID binding on download | The profile only installs on the ordered EID | The code installs on a different test eUICC |
| QR and screenshot replay | The QR is a one-time artifact | A stored code is accepted long after issue |
| Confirmation code | A confirmation code protects the same-device constraint | The code is optional, not checked, or brute-forceable |
| Profile re-download | A profile downloads once and stays on the device | The profile installs again on a second test device |
| Transfer without the old device | The transfer needs the old device's confirmation | The portal transfer completes with only the account session |
| Transfer identity check | Ownership is proven before the profile moves | A weak identifier (email, last four, order id) is enough |
| Carrier API object authorization | An order or profile id is scoped to its tenant | Another test tenant's iccid, eid or activation code is returned |
| Body fields beyond the form | The form defines what the server accepts | The transfer body accepts `target_eid`, `owner` or `expedite` |
| Order and entitlement state | A cancelled order cannot install | The cancelled or expired order still downloads in the lab |
| Activation code disclosure | The code reaches only the buyer's device | The code appears in a URL, a log, an email, or an API response |
| Client-side gate | The app enforces the transfer rule | The hidden control's API accepts the request |
| Environment boundary | A test code stays inside the test environment | A test code is accepted by production, or the reverse |

## Ownership boundary

This skill owns the profile lifecycle: activation codes, matching IDs, EIDs, ICCIDs, SM-DP+ and SM-DS
flows (ES9+, ES11+, ES10 where the lab exposes it), profile download, re-download and transfer, the
carrier APIs and self-care flows that issue or move profiles, and the order and entitlement state
behind them.

- The number-side workflow (port-out, SIM replacement, OTP interception chains) is `sim-swap`.
- SMS code delivery mechanics are `sms-verification`; the downstream session and reset mechanics are
  `account-takeover`.
- Partner and wholesale carrier API authentication weaknesses are `carrier-api-misconfig`; this file
  tests the eSIM objects and provisioning decisions on those APIs, not the generic API auth class.

## RSP model: what the artifacts prove

The device has a local profile assistant (LPA) that talks to the eUICC (ES10) and to the carrier's
servers. An activation code names an SM-DP+ and a matching ID; the SM-DP+ authenticates the eUICC and
the user, binds a profile package, and the eUICC installs it. An SM-DS is a discovery service that
tells an eUICC which SM-DP+ has an event for it. The EID is 32 decimal digits; the ICCID is 19 or 20
digits with a check digit; the IMSI is 15 digits. The lab's test profiles carry identifiers from the
program's test ranges, and the ledger records them.

| Artifact | What it proves | What it does not prove |
|---|---|---|
| Lab SM-DP+ install log plus eUICC profile list | The test profile installed on the test eUICC | Anything about a real subscriber's profile |
| The same activation code accepted twice | The lab configuration lacks a single-use rule | That production shares the lab configuration |
| Carrier API returns another test tenant's profile | Object authorization is missing in that API | That the SM-DP+ is weak, or that install is possible |
| Device screenshot of the installed profile | What the app displayed to the user | Server-side state or ownership |
| Order or entitlement state | The business decision the carrier made | That the profile was installed or usable |

A test result on a lab SM-DP+ is a statement about that lab configuration. Say so in the first
paragraph of any write-up. The production inference is a separate sentence with its own evidence, and
usually the program supplies it.

## Test 0: Authorization ledger and test artifact validation

The ledger records the authorization, the test eUICCs, the test profile identifiers, the allowed
operations and the allowed endpoints, and it validates the artifacts before anything is used. It makes
no network request.

```python
#!/usr/bin/env python3
# Build and hash the eSIM test ledger; validate activation codes, EIDs and ICCIDs offline.
# Env: ENGAGEMENT_AUTH_REF, LAB_ESIM_AUTH_DOC, LAB_TEST_EIDS, LAB_TEST_ICCID_PREFIXES,
#      LAB_ESIM_HOSTS, LAB_ESIM_ALLOWED_OPS, LAB_ESIM_CODES (comma-separated issued codes),
#      LAB_ESIM_ENV (lab|carrier-test)
import hashlib, ipaddress, json, os, re, socket, sys

CODE = re.compile(r"^LPA:1\$([A-Za-z0-9.-]+)\$([A-Za-z0-9._-]+)(?:\$.*)?$")
EID = re.compile(r"^\d{32}$")
ICCID = re.compile(r"^\d{19,20}$")

def need(name):
    value = os.environ.get(name, "").strip()
    if not value:
        sys.exit("GATE FAIL: %s unset" % name)
    return value

def lab_address(host):
    try:
        ips = [ipaddress.ip_address(i[4][0].split("%")[0])
               for i in socket.getaddrinfo(host, None)]
    except OSError as exc:
        return False, "unresolved: %s" % exc
    bad = [str(ip) for ip in ips
           if not (ip.is_loopback or ip.is_private or ip.is_link_local)]
    return (not bad, "public " + ",".join(bad) if bad else "lab")

ledger = {
    "auth_ref": need("ENGAGEMENT_AUTH_REF"), "auth_doc": need("LAB_ESIM_AUTH_DOC"),
    "env": need("LAB_ESIM_ENV"), "allow_hosts": [v.strip() for v in need("LAB_ESIM_HOSTS").split(",") if v.strip()],
    "test_eids": [v.strip() for v in need("LAB_TEST_EIDS").split(",") if v.strip()],
    "test_iccid_prefixes": [v.strip() for v in need("LAB_TEST_ICCID_PREFIXES").split(",") if v.strip()],
    "allowed_ops": [v.strip() for v in need("LAB_ESIM_ALLOWED_OPS").split(",") if v.strip()],
    "codes": [], "code_hashes": [],
}
if ledger["env"] not in ("lab", "carrier-test"):
    sys.exit("GATE FAIL: LAB_ESIM_ENV must be lab or carrier-test")
for host in ledger["allow_hosts"]:
    ok, why = lab_address(host)
    if not ok:
        sys.exit("GATE FAIL: %s is not a lab address (%s)" % (host, why))
if not os.path.exists(ledger["auth_doc"]):
    sys.exit("GATE FAIL: authorization document unreadable")
ledger["authorization_sha256"] = hashlib.sha256(
    open(ledger["auth_doc"], "rb").read()).hexdigest()
for eid in ledger["test_eids"]:
    if not EID.match(eid):
        sys.exit("GATE FAIL: %r is not a 32-digit test EID" % eid)
for code in [c for c in os.environ.get("LAB_ESIM_CODES", "").split(",") if c.strip()]:
    m = CODE.match(code.strip())
    if not m:
        sys.exit("GATE FAIL: activation code does not parse as LPA:1$host$matchingid")
    ledger["codes"].append({"smdp": m.group(1), "matching_id": m.group(2)})
    ledger["code_hashes"].append(hashlib.sha256(code.strip().encode()).hexdigest()[:16])
json.dump(ledger, open("esim-ledger.json", "w", encoding="utf-8"), indent=2, sort_keys=True)
print(json.dumps({k: v for k, v in ledger.items() if k != "codes"}, indent=2, sort_keys=True))
print("ledger sha256:", hashlib.sha256(open("esim-ledger.json", "rb").read()).hexdigest())
```

Record the ledger with `record_fact` (summary: environment class, authorization reference, test EID
count; detail: allowed endpoints, profiles, operations; evidence: ledger sha256; confidence: observed).
If the ledger is rejected, the class is closed for the engagement.

## Test 1: Map the activation surface and parse the artifacts

Read-only first. The map has four parts: where the code is issued (order page, email, API), where the
eUICC is selected (EID entry, device list), where the download happens (LPA, app, QR), and where the
profile state lives (order history, profile list, transfer page). The parser below normalizes an
activation code and validates the device and profile identifiers without exposing the code.

```python
#!/usr/bin/env python3
# Parse an activation code, an EID and an ICCID offline; print facts, never the raw code.
# Usage: python3 parse_esim.py 'LPA:1$smdp.lab.test$MATCH-LAB-0001' EID ICCID
import hashlib, re, sys

CODE = re.compile(r"^LPA:(\d+)\$([A-Za-z0-9.-]+)\$([A-Za-z0-9._-]+)(?:\$(\S+))?$")
EID = re.compile(r"^\d{32}$")
ICCID = re.compile(r"^\d{19,20}$")

def luhn(digits):
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            total += n - 9 if n > 9 else n
        else:
            total += n
    return total % 10 == 0

def parse_code(code):
    m = CODE.match(code)
    if not m:
        return {"parse": "fail", "reason": "not LPA:V$SMDP$MATCHINGID"}
    return {"parse": "ok", "version": m.group(1), "smdp": m.group(2),
            "matching_id_charset": "alnum", "matching_id_len": len(m.group(3)),
            "matching_id_sha256": hashlib.sha256(m.group(3).encode()).hexdigest()[:16],
            "trailing_field": bool(m.group(4))}

def parse_ids(eid, iccid):
    return {"eid_ok": bool(EID.match(eid)), "eid_len": len(eid),
            "iccid_ok": bool(ICCID.match(iccid)), "iccid_len": len(iccid),
            "iccid_luhn": luhn(iccid) if ICCID.match(iccid) else None}

if __name__ == "__main__":
    print({"code": parse_code(sys.argv[1]), "ids": parse_ids(sys.argv[2], sys.argv[3])})
```

Read the result as attributes, not secrets: does the code carry a trailing field (a confirmation-code
requirement), how long and which charset is the matching ID, is the ICCID a well-formed test ICCID,
is the EID 32 digits and in the ledger. Write the map and these attributes with `record_fact`.

## Test 2: Carrier API object authorization with two test principals

The most common real eSIM finding is not in the radio layer but in the carrier API or self-care page
that hands out profiles and activation codes. Test it with two program-provided test principals and
two program-provided test profiles, so every object test has an A/B pair.

```bash
B="https://carrier.example.test"
A1="Authorization: Bearer $TOKEN_PRINCIPAL_A"
A2="Authorization: Bearer $TOKEN_PRINCIPAL_B"
# Read-only: each principal lists its own profiles and orders.
curl -sS -o /tmp/a_profiles.json -w "A profiles %{http_code} %{size_download}\n" \
  "$B/api/v1/esim/profiles" -H "$A1"
curl -sS -o /tmp/b_profiles.json -w "B profiles %{http_code} %{size_download}\n" \
  "$B/api/v1/esim/profiles" -H "$A2"
# The A/B object test: principal B asks for principal A's profile and order by id.
A_PROFILE_ID=$(python3 -c "import json;print(json.load(open('/tmp/a_profiles.json'))['items'][0]['id'])")
A_ORDER_ID=$(python3 -c "import json;print(json.load(open('/tmp/a_profiles.json'))['items'][0]['order_id'])")
curl -sS -o /tmp/b_read.json -w "B reads A profile %{http_code} %{size_download}\n" \
  "$B/api/v1/esim/profiles/$A_PROFILE_ID" -H "$A2"
curl -sS -o /tmp/b_order.json -w "B reads A order   %{http_code} %{size_download}\n" \
  "$B/api/v1/esim/orders/$A_ORDER_ID" -H "$A2"
python3 -m json.tool < /tmp/b_read.json 2>/dev/null | head -20
python3 -m json.tool < /tmp/b_order.json 2>/dev/null | head -20
```

Record what crossed: a profile object is a finding when it carries the other principal's ICCID, EID,
activation code, matching ID, MSISDN or QR payload, not merely when the request returns 200. A
masked last-four is not cross-tenant data. Compare with the control where B reads its own object; the
status and body difference is the evidence.

The same A/B method applies to the actions, each under its own authorization line: fetch the
activation code for an order, download the profile, transfer the profile to an EID, delete the
profile. Never test an action with an identifier that is not A's.

## Test 3: Activation code properties in the lab

An activation code has attributes that decide its risk: single use, bound to an EID, bound to a
subscriber, expiry, and whether a confirmation code is required. Measure them in the lab, one attribute
at a time, with the carrier's test SM-DP+ and the test eUICC.

| Attribute | How to measure in the lab | Finding condition |
|---|---|---|
| Single use | Ask the lab LPA to install the same code on two different test eUICCs | Second install succeeds |
| EID binding | Install a code issued for EID A on test EID B | Install succeeds |
| Subscriber binding | Fetch a code for test profile A, try it with test principal B's session | Code accepted for B |
| Expiry | Use a code issued outside the documented window | Accepted after expiry |
| Confirmation code | Install on a second device without the confirmation code | Install succeeds |
| Matching ID entropy | Issue several codes and compare matching IDs | Predictable or sequential |

```python
#!/usr/bin/env python3
# Compare issued activation codes without storing them: length, charset, prefix, reuse shape.
# Usage: python3 code_shape.py <codes.json>   (a list of issued code strings)
import hashlib, json, re, sys

codes = json.load(open(sys.argv[1], encoding="utf-8"))
rows = []
for code in codes:
    m = re.match(r"^LPA:(\d+)\$([A-Za-z0-9.-]+)\$([A-Za-z0-9._-]+)(?:\$(\S+))?$", code)
    if not m:
        rows.append({"parse": "fail", "sha": hashlib.sha256(code.encode()).hexdigest()[:12]})
        continue
    mid = m.group(3)
    rows.append({"parse": "ok", "smdp": m.group(2), "len": len(mid),
                 "alpha": sum(c.isalpha() for c in mid), "digit": sum(c.isdigit() for c in mid),
                 "sha": hashlib.sha256(code.encode()).hexdigest()[:12],
                 "trailing": bool(m.group(4))})
print(json.dumps(rows, indent=2))
if len({r.get("smdp") for r in rows}) > 1:
    print("note: codes name more than one SM-DP+; keep environments separate")
```

The replay itself is an install, so it runs only where the carrier authorized the test SM-DP+ and the
test eUICC, and only with the issuer's test codes. The observation to record is the SM-DP+ log or the
LPA result that shows the second install, not the presence of the code.

## Test 4: Transfer and re-download abuse without the old device

The transfer control is the old device's confirmation plus the identity check. Test the confirmation
first with the old test device offline, then the identity check with a paired good and bad value.

```bash
B="https://carrier.example.test"
A="Authorization: Bearer $TOKEN_PRINCIPAL_A"
A_PROFILE_ID="${A_PROFILE_ID:?run Test 2 first}"
TEST_EID_B="${TEST_EID_B:?second test EID from the ledger}"
# Transfer the test profile to the second test EID, with the old test device offline.
curl -sS -o /tmp/transfer.json -w "transfer %{http_code} %{size_download}\n" \
  -X POST "$B/api/v1/esim/transfer" -H "$A" -H 'Content-Type: application/json' \
  -d "{\"profile_id\":\"$A_PROFILE_ID\",\"target_eid\":\"$TEST_EID_B\"}"
# Re-download the profile to the second test device after the first is removed.
curl -sS -o /tmp/redownload.json -w "redownload %{http_code} %{size_download}\n" \
  -X POST "$B/api/v1/esim/profiles/$A_PROFILE_ID/download" -H "$A" \
  -H 'Content-Type: application/json' -d "{\"eid\":\"$TEST_EID_B\"}"
python3 -m json.tool < /tmp/transfer.json 2>/dev/null | head -20
python3 -m json.tool < /tmp/redownload.json 2>/dev/null | head -20
```

This is a state-changing request, so the gate applies: the profile must be a test profile, the target
EID a test EID, and the authorization must name the transfer. A 200 with an install order is not the
finding; the finding is the install on EID B without the old device's confirmation, shown by the lab's
SM-DP+ log and the profile list on the test eUICC. If the response looks like a production order, stop
that branch and write the state into a fact.

## Test 5: The identity check at the transfer step

The transfer flow asks for something to prove ownership: an email code, an account password, the last
four of the billing identifier, a date of birth, or a support-issued code. Inventory those checks and
probe the weakest with exactly two submissions, one known-correct value supplied by the test line's
owner and one value that cannot exist.

```python
#!/usr/bin/env python3
# Paired identity-check probe for the eSIM transfer endpoint on a test profile.
# Two submissions per field, abort on any accepted state change.
# Env: CHECK_URL, TOKEN, PROFILE_ID, TARGET_EID, CHECK_FIELD, CHECK_GOOD, CHECK_BAD.
import json, os, sys, urllib.error, urllib.request

URL, TOKEN = os.environ["CHECK_URL"], os.environ["TOKEN"]
body = {"profile_id": os.environ["PROFILE_ID"], "target_eid": os.environ["TARGET_EID"],
        os.environ["CHECK_FIELD"]: None}
ACCEPT = ("accepted", "transfer_started", "order_created", "pending")

def send(value):
    body[os.environ["CHECK_FIELD"]] = value
    req = urllib.request.Request(URL, json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": "Bearer " + TOKEN,
                                          "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read(4096).decode(errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode(errors="replace")

for label, value in (("wrong", os.environ["CHECK_BAD"]), ("right", os.environ["CHECK_GOOD"])):
    status, text = send(value)
    print(label, "check:", status, text[:200])
    if any(marker in text.lower() for marker in ACCEPT):
        sys.exit("STOP: the probe produced an accepted state change; do not send more")
```

A difference between the two responses is the oracle; the finding needs the transfer to be startable
with a value an attacker can obtain. A transfer that requires the owner's confirmation on the old
device is the control working. Record both responses, then stop.

## Test 6: State divergence and the environment boundary

The state machine around a profile is where the quiet bugs are: a cancelled order still downloads, an
expired code still installs, a deleted profile still appears as owned, a transfer leaves the old and
new device both active, or the entitlement is checked at issue time and never re-read at install. Test
one transition at a time on the test profile and record the order state, the profile state and the
eUICC's own list after each step.

| Transition | What to compare | Finding condition |
|---|---|---|
| Issue then cancel | Order state, then install attempt | Install succeeds after cancel |
| Issue then wait past expiry | Documented window, then install attempt | Install succeeds after expiry |
| Transfer then read old device | Old device's profile list | The old profile is still installed and active |
| Delete then re-download | Profile state, then download | Re-download succeeds after delete |

```bash
# State dump after each transition. Figures come from the carrier test API, not from the UI.
A_PROFILE_ID="${A_PROFILE_ID:?run Test 2 first}"
curl -sS "$B/api/v1/esim/profiles/$A_PROFILE_ID" -H "$A" -o /tmp/state_profile.json
curl -sS "$B/api/v1/esim/orders/$A_ORDER_ID" -H "$A" -o /tmp/state_order.json
python3 - <<'PY'
import json
p = json.load(open('/tmp/state_profile.json'))
o = json.load(open('/tmp/state_order.json'))
print({k: p.get(k) for k in ('status', 'eid', 'iccid', 'enabled')})
print({k: o.get(k) for k in ('status', 'profile_id', 'cancelled_at')})
PY
```

The environment boundary test: ask the lab whether a test activation code or test certificate is
accepted by a production SM-DP+ or production ordering endpoint. It is answered only if the program
supplies a designated control; otherwise record the boundary as untested and say so. A test code
accepted by production is a Critical finding and stops the engagement branch immediately.

## Decision tree

```
Start.
|
+- Gate check passed (auth ref, doc hash, test EIDs, test ICCIDs, allowed ops)?
|  +- No -> stop, record the missing item, report nothing. Class closed.
|  +- Yes -> continue.
|
+- Is the target the carrier's provisioning API or self-care flow?
|  +- Yes -> Test 2 object authorization with two test principals; actions under their own lines.
|  +- No -> is it the profile lifecycle (issue, download, re-download, transfer, delete)?
|     +- Yes -> Test 3 attributes, Test 4 transfer and re-download, Test 5 identity, Test 6 state.
|     +- No -> is it the app or portal only?
|        +- Yes -> map with Test 1, then test the API behind the hidden control in Test 2.
|        +- No -> record "no eSIM surface supplied" and stop.
|
+- Did an action succeed that should have been rejected?
|  +- Yes -> identify which check was missing: EID binding, subscriber, old device, state, tenant.
|  +- No -> the control worked; record the fact and stop this branch.
|
+- Did the response or log contain another principal's data?
|  +- Yes -> Test 2 evidence: A/B pair, field names, and the control response.
|  +- No -> an install or state change needs the lab's SM-DP+ log and the eUICC list.
|
+- Is the state transition consistent with the documented lifecycle?
|  +- No -> Test 6 table; one transition, one comparison.
|  +- Yes -> no finding in this branch; record the negative fact.
|
+- Chain: does profile control reach an identity consequence on a test principal?
   +- SMS code -> reset -> session: sim-swap and account-takeover own the workflow.
   +- Profile only -> service control or data exposure; stop at the profile.
```

## Validation

1. Gate check output exists, the ledger is written and hashed, and every artifact cites the
   authorization reference and ledger digest.
2. Every profile, EID, ICCID and activation code in the evidence is from the ledger, and no real
   subscriber identifier appears anywhere in the artifacts.
3. The A/B object test is real: two principals, one object owned by A, the exact request made by B,
   and the control request by B for its own object.
4. The finding names the missing check exactly: EID binding, subscriber binding, old-device
   confirmation, order state, tenant scope, or confirmation code.
5. An install claim is backed by the lab SM-DP+ log or the test eUICC's profile list, not by a device
   screenshot alone.
6. A transfer claim is backed by the install on the second test EID and the absence of the old
   device's confirmation in the flow.
7. The state claim compares the documented lifecycle with the observed order and profile states, one
   transition at a time.
8. The environment boundary is stated as tested or untested; a failed boundary stops the branch and is
   reported as a scope failure. The chain is at the level actually proven: profile control is not
   account takeover until the code reached a test account action.

## False positives

- Installing a profile you legitimately own on a second device you own is a test, not a finding. The
  claim needs an unauthorized party or an unauthorized device.
- A device that shows the profile as "installed" can be showing local UI state; the server-side profile
  state and the eUICC list are different artifacts.
- A 200 from a transfer endpoint is not a transfer. The postcondition is the profile on the second
  EID, with the old device no longer active.
- A test SM-DP+ that accepts a code twice is a lab configuration fact; production inference needs
  production evidence or the program's statement.
- A profile id returned to another tenant without any profile field is an identifier leak, not profile
  access. Count the sensitive fields.
- A masked ICCID or MSISDN is not cross-tenant data.
- An expired test code that was never expired by the lab is a lab setup issue; confirm the issuer's
  window first.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Activation code disclosure | Another test principal reads A's code from an API or order page, then installs on a test EID | High; Critical when a real subscriber's code is exposed the same way |
| Transfer without the old device | Portal transfer to a test EID with no old-device confirmation, then SMS to the moved profile | High; Critical when a test account's OTP completes a reset |
| Cross-tenant profile read | Partner token returns another tenant's ICCID, EID, MSISDN or activation code | High; bulk exposure possible |
| Cross-tenant profile write | The same token transfers or deletes another tenant's profile | Critical when it reaches another customer's line |
| Re-download to a second device | Profile installs again on an unauthorized test device | High; persistence is the differentiator |
| State divergence | Cancelled or expired order still installs | Medium to High; depends on what the order authorized |
| Reseller or wholesale API abuse | A reseller token provisions or reassigns profiles outside its allocation | High; fraud and service theft |
| Environment boundary | A test code or certificate is accepted by production, or the reverse | Critical; stop and report |
| Profile control to ATO | Test-profile SMS code intercepts a reset, then the test account session | High; the workflow half is sim-swap |

## Evidence bar

| Claim | Minimum evidence | Not sufficient |
|---|---|---|
| A profile installed on a test EID | Lab SM-DP+ log plus the test eUICC profile list | A device screenshot |
| The same code installed twice | Both install records, same code hash, two test EIDs | The code string itself |
| Another tenant's profile is readable | A/B pair, request as B, field names and values, control | A 200 with no profile fields |
| A transfer needs no old device | Transfer result plus install on EID B, old device offline | The transfer form existing |
| The identity check is weak | Paired good and bad responses with the accepted value named | One probed value |
| Order state is not enforced | Order state after cancel, then the successful install | A UI showing cancelled |
| The environment boundary failed | The designated control accepted once, with the log | Assumption from a diagram |
| The chain reaches an identity | A test account action completed with the intercepted code | "An attacker could then..." |

## Platform execution path

1. `chain-building` with `vulnclass="esim-provisioning"` before the first request: the chain
   skeleton and proof bar; `family="telecom"` lists the sibling skills that own the adjacent surfaces.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the carrier or eSIM asset
   is in scope and bounty eligible, and `action="detail"` for asset samples. It does not return policy
   text, so the carrier authorization is read from the program page and the signed document, then
   written into the ledger and a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url`; `action="register"` with
   `max_accounts=2` and `roles` for the two test principals; `action="list"` for ids; `action="reveal"`
   with `reveal=true` only when a login needs the credential; `action="email_check"` with
   `subject_contains`, `link_regex` or `otp_regex` for carrier verification mail; `action="delete"` at
   the end. It provisions web accounts only: it does not issue profiles, codes or EIDs.
4. `traffic_search` with `host`, `contains="esim"`, `contains="profile"`, `contains="activation"`,
   `contains="transfer"` or `contains="smdp"`, and `body_contains="iccid"`, `body_contains="eid"` or
   `body_contains="matching"`, `limit` at most 10, paging with `page`; `traffic_get` with the row `id`
   for the raw pair; `traffic_blob` with the `hash` when a body was truncated. These cover HTTP pairs
   only: an SM-DP+ install log or an eUICC profile list is not a traffic row.
5. `browser_session` with `action="open"`, `action="navigate"` for the self-care portal, `action=
   "checkpoint"` around logins, `action="audit_identity"` to confirm the principal, `action=
   "screenshot"` for protected evidence, and `action="har"` to import a tester's captured HAR when the
   portal flow is not proxied.
6. `recon_run` with `source="wayback"`, `source="commoncrawl"` or `source="urlscan"` and `target` for
   retired activation and transfer endpoints; `resume` continues a paged run. Retired eSIM endpoints
   are a common source of a weaker second path.
7. `js_pipeline` for the carrier app or portal bundle: the hidden transfer control, the feature flags,
   the EID formatting helpers and any client-side gate. The bundle is a claim; the API is the test.
8. `insert_assets` with one `endpoint` asset per action: `url`, `method`, and `params` shaped as
   `{location: "query"|"body"|"header", name, value, type}`; add the app or service row when the host
   is new.
9. `record_fact` once per verdict: `summary` the conclusion, `detail` the flow map and the missing
   check, `evidence` one line with status, size, sha256 and the install record, `confidence` observed
   or inferred, `facts[]` for the matrix rows. Use the negative form for controls that worked.
10. `report_finding` with `vulnclass="esim-provisioning"`, a `name` of class plus object plus endpoint
    within 96 characters, `severity`, `summary`, `evidence` (A/B pair, control, postcondition),
    `description` in deliverable prose with no tool narration, `impact` naming whose profile or data
    moved, `remediation` as concrete checks, `asset_ids`, `intent_id`, and `traffic_refs` with roles
    only for HTTP evidence with real IDs. For an install record or eUICC list, cite it in `evidence`
    and leave `traffic_refs` empty.
11. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs` when HTTP
    evidence exists, then `get_finding_traffic` and `update_finding_report` with the `evidence_version`
    actually read. Run `list_findings` or `list_task_findings` first so one root cause is not filed
    twice, `honeypot_check` before a registration loop, `update_finding_escalation` and
    `confirm_finding_escalation` when a chained hop raises the impact, and `add_task_hint` when the
    work continues in another task.

## Corpus basis

The public corpus has no direct eSIM provisioning case, so the table cites the records whose mechanism
transfers and states exactly what each establishes here.

| Id | What it establishes here |
|---|---|
| `vendor-030` | An opaque identifier used as the only enforcement becomes a bearer token. An activation code and a matching ID are that token: possession installs, and Test 3 measures whether anything else is required. |
| `synack-017` | The server decides how to verify, and a client-supplied field moves the decision. On a transfer body, `channel`, `verification_method`, `target_eid` and `expedite` are the fields that can select the weakest check; Test 5 looks for them. |
| `synack-036` | The object binder accepts fields the form never sends, and the missing field is the one that changes the credential. The transfer and activation bodies are the same shape, and Test 4 sends the raw body. |
| `synack-066` | A predictable identifier plus an older sibling endpoint that skips the ownership check composes into access. A sequential order id and a retired activation route are that sibling; Tests 2 and Test 4 use the foreign object. |
| `vendor-013` | An authorization predicate reads a stale shadow copy and is satisfiable from the default state. A cached entitlement, an order state read at issue time but not at install, or a profile flag that is never refreshed is the same divergence; Test 6 is built for it. |
| `synack-052` | The server returns a verification verdict to the client and never records it server-side, so response tampering advances the flow. The transfer confirmation and the install step are the same trust boundary; Test 5 is the paired probe. |
| `given-004` | A value is handled before the verdict, so a rejection is not proof that nothing ran. An activation attempt that returns an error may still have created an order or consumed the code; Tests 3 and 6 read the state after the error. |
| `synack-057` | A structured field treated as pre-sanitized hides a parser differential. ICCID, EID and MSISDN normalizers disagree the same way, so one path keys on the string and another on the canonical value; the ledger stores canonical values. |

## Pro tips

1. Get the test eUICC, the test profile and the two test principals in the first message. Without them
   the class is API review only, and the report must say so.
2. Read the order state before and after every action. The order is the authorization record, and a
   profile that installs from a cancelled order is a clean finding.
3. Test the API, not the app. The hidden transfer button has never stopped a request.
4. Compare the activation code's response across principals before attempting any install; disclosure
   is the easiest defect to prove and the one that needs no lab SM-DP+.
5. Keep the old test device offline for the transfer test. If the transfer still completes, the
   confirmation was never a control.
6. Measure the code's single-use property with two test EIDs, never with a real device.
7. Review the state machine as a table of transitions, not as a narrative; each row is one comparison
   and one possible finding.

## Summary

An eSIM provisioning flaw is an authorization defect in the handoff that moves a profile or its
activation code between the carrier, the server and the device. The procedure is: gate and ledger
first, parse the artifacts and map the flow, test the carrier API A/B with two principals, measure the
code's binding and reuse properties in the lab, test transfer and re-download with the old device
offline, probe the identity check with a paired value, and compare the order and profile state at each
transition. Every profile is a program-provided test profile, every EID a test EID, and no step here
installs or moves a real subscriber's profile: live provisioning needs carrier authorization. If the
engagement supplies no test environment, the class is API review only and the honest deliverable is
that boundary.
