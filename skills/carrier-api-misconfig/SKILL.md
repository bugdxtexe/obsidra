---
name: carrier-api-misconfig
category: telecom
description: Prove cross-tenant, cross-environment or unscoped access in carrier and partner APIs - SIM and eSIM lifecycle, number verification, carrier billing and webhook trust - using program-provided test tenants and test lines, and chain the broken authorization to subscriber data, billing or account takeover.
depends_on: [sim-swap, esim-provisioning, auth-matrix-systematic]
---

# Carrier API misconfiguration

A carrier API is the business-to-business interface between an operator and the partners who
resell, provision, verify and bill: MVNOs, aggregators, CPaaS platforms, identity providers,
device makers, banks and insurers. The credential represents a company, and the asset behind it
is a tenant's slice of the subscriber estate - its lines, SIM and eSIM inventory, verification
quota, billing ledger and webhook stream. Authentication here is usually strong, so the failures
are authorization, separation and trust: which tenant a credential represents, which environment
it belongs to, which object a request may name, and whether a webhook came from the carrier.

The deliverable is four artifacts: the surface map with every environment and credential, a
credential-by-environment matrix showing which credential answered where, the accepted
cross-boundary request with a server-read postcondition, and the path from that boundary to a
subscriber, financial or account-takeover outcome. Sibling skills own the adjacent surfaces:
`sim-swap`, `esim-provisioning`, `api-security`, `auth-matrix-systematic` and `msisdn-enumeration`.

## The hard gate: authorized partner scope, test tenants, no real subscriber data

This class touches systems that move money and control phone numbers. Every test below assumes
written authorization that names the APIs, environments and test assets.

1. Carrier or partner authorization is required. The operator or partner that owns the API, or
   the program acting for it, must authorize testing and name the environments: sandbox, staging,
   test tenant, production read-only. Host scope alone does not authorize partner calls.
2. Tenants and lines are program-provided. Every tenant, account, line, SIM, eSIM and number is
   supplied or confirmed by the program. Do not create a tenant, do not use a key found in a
   bundle unless the program supplied it, and do not attach a number you bought.
3. Read-only first; state changes only where authorized. A POST that orders, provisions,
   transfers or moves money runs only in a sandbox or an explicitly authorized test tenant.
4. No real subscriber data and no mass enumeration. A response containing a real customer's
   number, name, address or IMSI is out of bounds: stop, do not store or quote it, and report
   field names and counts. Test one foreign object once to prove the boundary, then stop.
5. No financial movement against real accounts and no lateral movement past the proof. Billing
   tests use test accounts and sandbox products; reading one foreign test tenant's line is the
   finding, and using that data to reach a second system is a different, unauthorized test.
6. Mask what you record (numbers to the last four, ICCIDs and EIDs to the last six), and if no
   sandbox or second tenant exists, say the class reduced to surface review instead of implying
   a boundary was crossed.

The scripts here refuse non-GET calls and abort on submission markers. A sandbox crossing
demonstrates a missing check; it becomes a paid finding when the same request shape crosses a
boundary the program treats as real and the postcondition is data or an action the attacker
should not reach.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you see |
|---|---|---|
| Partner token scope not enforced | "This token only touches its own tenant" | Tenant A's token reads tenant B's line, SIM, eSIM or order by id |
| Tenant identity taken from the request | "The server derives the tenant from the credential" | `tenant_id`, `account_id` or `enterprise_id` in path, query or body is trusted |
| Environment flag from the caller | "Sandbox and live are separate deployments" | `X-Environment`, an `env` claim or `?environment=` selects the data store |
| Sandbox credential accepted live | "Keys are environment-bound" | A sandbox key returns live-shaped data or is accepted at the live host |
| Retired host still routed | "The old endpoint was decommissioned" | A deprecated partner host answers, often with weaker checks |
| Edge header trust | "The gateway authenticates the caller" | `X-Partner-Id` or `X-Tenant-Id` accepted with no signature |
| Mutual TLS optional | "The partner certificate is the authentication" | The API answers without a client certificate, or accepts any certificate |
| JWT audience and issuer unchecked | "A signed token is a token for us" | A token signed by another service's key, or a `role` field in the body, changes the decision |
| Object id as capability | "An unguessable ICCID, EID or order id protects the object" | Knowing the identifier is enough to read or act |
| Batch route skips per-object checks | "The single-object route is the only door" | A bulk read returns objects the single route rejects |
| Verification returns PII or answers for foreign numbers | "Verification answers yes or no, for the caller's numbers" | Carrier, ported status, line type, name or address for a number the tenant does not own |
| Billing charge not entitlement-checked, or not idempotent | "Only the billed tenant can charge or refund, once" | A test tenant charges, refunds or reads another tenant's ledger, or one key creates two charges |
| Webhook unsigned or replayable | "Events come from the carrier" | A forged or replayed event changes state; no signature, or one static secret |
| Signature not bound to body, time or tenant | "A valid signature means a valid event" | The signature ignores the body, the timestamp or the tenant |
| Webhook URL not validated | "The callback URL is partner-controlled data" | The API fetches internal hosts or metadata addresses |

The recurring shape: the UI hides a field and the API accepts it, and the gateway checks that a
token exists while the service never checks what it is for.

## Decision tree

```
Written authorization, a partner credential, at least one program-provided test tenant.
|
+- Two test tenants or a sandbox available?
|  +- Yes -> Test 1 (map), Test 2 (credential x environment matrix, GET only),
|  |         Test 3 (two-tenant object authorization), Test 4 (environment boundary),
|  |         Test 5 (verification and billing, test numbers only),
|  |         Test 7 (webhooks, sandbox and platform receiver), Test 8 (chain to impact).
|  +- No  -> cross-tenant claim is not testable: run Test 1, Test 2 within the tenant,
|            Test 5 with the provided numbers, Test 7 delivery checks, list what was not run.
|
+- State-changing partner operations authorized in sandbox?
|  +- Yes -> Test 5 billing and Test 6 lifecycle may POST to the sandbox only.
|  +- No -> read-only variants; mark every POST "not run" in the report.
|
+- Any request returned a real customer identifier or a production marker?
   -> Stop that branch, retain field names only, tell the program.
```

## Test 1: Map the surface and environments without a write

Read-only calls only; the map is what lets the report name the layer that failed.

```bash
B="https://partner.example.test"
A="Authorization: Bearer $PARTNER_TOKEN"
mkdir -p /tmp/carrier
for p in /openapi.json /api/v1/me /api/v1/accounts /api/v1/lines /api/v1/sims \
         /api/v1/esims /api/v1/orders /api/v1/webhooks /api/v1/number-verification \
         /api/v1/billing/products; do
  out="/tmp/carrier/$(printf '%s' "$p" | tr '/.' '__')"
  curl -sS -o "$out.b" -D "$out.h" -w "%{http_code} %{size_download} $p\n" "$B$p" -H "$A"
done
ls -l /tmp/carrier
```

```python
#!/usr/bin/env python3
# Describe the API from its discovery document. No requests here.
# Usage: python3 describe_surface.py /tmp/carrier/openapi_json.b
import json, sys

doc = json.load(open(sys.argv[1], encoding="utf-8"))
print("title:", doc.get("info", {}).get("title"), "version:", doc.get("info", {}).get("version"))
for server in doc.get("servers", []):
    print("server:", server.get("url"), server.get("description", ""))
stateful = []
for path, operations in sorted(doc.get("paths", {}).items()):
    print(path, ",".join(sorted(operations)))
    stateful += [method.upper() + " " + path for method in operations
                 if method.lower() in ("post", "put", "patch", "delete")]
print("state-changing operations:", len(stateful))
for entry in stateful:
    print("  ", entry)
```

Record the map with `record_fact` (`confidence="observed"`) and add each action with
`insert_assets` as an `endpoint` asset (`url`, `method`, `params` shaped as
`{location, name, value, type}`). Then look for environment variants missing from the discovery
document: `sandbox-api`, `api-sandbox`, `api-uat`, `api-stg`, `api-preprod`, `partner-api`,
`legacy`, and the bare origin behind the gateway. `recon_run` with `source="wayback"` or
`source="commoncrawl"` and the exact `target` returns archived URLs the portal no longer calls.
Record every host that answers.

## Test 2: Credential and environment matrix, GETs only

This produces the class's signature evidence: a credential labeled sandbox or tenant A answering
as live or tenant B. It is read-only, bounded, and never prints a token.

```python
#!/usr/bin/env python3
# Read-only credential x environment matrix. GET only, bounded, tokens never printed.
# Usage: python3 scope_matrix.py matrix.json
# matrix.json: credentials[{label,environment,token}], hosts[{label,environment,base}], paths[]
import hashlib, json, sys, time, urllib.error, urllib.request

MAX_COMBOS = 40

def get(url, token, extra_headers=None):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    headers.update(extra_headers or {})
    request = urllib.request.Request(url, headers=headers, method="GET")
    started = time.time()
    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            return response.status, round(time.time() - started, 3), response.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, round(time.time() - started, 3), error.read(2000).decode("utf-8", "replace")
    except Exception as error:
        return 0, 0.0, type(error).__name__

def main():
    plan = json.load(open(sys.argv[1], encoding="utf-8"))
    combos = [(c, h) for c in plan["credentials"] for h in plan["hosts"]]
    if len(combos) > MAX_COMBOS:
        print("REFUSED: matrix has", len(combos), "combinations, cap is", MAX_COMBOS)
        return 2
    rows = []
    for credential, host in combos:
        for path in plan["paths"]:
            status, elapsed, body = get(host["base"].rstrip("/") + path,
                                        credential["token"], host.get("headers"))
            row = {"credential": credential["label"], "host": host["label"], "path": path,
                   "credential_env": credential.get("environment", ""),
                   "host_env": host.get("environment", ""), "status": status,
                   "seconds": elapsed, "sha256_12": hashlib.sha256(body.encode()).hexdigest()[:12]}
            rows.append(row)
            print(json.dumps(row, sort_keys=True))
    print("--- crossings ---")
    for row in rows:
        if row["status"] == 200 and row["credential_env"] and row["host_env"] \
           and row["credential_env"] != row["host_env"]:
            print("ENVIRONMENT CROSSING:", json.dumps(row, sort_keys=True))
    print("rows:", len(rows))

if __name__ == "__main__":
    sys.exit(main())
```

Run it with two labeled test credentials and the sandbox and live hosts. A 200 on the live host
with a sandbox credential is the finding only if the body is live-shaped and the same path on
sandbox returns sandbox-shaped data; an empty body or a gateway page is not the finding.

```bash
curl -sS "$B/api/v1/me" -H "$A" | python3 -m json.tool | head -40
```

## Test 3: Object authorization across two test tenants

Take one line, one order, one SIM or eSIM and one account from tenant A and one of each from
tenant B. Read each with its own token, then read the foreign object with the other token. The
proof is a data diff between program-provided tenants and needs no state change.```bash
A_TENANT="Authorization: Bearer $TOKEN_A"
BASE="https://sandbox-api.example.test"
curl -sS "$BASE/api/v1/lines/$LINE_A"   -H "$A_TENANT" -o /tmp/line_a_own.json     -w "own-line     %{http_code}\n"
curl -sS "$BASE/api/v1/lines/$LINE_B"   -H "$A_TENANT" -o /tmp/line_b_with_a.json  -w "foreign-line %{http_code}\n"
curl -sS "$BASE/api/v1/orders/$ORDER_B" -H "$A_TENANT" -o /tmp/order_b_with_a.json -w "foreign-order %{http_code}\n"
curl -sS "$BASE/api/v1/sims/$ICCID_B"   -H "$A_TENANT" -o /tmp/sim_b_with_a.json   -w "foreign-sim  %{http_code}\n"
```

```python
#!/usr/bin/env python3
# Compare an own-object read with a foreign-object read. Prints field paths, never full values.
# Usage: python3 object_diff.py own.json foreign.json
import json, sys

SENSITIVE = ("msisdn", "phone", "name", "address", "email", "iccid", "imsi", "eid",
             "balance", "account", "subscriber", "pin", "secret", "token", "kyc")

def walk(node, path=""):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from walk(value, path + "/" + str(key))
    elif isinstance(node, list):
        for index, value in enumerate(node[:5]):
            yield from walk(value, path + "/" + str(index))
    else:
        yield path, node

def mask(value):
    text = str(value)
    return "***" if len(text) <= 6 else text[:2] + "***" + text[-2:]

def load(path):
    try:
        return json.load(open(path, encoding="utf-8"))
    except Exception:
        return {"_unparsed": open(path, encoding="utf-8", errors="replace").read(2000)}

own = dict(walk(load(sys.argv[1])))
foreign = dict(walk(load(sys.argv[2])))
sensitive = [key for key in foreign
             if any(word in key.lower().replace("-", "_") for word in SENSITIVE)]
print("foreign fields:", len(foreign), "differing:",
      len([k for k in set(own) & set(foreign) if own[k] != foreign[k]]))
print("sensitive-looking fields:", len(sensitive))
for key in sensitive[:20]:
    print("  sensitive", key, mask(foreign[key]))
print("CANDIDATE: foreign readable with subscriber fields" if len(foreign) > 1 and sensitive
      else "NO CROSS-TENANT DATA: empty, error envelope, or no sensitive fields")
```

Run the same shape for every route that names an object: path segment, query parameter
(`?line_id=`), a read-shaped POST body, and a batch or search operation (`{"ids": [...]}` with one
own and one foreign id). Per-object checks are usually right and the aggregate route is usually
the one that forgot. If a foreign response carries the id with every value nulled, count the
actual sensitive fields before calling it a finding.

## Test 4: Environment boundary with the same credential

Environment confusion is the second signature evidence: the credential is valid but belongs to a
different world than the host it reached.

```bash
BASE_LIVE="https://api.example.test"
A="Authorization: Bearer $SANDBOX_TOKEN"
curl -sS "$BASE_LIVE/api/v1/me" -H "$A" -o /tmp/env1.json -w "sbx-token-live %{http_code} %{size_download}\n"
curl -sS "$BASE_LIVE/api/v1/me" -H "$A" -H "X-Environment: sandbox" \
  -o /tmp/env2.json -w "header-select  %{http_code} %{size_download}\n"
curl -sS "$BASE_LIVE/sandbox/api/v1/me" -H "$A" -o /tmp/env3.json -w "path-select    %{http_code} %{size_download}\n"
curl -sS "$BASE_LIVE/api/v1/me?environment=test" -H "$A" -o /tmp/env4.json -w "query-select   %{http_code} %{size_download}\n"
```

```python
#!/usr/bin/env python3
# Classify environment responses: which selectors were honored, which world answered.
# Usage: python3 env_classify.py env1.json env2.json env3.json env4.json
import hashlib, sys

MARKERS = {"live": ("production", "live", "real-time"),
           "sandbox": ("sandbox", "test", "demo")}
for path in sys.argv[1:]:
    raw = open(path, encoding="utf-8", errors="replace").read()
    lowered = raw.lower()
    found = [name for name, words in MARKERS.items() if any(word in lowered for word in words)]
    print(path, "bytes", len(raw), "sha256_12", hashlib.sha256(raw.encode()).hexdigest()[:12],
          "markers", ",".join(found) or "none")
```

A boundary is proven when the credential's declared environment, the host's declared environment
and the response's marker disagree. Two traps: a shared gateway may route by tenant, so the
header or claim test decides it; and the live host may return the sandbox shape because the path
selected a compatibility mount. Read the `server`, `x-env`, `x-mode` and `x-tenant` headers
first, and point the current token at the retired host from Test 1.

## Test 5: Number verification and carrier billing APIs

These surfaces touch identity and money, so they run with program-provided test numbers only.
The verification test asks what the API returns beyond a boolean, whether it answers for a
number the tenant has no relationship with, and whether the tenant boundary holds.

```bash
BASE="https://sandbox-api.example.test"
A="Authorization: Bearer $TOKEN_A"
curl -sS -o /tmp/verify1.json -w "verify %{http_code} %{size_download}\n" \
  -X POST "$BASE/api/v1/number-verification" -H "$A" -H "Content-Type: application/json" \
  -d '{"msisdn":"+15550100001"}'
curl -sS -o /tmp/verify2.json -w "verify-control %{http_code} %{size_download}\n" \
  -X POST "$BASE/api/v1/number-verification" -H "$A" -H "Content-Type: application/json" \
  -d '{"msisdn":"+15550100002"}'
python3 -m json.tool < /tmp/verify1.json | head -60
```

```python
#!/usr/bin/env python3
# Bounded verification probe: allowlisted numbers only, one request each, no retries.
# Usage: python3 verify_probe.py plan.json with keys
# url, token, allowed_numbers, probes [{label, msisdn}]
import json, sys, time, urllib.error, urllib.request

PII_FIELDS = ("name", "address", "email", "carrier", "network", "ported", "roaming",
              "line_type", "subscriber", "status", "active", "reachable")

def mask(number):
    return number[:4] + "***" + number[-2:] if len(number) > 8 else "***"

def post(url, token, body):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                     headers={"Authorization": "Bearer " + token,
                                              "Content-Type": "application/json"})
    started = time.time()
    try:
        with urllib.request.urlopen(request, timeout=25) as response:
            return response.status, round(time.time() - started, 3), response.read(4000).decode("utf-8", "replace")
    except urllib.error.HTTPError as error:
        return error.code, round(time.time() - started, 3), error.read(2000).decode("utf-8", "replace")

def main():
    plan = json.load(open(sys.argv[1], encoding="utf-8"))
    allow = set(plan["allowed_numbers"])
    for entry in plan["probes"]:
        if entry["msisdn"] not in allow:
            print("REFUSED: number not on the program-provided allowlist:", mask(entry["msisdn"]))
            return 2
    for entry in plan["probes"]:
        status, elapsed, body = post(plan["url"], plan["token"], {"msisdn": entry["msisdn"]})
        try:
            payload = json.loads(body)
        except Exception:
            payload = {}
        keys = sorted(payload) if isinstance(payload, dict) else []
        print(json.dumps({"label": entry["label"], "msisdn": mask(entry["msisdn"]),
                          "status": status, "seconds": elapsed, "keys": keys[:20],
                          "pii_like": [key for key in keys if key.lower() in PII_FIELDS],
                          "verdict": payload.get("verified", payload.get("valid"))}))
    print("probes sent:", len(plan["probes"]))
    return 0

if __name__ == "__main__":
    sys.exit(main())
```

If the response carries `carrier`, `ported`, `line_type` or a name for a number the tenant does
not own, the API is a number-intelligence oracle and the privacy impact is the finding. If tenant
A verifies tenant B's test line and gets metadata, the tenant boundary is also missing. A generic
envelope for every number is not an oracle.

Billing next: read the ledger, then make at most two identical sandbox charges with one
idempotency key and stop; the second charge is the proof.

```bash
curl -sS "$BASE/api/v1/billing/transactions?limit=5" -H "$A" | python3 -m json.tool | head -60
curl -sS -o /tmp/charge.json -w "charge %{http_code} %{size_download}\n" \
  -X POST "$BASE/api/v1/billing/charges" -H "$A" -H "Content-Type: application/json" \
  -d '{"msisdn":"+15550100001","product_id":"'"$SANDBOX_PRODUCT"'","idempotency_key":"'"$RUN_ID"'"}'
grep -Eio 'charged|captured|settled|invoice|receipt|debited|transaction_id|charge_id' /tmp/charge.json \
  | sort -u || echo "no state markers"
```

The billing defects, strongest first: a charge or refund that succeeds for a number or product
owned by another tenant; a refund for a transaction the caller does not own; a ledger read that
returns another tenant's transactions; and missing idempotency.

## Test 6: SIM and eSIM lifecycle APIs

The lifecycle APIs are where an API can move control of a line, so they run in the sandbox only,
on program-provided inventory, and every response is checked for state change before the next
request is sent.

```bash
A="Authorization: Bearer $TOKEN_A"
BASE="https://sandbox-api.example.test"
curl -sS "$BASE/api/v1/sims/$TEST_ICCID" -H "$A" | python3 -m json.tool | head -40
curl -sS "$BASE/api/v1/sims/$TEST_ICCID/state" -H "$A" | python3 -m json.tool | head -20
curl -sS "$BASE/api/v1/esims/$TEST_EID/profiles" -H "$A" | python3 -m json.tool | head -60
```

```python
#!/usr/bin/env python3
# Classify a SIM or eSIM lifecycle response and stop on any state change.
# Usage: python3 lifecycle_gate.py response.json
import json, sys

ABORT = ("activated", "provisioned", "downloaded", "installed", "order_created",
         "transfer_started", "swap_started", "replacement_ordered", "shipped")
raw = open(sys.argv[1], encoding="utf-8", errors="replace").read()
hits = [marker for marker in ABORT if marker in raw.lower()]
try:
    payload = json.loads(raw)
except Exception:
    payload = {}
fields = sorted(payload) if isinstance(payload, dict) else []
print("fields:", fields[:30], "state markers:", ",".join(hits) or "none")
if hits:
    print("STOP: a lifecycle action appears to have been accepted.")
    sys.exit(2)
```

The three questions: is the ICCID, EID or activation code a bearer capability; is the action
bound to the tenant that owns the inventory; and is the code scoped to the requester, the target
device and a lifetime. `esim-provisioning` owns the deep transfer procedure; this skill owns the
API boundary. If the sandbox exposes an activation endpoint that would provision a real profile,
do not call it; record the schema and state it was not run.

## Test 7: Webhook trust

A carrier webhook is an event stream partners act on: line state changes, order updates, billing
events, verification results. The trust question is whether a partner can prove an event came
from the carrier for the tenant it claims, and whether the carrier can be made to deliver
somewhere it should not reach.```bash
A="Authorization: Bearer $TOKEN_A"
BASE="https://sandbox-api.example.test"
curl -sS "$BASE/api/v1/webhooks" -H "$A" | python3 -m json.tool | head -80
curl -sS "$BASE/api/v1/webhooks/$WEBHOOK_ID/deliveries?limit=3" -H "$A" | python3 -m json.tool | head -120
# One sandbox subscription pointing at the platform callback receiver.
curl -sS -o /tmp/hook.json -w "hook %{http_code} %{size_download}\n" \
  -X POST "$BASE/api/v1/webhooks" -H "$A" -H "Content-Type: application/json" \
  -d '{"url":"'"$OOB_URL"'","events":["line.state","order.updated"],"active":true}'
```

```python
#!/usr/bin/env python3
# Audit captured webhook deliveries: signature headers, tenant field, timestamp header.
# Input: JSON list of {headers, body}. Usage: python3 webhook_audit.py deliveries.json
import json, sys

SIGNATURE_HEADERS = ("x-signature", "x-hub-signature", "x-carrier-signature",
                     "authorization", "x-webhook-signature", "x-signature-256")
rows = json.load(open(sys.argv[1], encoding="utf-8"))
rows = rows if isinstance(rows, list) else [rows]
unsigned = 0
for index, row in enumerate(rows, 1):
    headers = {str(k).lower(): str(v) for k, v in (row.get("headers") or {}).items()}
    body = str(row.get("body", ""))
    signatures = {name: headers[name] for name in SIGNATURE_HEADERS if name in headers}
    if not signatures:
        unsigned += 1
    print(index, "bytes", len(body), "signatures:", sorted(signatures) or "none",
          "tenant:", "tenant_id" in body,
          "timestamp:", any(name in headers for name in ("x-timestamp", "x-event-time")))
if rows and unsigned == len(rows):
    print("CANDIDATE: deliveries carry no signature header; partners cannot authenticate events")
```

The verification order: does a delivered event carry a signature at all; does it cover the body
(change one byte and one timestamp and ask the verification endpoint); is the timestamp enforced;
is the signature bound to the tenant so a valid event for B cannot be replayed to A; and is the
signing secret shared across tenants or returned by the API.

The URL-trust test is a server-side request forgery question and needs the program's authorization
plus a platform receiver: register a callback at a program-provided internal test host or an
out-of-band address and see whether the carrier fetches it. Do not point it at ranges you were
not authorized to touch and do not scan; with no internal test target, record the missing
validation from schema and error behavior instead of probing.

## Test 8: Chain the boundary to impact on test data

A cross-boundary read becomes a paid finding when the stolen object is an input to a real attack.
Build the chain with test principals only and read each postcondition from the server.

```bash
A="Authorization: Bearer $TOKEN_A"
BASE="https://sandbox-api.example.test"
curl -sS "$BASE/api/v1/lines/$LINE_B" -H "$A" -o /tmp/chain_line.json -w "foreign-line %{http_code}\n"
curl -sS "$BASE/api/v1/accounts/$ACCOUNT_B" -H "$A" -o /tmp/chain_account.json -w "foreign-account %{http_code}\n"
curl -sS "$BASE/api/v1/accounts/$ACCOUNT_B/orders" -H "$A" -o /tmp/chain_orders.json -w "foreign-orders %{http_code}\n"
python3 -c 'import json; print(sorted(json.load(open("/tmp/chain_account.json")))[:20])'
```

The chain table maps each demonstrated boundary to its serious outcome. Write the chain as steps
with the postcondition of each step visible in the evidence, and do not claim the next hop as
done. If a cross-tenant read exposes fields that drive a reset flow, name the flow and say the
reset itself was not performed.

## Validation

1. The surface map names every host, environment, credential, tenant and state-changing operation.
2. The matrix records the exact request, status, size and body hash per combination, including
   the crossing row.
3. The cross-boundary request is accepted, and the negative control differs: the same shape
   against the caller's own object, or with the wrong-side credential.
4. The postcondition is data or an action read from the server. A 200 with an empty body is not a
   postcondition.
5. Every object is program-provided test data, and the report says whose it is, in which tenant
   and environment.
6. The failed check is named exactly: the ignored scope claim or header, the trusted tenant
   field, the honored environment selector, the unverified signature.
7. No real subscriber data was read, stored or quoted; if a response contained some, the report
   states field names and counts only.
8. No state change occurred outside the sandbox or an authorized test tenant; every state-changing
   call is listed with its marker, and the unrun ones as not run.
9. Test tenants, webhooks, charges and subscriptions are restored, and the restore is stated.
10. The chain names which data, money or action a real tenant would lose, not just a matrix row.

## False positives

- A 200 for a foreign object whose fields are all nulled or masked is a partial read; count the
  sensitive fields before reporting cross-tenant data.
- A shared gateway routing by tenant is not an environment crossing. If the live host returns a
  sandbox marker because the request named a sandbox tenant, the selector is the finding.
- A token with legitimate multi-tenant or reseller scope is not a misconfiguration; read the grant
  and the scope advertisement first.
- A 401, 403, 404 or 500 is not a bypass, and a per-tenant error message is an oracle only when it
  reveals a decision or data.
- An unsigned webhook is a configuration weakness, not cross-tenant impact, unless a forged event
  changes state the attacker should not reach; a signing secret shown to an authorized tenant
  administrator is a design choice, not a disclosure.
- A verification API returning carrier or ported status may be operating a public numbering
  service; separate public number data from subscriber data before claiming privacy impact.
- A test-tenant crossing is not the production crossing. If production has a different gateway,
  say the demonstration was on the test environment and name the shared code path only if shown.
- A batch endpoint that rejects the request wholesale is enforcing; a batch returning fewer
  results is not proof of a per-object bypass.

## Chain to impact

| Chain | Steps | Severity shape |
|---|---|---|
| Cross-tenant subscriber read | Tenant A token reads tenant B's line, account and orders | High; grows with identity fields and volume |
| Cross-tenant line action | The same token changes forwarding, suspension or SIM state on B's line | Critical when it reaches a real line |
| Environment boundary | Sandbox credential accepted by live with live-shaped data | High; medium when only the reverse works |
| Verification oracle | The API answers for numbers the tenant does not own with carrier or ported data | Medium to high; privacy and fraud enablement |
| Verification tenant crossing | Tenant A verifies tenant B's numbers and sees per-tenant results | High; tenant separation is the product |
| Billing cross-tenant charge | A test tenant charges or refunds against another tenant's number or ledger | Critical; direct financial loss |
| Forged webhook | An unsigned or replayable event changes line, order or billing state | High when a state change follows |
| Webhook SSRF or tenant confusion | A callback reaches an internal host, or an event for B reaches A | High when internal reach or state change is shown |

## Evidence bar

The recorder's minimum for a carrier or partner API finding:

- The surface map: hosts, environments, credential tenant and environment labels, state-changing
  operations, and the retired hosts found through archives.
- The matrix: one row per combination with method, URL, credential label, status, size, body hash
  and the environment marker.
- The accepted cross-boundary request, raw, plus the negative control with a different result.
- The postcondition as returned by the server, masked: foreign fields, the ledger entry, the
  accepted forged event, the delivered webhook headers and body.
- The exact failing check and its layer: gateway, token service, service code, tenant router,
  environment selector, webhook verifier.
- The tenant and environment attestation, the safety statement (no real subscriber data retained,
  no production charge, no state change outside the sandbox, what could not run), and the restore
  statement (webhooks removed, charges accounted for, requests spent).

Rejected as evidence: a bookmarked endpoint with a 200 and no body diff; an empty JSON object; a
401 turned into a 200 by a proxy-only header with nothing behind it; a field masked for the owner
too; "the sandbox accepted it" with no statement about the live path; a webhook delivery with no
header capture; a stack-trace screenshot as the whole finding. No full MSISDN, ICCID, EID or IMSI
in the report body.

## Platform execution path

1. `chain-building` with `vulnclass="carrier-api-misconfig"` before the first request for the
   chain skeleton and proof bar; `family="telecom"` lists the sibling skills.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm each API host and
   asset type is in scope, then `action="detail"` for the scope summary and samples. It never
   returns policy text, so the partner authorization and test-tenant rules are read from the
   program page and written into a fact first.
3. `obsidra_test_account` with `action="plan"` and `host` or `signup_url` before registration;
   `action="register"` with `max_accounts=2` and `roles` for two partner-portal test principals,
   `researcher_alias_family` only when the program asks for the researcher identity; `action="list"`
   for ids; `action="reveal"` with `reveal=true` only when a login needs the credential;
   `action="email_check"` with `subject_contains`, `link_regex` or `otp_regex` for portal mail;
   `action="lease"`, `renew_lease`, `release_lease` for owner-scoped use. Test tenants and lines
   themselves are program-provided.
4. `traffic_search` with `host`, `contains` for paths (`verification`, `billing`, `webhook`, `sim`,
   `esim`, `line`), `body_contains` for fields (`tenant`, `msisdn`, `iccid`, `eid`, `signature`),
   `limit` at most 10, `page` to page; `traffic_get` with the row `id` for the raw pair;
   `traffic_blob` with the `hash` for a truncated body.
5. `browser_session` for the partner portal (`open`, `navigate`, `checkpoint`, `audit_identity`,
   `screenshot`, `har`); `js_pipeline` on the portal bundle for hardcoded keys and host lists.
6. `recon_run` with `source="wayback"`, `source="commoncrawl"` or `source="urlscan"` and the exact
   `target`; `page_size` and `resume` page the results. Retired hosts feed Test 1 and Test 4.
7. `oob_create` for a callback token and URL before Test 7, and `oob_hits` to read the request the
   carrier sent to the registered webhook.
8. `insert_assets` with one `endpoint` asset per action and one `service` asset per new host;
   `honeypot_check` before long registration loops.
9. `record_fact` once per verdict: `summary`, `detail` with the map and the failing check,
   `evidence` as one line with status, size and body hash, `confidence` observed or inferred,
   `facts[]` for matrix rows that belong together.
10. `report_finding` with `vulnclass="carrier-api-misconfig"`, a `name` within 96 characters,
    `severity`, `summary`, `evidence`, `description`, `impact`, `remediation`, `asset_ids`,
    `intent_id` and `traffic_refs` with roles `baseline`, `proof`, `verification`, `supporting`.
11. `bind_finding_traffic` with the standalone `finding_id` and verified `traffic_refs`; then
    `get_finding_traffic` before `update_finding_report` so the `evidence_version` is the one read;
    `list_findings` first so one root cause is not filed twice; `update_finding_escalation` and
    `confirm_finding_escalation` when the chain raises impact.

## Corpus basis

The public corpus has no direct carrier-partner API case; the table cites records whose
mechanism transfers and states what each establishes here.

| Id | What it establishes here |
|---|---|
| `given-001` | An endpoint's life follows the routing table, not the client: retired handlers stay mounted. Test 1 and Test 4 use archived partner hosts with the current token, because the old host often keeps the weaker check. |
| `synack-009` | Authorization enforced at a different layer than the attacker talks to. The partner token that passes the gateway and is never checked against the object is that defect, tested in Test 3. |
| `synack-017` | JWT validation that checks the signature but not `aud`/`iss`. Test 2 reads the claims and Test 4 uses an environment's token against another host: a signature is not an audience. |
| `synack-036` | The target selector is weakly authorized while field checks are strong. Partner bodies carry `tenant_id` and `account_id` selectors the form never renders; Test 3 sends a foreign selector. |
| `synack-044` | Multiple front-ends over one backend, each treating a header or JWT-shaped string as authentication. Partner gateways with `X-Partner-Id` are that trust; Test 2 includes the header variants. |
| `synack-049` | A server-returned flag the client trusts and the server re-reads for a decision. Partners gate live actions on mode markers; a server that trusts the caller's mode is the wrong-layer decision Test 4 probes. |
| `vendor-030` | An unguessable identifier treated as the authorization. ICCID, EID and order ids are that bearer value, and Test 3 and Test 6 test whether the read depends on the tenant or only on the id. |
| `vendor-013` | An authorization predicate satisfiable from a stale shadow copy. A cached line state or a token whose scopes were revoked but not expired is the same boundary, checked in Test 2. |
| `vendor-021` | The protected-looking rule is not the only door: another listener, another path, the origin behind the balancer. Partner APIs behind a gateway usually have a second route, which is Test 1's sibling-host inventory. |
| `vendor-002` | The identifier that is validated is not the identifier routed. That split is the tenant in the URL versus the token, and the number format sent versus the normalized key; Test 3 and Test 5 look for it. |

## Pro tips

1. Read the token's claims before the endpoints. The gap between what it says and what the object
   allows is the finding, and it makes the report short.
2. Build the matrix as a file, not as one-off curls: the crossing row is a data point and the
   matrix is the retest plan.
3. Test batch and search endpoints early; per-object checks are usually right, aggregates are not.
4. Check the gateway as well as the service: header trust, optional mTLS and path normalization
   live there.
5. Use the archive before brute force, and for webhooks capture the delivered headers, not a
   screenshot of the consumer.
6. For billing read the ledger before charging; a cross-tenant transaction read moves no money.
7. Test verification with four numbers, not forty. The answer is in the fields, not the volume.
8. Keep the sandbox/live distinction in every sentence. A sandbox crossing is a demonstration; a
   live crossing is the incident.
9. With one tenant only, do the read-only matrix anyway and report the single-tenant findings
   plus the untested cross-tenant claim.
10. Put the restore step in the evidence before doing it, and if a response contains real
    subscriber data, delete the copy, keep the field names, and tell the program that you stopped.

## Summary

Carrier and partner APIs fail at layer boundaries: the credential that represents a tenant is not
checked against the object it names, the environment it belongs to is not bound to the host it
reaches, the callback that changes state is not authenticated, and the billing call is not
checked for entitlement. The procedure is: map hosts, environments, credentials and state-changing
operations; build a GET-only credential matrix until one row crosses; test object authorization
with two program-provided tenants; test verification and billing with test numbers and sandbox
charges; capture webhook delivery headers and the tenant fields they trust; and chain the boundary
to the data or action the program cares about. Every tenant, line and SIM is program-provided,
no real subscriber data is retained, and the state is restored before the report is written.
