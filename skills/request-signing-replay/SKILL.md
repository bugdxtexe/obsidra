---
name: request-signing-replay
category: methodology
description: Test APIs that sign requests (HMAC, AWS SigV4, nonce/timestamp, mTLS) for canonicalization gaps, replay, and tampering
depends_on: []
---

# Request Signing and Replay

Signed APIs are common in financial, cloud, partner, and machine-to-machine surfaces. The signature is supposed to bind every security-relevant part of the request to a secret. Bugs appear when the server canonicalizes a different set of fields than it executes: a signature over the path but not the query, a timestamp that is checked but not bound, a nonce stored per process instead of per key, or a body hash computed over the wrong bytes.

This is a black-box skill: you need one valid signed request, the ability to replay it, and authorization to test. When the signing code itself must be recovered from a bundle or a binary, **client-protocol-reversing** owns that reversing loop; this skill owns the black-box tests.

## When to Use

- The API returns `401`/`403` with `SignatureDoesNotMatch`, `InvalidSignature`, `RequestExpired`, or `Nonce already used`.
- Headers include `Authorization`, `X-Signature`, `X-HMAC`, `X-Timestamp`, `X-Nonce`, `X-Request-Id`, or `X-Amz-*`.
- An SDK or browser bundle computes a signature before sending.
- AWS SigV4, OAuth 1.0a, HMAC-signed webhooks, partner APIs, or mTLS-authenticated endpoints.

## Identify the Scheme

Capture one valid request and the client code that signed it (JS/SDK/docs). Record:

- algorithm and secret location (never print the secret),
- canonical string: method, path, query, headers, body hash,
- timestamp/nonce headers and window,
- signed headers (which ones are actually covered),
- body encoding (JSON canonicalization, form order, multipart),
- transport (TLS, mTLS, client certificate).

If the client is a browser bundle, search for `hmac`, `sha256`, `canonical`, `sign`, `nonce`, `timestamp`, `CryptoJS`, `aws4`, and the header names.

## Replay Baseline

1. Send the exact captured request unchanged through Bash `curl` through the recording proxy. It should succeed.
2. Send it again immediately. If it succeeds, there is no nonce/replay defense; record the effect.
3. Wait past the timestamp window and replay. If it still succeeds, the window is not enforced.
4. Replay from a different source IP/user agent only if the program allows it; do not evade controls.

A replay that only reads data is lower impact than one that mutates state. Do not replay a destructive action on production.

## Tampering Matrix

Change one field at a time, keep the original signature, and observe:

| Change | What it tests |
| --- | --- |
| Path (`/v1/a` → `/v1/b`) | Is the path in the canonical string? |
| Query value/order/duplicate key | Is the full query canonicalized? |
| JSON body value/key order/whitespace | Is the body hash over parsed or raw bytes? |
| Form field order/encoding | Is the form canonicalized? |
| Header value (`Host`, `Content-Type`, `X-Forwarded-*`) | Which headers are signed? |
| Method (`POST` → `PUT`) | Is the method bound? |
| Empty body / trailing `&` / extra `=` | Parser differential in canonicalization |
| Unicode/percent-encoding/case | Normalization mismatch between signer and verifier |

A tampered request that is accepted **and changes behavior** is the finding. A `SignatureDoesNotMatch` is the negative control.

## Canonicalization Differentials

Look for places where the verifier parses differently from the executor:

- Query string parsed into a map (duplicate keys collapse) but executed with the raw string.
- JSON parsed and re-serialized for the hash, while the executor uses the raw body.
- Path normalized (`..`, `%2f`, trailing slash) after signature verification.
- Header names case-insensitive for signing but duplicated in the request.
- `Content-Type` charset/parameters not included in the signed headers.
- Empty body treated as `""` for signing but as `{}` by the handler.

Prove the differential with two requests: one valid signature over the canonical form, one tampered request that reaches a different handler/action.

## Timestamp and Nonce

- **Old timestamp**: sign with a timestamp outside the window; if accepted, the window is not enforced.
- **Future timestamp**: sign with a far-future value; if accepted, clock skew is unbounded.
- **Nonce reuse**: replay the same nonce with a different body; if accepted, the nonce is not bound to the request.
- **Nonce scope**: use a nonce from user A with user B's key; if accepted, the nonce store is not scoped per principal.
- **Idempotency key**: repeat the same idempotency key with a different payload; the first-write-wins behavior may hide a mismatch.

## mTLS

If the endpoint requires a client certificate, you cannot test it without the program providing one. Record `not_testable` and do not claim a bypass. If the program provides a test certificate, test whether the backend trusts a certificate for a different environment/tenant, and whether the certificate identity is bound to the request principal.

## Proof

A valid finding has:

1. The original signed request (secret redacted).
2. The tampered request with the original signature.
3. A response that shows the tampered field was executed (different data/state), not just a `200`.
4. A negative control: the same tampered request with a freshly computed valid signature is rejected or behaves differently.

Do not report "signature header present" or "timestamp accepted" without a behavioral difference.

## Safety

- Use a test account and non-destructive reads first.
- Do not replay payment/transfer/delete actions on production.
- Respect rate limits; signature testing is low-volume by nature.
- Never print or exfiltrate the signing secret; redact it in evidence.

## Output

```json
{
  "scheme": "HMAC-SHA256 over method+path+body",
  "signed_fields": ["method", "path", "body"],
  "unsigned_fields": ["query", "Host", "Content-Type"],
  "test": "changed query ?limit=1 to ?limit=1000 with original signature",
  "result": "200, returned 1000 rows; signature not bound to query",
  "negative_control": "fresh signature over tampered query returns 403",
  "impact": "pagination/authorization bypass on a signed endpoint",
  "disposition": "confirmed"
}
```

## Exit Criteria

- Scheme and canonical fields are documented.
- Exact replay, delayed replay, and nonce reuse are tested or marked not applicable.
- At least one tampering dimension is tested with a behavioral read.
- Negative control is recorded.
- mTLS is marked `not_testable` unless a test certificate is provided.
- No destructive action was replayed.
