---
name: idempotency
category: vulnerabilities
aliases: ["replay_protection", "idempotency_key", "double_spend"]
description: Idempotency-key scope, replay, and concurrency bugs that duplicate payments or refunds
depends_on: []
---

# Idempotency

An idempotency key is a promise: the same key performs the action once. The
promise fails when the key is scoped to the wrong principal, reused across
endpoints, ignored on a retry, or checked outside the transaction that writes
the result. The impact is a double charge, a double refund, duplicate
inventory, or a double credit.

## When This Applies

Use this file when any of these are true:

- A payment, transfer, refund, or order API accepts an `Idempotency-Key`
  header or a `request_id` field.
- The client retries on timeout and the server may process both attempts.
- A wallet or ledger credits an action exactly once.
- A webhook consumer retries delivery.
- A queue consumer acknowledges after processing.
- A form submission can be double-clicked.

## Mechanics and Parser Model

A correct implementation:

1. Receives the key and a request fingerprint (method, path, body).
2. Locks the key for the principal.
3. Checks for an existing result.
4. Executes the action and stores the result in the same transaction.
5. Returns the stored result for every later request with the same key.

Failure modes:

| Failure | Result |
| --- | --- |
| Key checked before the write, not inside the transaction | Two writes on a race |
| Key scoped globally, not per user | Key reuse across accounts |
| Key scoped per endpoint but shared across bodies | Different action returns old result |
| Key stored after the response | A timeout retry creates a second action |
| Key never expires | Replay months later |
| No key required | Every retry is a new action |
| Key ignored for refunds | Double refund |

Idempotency and replay protection are adjacent. A payment token or a signed
request that can be replayed is a different bug; this file covers the key
that is supposed to dedupe an action.

Storage patterns:

- **Unique index.** A row with `(principal, key)` and a unique constraint is
  the strongest; the insert fails on the second request.
- **Check-then-write.** A read followed by a write outside a transaction has a
  race window.
- **Cache.** A Redis `SETNX` with a TTL is fast but the TTL may be shorter
  than the client retry window.
- **In-memory map.** Lost on restart and not shared across instances.
- **No store.** The endpoint relies on the client not retrying.

Fingerprint checks matter. The key should bind to the method, path, and body.
A server that returns the first result for a different body hides a second
intent and can confuse the client.

Key lifetime is a product decision, not a security one. Stripe retains keys
for 24 hours; an internal ledger may retain them forever. The bug is a key
that is documented as one-shot but silently expires inside the client's retry
window, or a key that is never released after a failure, blocking a legitimate
retry.

## Target Signals

- The API documents an `Idempotency-Key` or `request_id`.
- A retry creates a second order or a second ledger entry.
- The same key with a different body returns the first result instead of a
  conflict.
- Keys are UUIDs generated client-side.
- A refund or credit endpoint has no key parameter.
- Error text mentions `duplicate`, `already processed`, or `conflict`.

## Probes

Use a test account and a small amount. Capture transaction IDs.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Same key twice | identical request, same key | new key | The second is deduped |
| Different body same key | same key, different amount | new key | The fingerprint is not checked |
| Key reuse cross-user | user A's key with user B's token | B's new key | The key scope is global |
| Concurrent duplicate | two requests in parallel, same key | sequential | The lock is missing |
| Retry after timeout | slow request, retry before response | wait | The in-flight key is not reserved |
| Replay after settle | same key hours later | new key | The key never expires |
| Missing key | no key, two requests | one key | The endpoint is idempotent only by luck |
| Webhook replay | same event ID twice | new event | The consumer dedupes |

A race needs parallelism: send two requests at the same time and show two
ledger entries.

Test plan:

1. Send one request with a fresh key; record the transaction ID.
2. Send the identical request again; confirm the same ID.
3. Send a different body with the same key; expect a conflict.
4. Send the key from a second account; expect a rejection.
5. Send two parallel requests; count the ledger entries.
6. Replay after the documented retention window only if in scope.

## Payload Variants

Headers and bodies:

```http
POST /v1/payments HTTP/1.1
Idempotency-Key: 6f1c2a9e-...
Content-Type: application/json

{"amount":100,"currency":"usd","card":"card_A"}
```

```json
{"request_id":"6f1c2a9e-...","amount":100,"currency":"usd"}
```

Sequence variants:

```text
key K, body A -> 200
key K, body A -> 200 (same result)
key K, body B -> 409 conflict (correct) or 200 (bug)
key K, user B -> 200 (bug: global scope)
```

Parallel:

```bash
for i in 1 2; do curl ... -H "Idempotency-Key: K" & done; wait
```

## Deployment Matrix

| Stack | Key behavior | Practical difference |
| --- | --- | --- |
| Stripe | Key scoped to account, 24h | Reuse with a different body returns an error |
| Adyen | `Idempotency-Key` per request | Scope and retention vary |
| PayPal | `PayPal-Request-Id` | Per-merchant scope |
| Custom ledger | Application-defined | The bug is usually local |
| Queue consumer | Event ID | Dedupe store may be outside the transaction |
| Webhook | Event ID + signature | Replay window depends on retention |

## Proof Minimum

A triager accepts this class only with:

1. The exact requests and the key used.
2. A control with a fresh key.
3. Two transaction IDs or two ledger entries for one intent.
4. The state: two charges, two refunds, two credits, or two orders.
5. For a race, the parallel requests and the timing.
6. The environment and whether real funds moved.

A duplicate response is not enough. Show two distinct actions.

## False-Positive Traps

- **The second response is a replay of the first.** Same transaction ID is
  correct behavior.
- **The server returns a conflict.** A 409 on a different body is the
  defense.
- **The action is naturally idempotent.** A GET or a status check does not
  need a key.
- **The ledger is a view.** Two rows may be two events for one transaction;
  check the transaction ID.
- **Test mode.** A test duplicate is still a logic finding, but label it.
- **The key expired by design.** A documented retention window is not a bug;
  replay within the window is.

## Impact Ceiling

This class reaches:

- Double charge on a payment.
- Double refund or double credit.
- Duplicate order or duplicate inventory reservation.
- Double payout in a marketplace.
- Webhook replay that triggers a side effect twice.

It does not reach code execution. The ceiling is financial or inventory:
a repeatable duplicate per intent.

Severity depends on the exit. A duplicate order that can be cancelled is low;
a duplicate refund that can be withdrawn is high; a duplicate payout is
critical. Prove the second action and the way the value leaves the system.

Rate limits can hide the bug. A limit that rejects the second request is a
control, but a retry after the window may still duplicate. Test the retry, not
just the burst.

## Chains

- **Double refund -> cash-out.** Refund twice, then withdraw the balance.
- **Double credit -> wallet inflation.** Replay a credit, then spend it.
- **Duplicate order -> inventory loss.** Reserve stock twice, then cancel one.
- **Webhook replay -> entitlement.** A subscription event is applied twice;
  extend the period.
- **Race -> double payout.** Two concurrent payouts for one seller.

## Disclosed Anchors

- CWE-837: Improper Enforcement of a Single, Unique Action.
- CWE-362: Concurrent Execution using Shared Resource with Improper
  Synchronization.
- CWE-840: Business Logic Errors.
- Stripe idempotent requests documentation: key scope and retention.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Correct dedupe.** The second request returns the first result; that is the
  control.
- **Transaction lock.** The key is reserved inside the same transaction; the
  race fails.
- **Fingerprint check.** A different body returns 409.
- **Per-user scope.** A key from another user is rejected.
- **Expiry.** The key is retained for the documented window; replay later is
  out of scope.
- **PSP dedupe.** The processor rejects the duplicate before the app sees it.
- **Fingerprint match.** A different body with the same key returns a
  conflict; only the same body is deduped.
- **Key scope.** The key is namespaced per user; a cross-user reuse is
  rejected.
- **Retention.** The key expires before the client retries; the second action
  is a new intent, not a duplicate.

## When Not to Use

- The endpoint has no side effect.
- The API does not accept a key and is naturally idempotent.
- The duplicate is a read or a status check.
- The program excludes race or financial testing.
- The environment is a demo with no ledger.
- The action is a read or a status check with no side effect.
- The key is required and correctly scoped; the duplicate is rejected.
- The unique index is inside the same transaction as the write.

## Detection Engineering

- Two ledger entries for one intent.
- A key reused across users.
- A key with a different body returning the first result.
- Two parallel requests with one key.
- A retry after a timeout creating a second action.
- A webhook event processed twice.

## Remediation

- Put the key and the unique index in the same transaction.
- Scope the key to the principal and the endpoint.
- Bind the key to a request fingerprint.
- Reserve the key before the action, not after.
- Expire the key at the documented window.
- Add a race test and a cross-user test.

## Tooling and Lab

```bash
# Two parallel requests
for i in 1 2; do curl -X POST ... -H "Idempotency-Key: K" & done; wait

# Ledger
# Count the entries for the key
```

Use a test account and a small amount.

## Case Shapes

- **Double refund.** A retry refunds twice.
- **Double credit.** A replay credits the wallet twice.
- **Duplicate order.** A retry creates two orders.
- **Cross-user key.** A key from A is accepted for B.
- **Webhook.** A replay applies a subscription twice.

## Operator Checklist

1. Send one request; record the ID.
2. Repeat with the same key.
3. Send a different body with the key.
4. Send the key from a second user.
5. Send two parallel requests.
6. Record the entries.

## Variant Notes

- **Check-then-write.** A read outside the transaction races.
- **Cache.** A TTL shorter than the retry window fails.
- **In-memory.** Lost on restart.
- **Fingerprint.** A different body must conflict.
- **PSP.** The processor may dedupe.
- **Expiry.** A stale key is not a duplicate.

## Evidence to Capture

- The requests and the key.
- The transaction IDs.
- The ledger entries.
- The race timing.
- The environment.

## Key Review

- Is the key checked inside the write transaction?
- Is the key scoped to the principal?
- Is the key bound to the request body?
- Is the key reserved before the action?
- Is the key retained long enough?
- Is the unique index enforced?

## Field Notes

- A check-then-write is a race.
- A global key is a cross-user bug.
- A key without a fingerprint is a body-confusion bug.
- A key stored after the response is a retry bug.
- A key that never expires is a replay bug.

## Limits

- Two entries prove the duplicate.
- A race needs parallel requests.
- A conflict on a different body is the control.
- A PSP dedupe is a control.

## Evidence Details

- The requests and the key.
- The transaction IDs.
- The ledger entries.
- The race timing.
- The environment.

## Remediation Examples

```python
# Unique index inside the transaction
with db.transaction():
    db.insert("requests", key=key, body_hash=hash)
    do_action()
```

```python
# Scope the key
key = f"{user_id}:{endpoint}:{client_key}"
```

## Final Checks

- The key is in the transaction.
- The key is scoped.
- The body is fingerprinted.
- The key is reserved.
- The expiry is documented.
- The duplicate is rejected.
- The PSP is the control.
- The test mode is labelled.

- A check-then-write is a race.
- A global key is a cross-user bug.
- A missing fingerprint is a body-confusion bug.
- A late key is a retry bug.
- A never-expiring key is a replay bug.
- A PSP dedupe is a control.

- A duplicate entry is the proof.
- A parallel pair is the race proof.
- A conflict is the control.
- A cross-user key is the scope proof.
- A fingerprint is the body proof.
- A PSP dedupe is the control.
- A test mode is a logic finding.
- A key expiry is the retention control.
- A unique index is the DB control.
- A duplicate entry is the proof.
- A parallel pair is the race proof.
- A conflict is the control.
- A cross-user key is the scope proof.
- A fingerprint is the body proof.
- A PSP dedupe is the control.
- A duplicate entry is the proof.
- A parallel pair is the race proof.
- A conflict is the control.
- A cross-user key is the scope proof.
- A duplicate entry is the proof.
- A parallel pair is the race proof.
