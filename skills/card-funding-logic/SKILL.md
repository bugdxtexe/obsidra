---
name: card-funding-logic
category: vulnerabilities
aliases: ["card_funding", "funding_source_logic", "payment_logic"]
description: Funding-source switching, negative balances, refund edges, and chargeback logic in payment flows
depends_on: []
---

# Card Funding Logic

Payment systems are state machines with money attached. The bugs live in the
transitions: which funding source pays, when a balance is credited, what a
refund can exceed, and what happens after a chargeback. A wrong transition is
financial loss, not a missing header.

## When This Applies

Use this file when any of these are true:

- A checkout lets the user choose or change a funding source.
- A wallet, store credit, or rewards balance is credited or debited.
- Refunds, partial refunds, voids, or chargebacks are supported.
- A marketplace splits a payment between a buyer, a seller, and a platform.
- Buy-now-pay-later or installment flows create a schedule.
- A card-on-file or saved payment method can be added, removed, or defaulted.

## Mechanics and Parser Model

A card payment has several states:

| State | Meaning |
| --- | --- |
| Authorized | Funds reserved, not captured |
| Captured | Funds moved |
| Voided | Authorization cancelled before capture |
| Refunded | Funds returned, full or partial |
| Chargeback | Cardholder disputes; funds reversed |
| Settled | Batch closed; the window for void is gone |

Wallets add a ledger with credits and debits. The ledger must be append-only
and the balance derived, or every write must be atomic. A race between a
debit and a credit can create money even when each request is valid alone.

Funding source is a trust boundary. The client may send `payment_method_id`,
`card_id`, `wallet`, or `source`. The server must verify that the method
belongs to the caller and that the amount and currency match the intent. A
client that can switch the source after authorization can pay with someone
else's card or with a balance that was never charged.

Three common shapes:

1. **Source swap.** The order is authorized on card A, then captured on card
   B (or a wallet) without reauthorization.
2. **Negative or zero amount.** A refund, credit, or adjustment accepts a
   negative value and flips the direction of the ledger.
3. **Refund overrun.** Partial refunds sum to more than the capture, or a
   refund is issued after a chargeback.

Ledger invariants to check:

- Every debit has a matching credit and the sum is zero.
- A capture does not exceed the authorization.
- The sum of refunds does not exceed the capture.
- A chargeback reverses the capture once, not twice.
- A wallet balance is derived from entries, not overwritten.
- Currency and amount stay bound through every transition.

If the system stores a mutable `balance` field, test two concurrent writes.
If it stores entries, test the sum and the transition guards.

## Target Signals

- The checkout sends a funding source ID in the request.
- A wallet balance is displayed and changes after actions.
- Refund or credit actions accept an amount.
- The API returns transaction IDs, ledger entries, or balance snapshots.
- Error messages distinguish "insufficient funds", "card declined", and
  "invalid amount".
- The UI hides a funding option but the API accepts it.
- A test mode is available; use it for the first proof.

## Probes

Use a test account and test mode. Record the ledger before and after each
probe.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Source swap | authorize card A, capture with card B | same card | The capture does not bind the source |
| Wallet switch | pay with wallet after card auth | same wallet | The wallet is charged without auth |
| Negative amount | `amount: -100` | `amount: 100` | The sign is not validated |
| Zero amount | `amount: 0` with a credit | `amount: 1` | A zero-value transition credits |
| Refund overrun | two refunds of 60 on a 100 capture | one refund of 60 | The sum is not capped |
| Refund after chargeback | refund a disputed payment | refund a settled payment | The state machine allows double return |
| Currency mismatch | authorize USD, capture EUR | same currency | The amount is not bound to the currency |
| Card testing | many small auths on saved cards | one auth | The flow allows enumeration |

A financial probe must be reversible. Use test mode or a small amount you can
refund, and keep the number of transactions low.

Test plan:

1. Record the ledger and transaction IDs before the probe.
2. Run one transition with a benign amount.
3. Run the suspect transition with the smallest amount that shows the delta.
4. Read the ledger and the PSP dashboard.
5. Reverse the transaction if the program allows.
6. Stop at one repeatable delta; do not scale it.

## Payload Variants

Source and amount:

```json
{"order_id":"o1","payment_method_id":"card_B","amount":100,"currency":"usd"}
{"amount":-100,"currency":"usd","type":"adjustment"}
{"amount":0,"currency":"usd","type":"credit"}
{"amount":100.001,"currency":"usd"}
```

Refund sequences:

```text
capture 100 -> refund 60 -> refund 60
capture 100 -> chargeback -> refund 100
authorize 100 -> void -> capture 100
```

Currency and unit:

```json
{"amount":100,"currency":"usd"}
{"amount":100,"currency":"jpy"}
{"amount":"1.00","currency":"usd"}
{"amount":10000,"currency":"usd","exponent":2}
```

State transitions:

```text
authorize -> capture -> refund -> capture again
authorize -> void -> refund
chargeback -> refund -> credit
```

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Stripe | PaymentIntent state machine | Capture amount can differ; refunds capped |
| Adyen | Authorisation/capture/refund | Partial captures and multiple refunds |
| Braintree | Authorization and settlement | Void window depends on settlement |
| Custom wallet | Ledger + balance | The bug is usually local logic |
| Marketplace | Split transfers | Platform fee and seller balance can diverge |
| BNPL | Installment schedule | Cancellation and refund proration |

A PSP enforces some invariants; the application enforces the rest. A refund
overrun may be blocked by Stripe but allowed by a custom ledger.

## Proof Minimum

A triager accepts this class only with:

1. The exact requests in order, including transaction IDs.
2. A control sequence that follows the intended flow.
3. The ledger or balance before and after, showing the delta.
4. The financial effect: money created, a fee avoided, a payout inflated, or
   a refund duplicated.
5. The account and environment (test mode or production).
6. A reversal or a note that the funds were not retained.

A screenshot of a balance is weak. A ledger entry and a transaction ID are
strong.

## False-Positive Traps

- **Test mode.** A test-mode success is not production impact; report the
  logic, not the money.
- **The PSP blocks it.** A declined negative amount is the defense.
- **The balance is a display.** The UI may show a number that the ledger does
  not use; verify the ledger.
- **Rounding.** A one-cent difference is not a finding without a repeatable
  gain.
- **The refund is a reversal.** A refund of an uncaptured authorization is a
  void, not a double return.
- **The account is yours.** Crediting your own test account is the control.

## Impact Ceiling

This class reaches:

- Money creation through negative or zero-value transitions.
- Refund overrun or double refund.
- Payment with a funding source that was not authorized.
- Platform fee avoidance or seller payout inflation.
- Card testing and enumeration of saved methods.

It does not reach code execution. The ceiling is financial: a repeatable
gain, a loss to the platform, or unauthorized use of a stored method. State
the per-transaction and repeatable amount.

Reconciliation can hide the bug. A nightly job that corrects balances is not
a fix if the window allows a withdrawal or a purchase before the correction.
Prove the window, not just the wrong number.

## Chains

- **Negative amount -> wallet credit.** Credit the wallet, then withdraw or
  spend it.
- **Source swap -> victim card.** Charge a stored card the caller does not
  own; the proof is the transaction and the card owner.
- **Refund overrun -> cash-out.** Refund more than captured, then withdraw the
  balance.
- **Chargeback + refund -> double return.** Dispute, then refund the same
  capture.
- **Fee avoidance -> marketplace loss.** Split the payment so the platform fee
  is not charged.

## Disclosed Anchors

- CWE-840: Business Logic Errors.
- CWE-682: Incorrect Calculation.
- CWE-362: Concurrent Execution using Shared Resource with Improper
  Synchronization (race conditions in balances).
- OWASP WSTG-BUSL-01: Business logic data validation.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **PSP invariant.** The processor rejects a negative or over-refund; the
  local ledger may still be wrong.
- **Test-mode isolation.** Production keys are not available; the logic finding
  stands, the financial proof does not.
- **Limits.** Per-transaction or daily limits stop the repeat.
- **Reconciliation.** A nightly job corrects the balance; the window may still
  be exploitable.
- **Audit.** Finance alerts on unusual transactions; keep the amount small.
- **Idempotency.** A duplicate request is deduped by the PSP; the application
  ledger may still double.

## When Not to Use

- The flow has no balance, funding source, or refund.
- The PSP enforces every invariant and the app has no local ledger.
- The environment is a demo with no real money or stored methods.
- The program excludes financial testing or requires a specific test account.
- The only "payment" is a mock checkout with no state.
- The ledger is append-only and every transition is guarded by the PSP.

## Detection Engineering

- A ledger delta that does not match the capture.
- A negative or zero amount on a credit.
- A capture with a different funding source than the authorization.
- A refund sum above the capture.
- A refund after a chargeback.
- A wallet credit with no matching debit.
- A payout to a new bank account.

## Remediation

- Bind the capture to the authorization source.
- Reject negative and zero amounts where they are not allowed.
- Cap the sum of refunds at the capture.
- Block a refund after a chargeback.
- Make the ledger append-only and derive the balance.
- Require a second approver for a payout change.
- Add tests for source swap, over-refund, and chargeback.

## Tooling and Lab

```bash
# Stripe test mode
stripe trigger payment_intent.succeeded
stripe refunds create --payment-intent pi_...

# Ledger
# Query the entries and sum them
```

Use a test account and a test card. Do not move real money.

## Case Shapes

- **Source swap.** Authorize card A, capture card B; the victim pays.
- **Negative amount.** A credit of -100 flips the ledger.
- **Refund overrun.** Two refunds of 60 on a 100 capture.
- **Chargeback + refund.** The dispute and the refund both return funds.
- **Wallet.** A zero-value credit adds a balance.

## Operator Checklist

1. Record the ledger and the transaction IDs.
2. Run one benign transition.
3. Run the suspect transition with the smallest amount.
4. Read the ledger and the PSP dashboard.
5. Record the delta and the repeat.
6. Stop at one proof.

## Variant Notes

- **PSP invariant.** The processor may block the edge; the local ledger may
  still be wrong.
- **Test mode.** A test delta is a logic finding, not real money.
- **Reconciliation.** A nightly job may hide the window.
- **Currency.** A currency mismatch is a separate edge.
- **Idempotency.** A duplicate may be deduped by the PSP.
- **Limits.** A daily limit may stop the repeat.

## Evidence to Capture

- The requests in order.
- The transaction IDs.
- The ledger before and after.
- The delta.
- The environment.

## Ledger Review

- Is the ledger append-only?
- Is the balance derived from entries?
- Is there a unique transaction ID per intent?
- Is the capture bound to the authorization?
- Is the refund sum checked?
- Is the chargeback state checked?
- Is the funding source checked?

A mutable balance field is the common bug.

## Field Notes

- A negative amount is a sign bug.
- A zero amount is a credit bug.
- A source swap is a binding bug.
- A refund overrun is a sum bug.
- A chargeback refund is a state bug.

## Limits

- One delta proves the edge.
- A repeat proves the gain.
- A PSP decline is the control.
- A test mode is a logic finding.
- A real payout is critical.

## Evidence Details

- The state before and after.
- The transaction ID.
- The ledger entry.
- The PSP dashboard.
- The environment.

## Remediation Examples

```python
# Bind the capture to the authorization
if capture.payment_method != auth.payment_method:
    raise ValueError("source mismatch")
```

```python
# Cap the refund sum
if sum(refunds) + amount > capture.amount:
    raise ValueError("refund overrun")
```

## Final Checks

- The source is bound.
- The sign is checked.
- The refund sum is capped.
- The chargeback state is checked.
- The ledger is append-only.
- The delta is repeatable.
- The PSP is the control.
- The test mode is labelled.

- A source swap is a binding bug.
- A negative amount is a sign bug.
- A refund overrun is a sum bug.
- A chargeback refund is a state bug.
- A mutable balance is a ledger bug.
- A test mode is a logic finding.

- A repeat proves the gain.
- A PSP decline is the control.
- A test mode is a logic finding.
- A real payout is critical.
- A ledger delta is the proof.
- A chargeback is a state edge.
- A source swap is a binding edge.
- A ledger delta is the proof.
- A repeat proves the gain.
- A PSP decline is the control.
- A ledger delta is the proof.
- A repeat proves the gain.
- A PSP decline is the control.
