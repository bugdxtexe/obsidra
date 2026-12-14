---
name: currency-conversion
category: vulnerabilities
aliases: ["exchange_rate_manipulation", "currency_rounding", "fx_logic"]
description: Currency, rounding, and unit mismatches that create value in checkout, wallets, and payouts
depends_on: []
---

# Currency Conversion Logic

Money is an integer in a minor unit plus a currency. Every conversion adds a
rate, a rounding mode, and a timestamp. Bugs appear when the three are not
bound together: a rate from yesterday, a rounding mode that favors the user,
or an amount treated as dollars in one service and cents in another.

## When This Applies

Use this file when any of these are true:

- The product supports more than one currency.
- A price is converted at checkout, refund, payout, or wallet credit.
- A crypto or FX product quotes a rate and executes later.
- Fees are calculated as a percentage and rounded.
- A payout or invoice uses a different currency than the charge.
- An API accepts `amount` and `currency` separately.

## Mechanics and Parser Model

The core representation:

```text
amount_minor = round(amount_major * 10^exponent)
```

Exponents: USD 2, JPY 0, KWD 3, BTC 8. A value of `100` means $1.00 in USD
and ¥100 in JPY. Sending the wrong exponent changes the value by 100x or
more.

Conversion has an order:

1. Source amount in source currency.
2. Rate at a timestamp.
3. Converted amount in target currency.
4. Rounding to the target minor unit.
5. Fee applied, also rounded.
6. Ledger entry.

Changing the order changes the result. A fee applied before conversion and
rounded up can be larger than the same fee after conversion.

Rounding modes: half-up, half-even, floor, ceil, truncate. A user who can
choose the mode, or a system that uses floor for debit and ceil for credit,
creates a spread on every transaction.

Rate sources: a fixed table, an API, a user-supplied quote, or a market feed.
A stale or client-supplied rate is the most common bug. A quote that is valid
for 30 seconds but accepted for 30 minutes is an arbitrage window.

Worked examples:

| Input | Conversion | Result | Bug shape |
| --- | --- | --- | --- |
| 100 JPY as USD | 100 / 100 = $1.00 | $1.00 | Unit mismatch if JPY is 0-exponent |
| $1.005 | half-up -> $1.01 | $1.01 | Rounding gain |
| $1.005 | half-even -> $1.00 | $1.00 | Rounding loss |
| €100 at 1.10 | $110 | $110 | Correct |
| €100 at stale 1.20 | $120 | $120 | Stale quote |
| $100 -> €90 -> $110 | $110 | $110 | Round-trip gain |

The worked example is the report. A tester who says "rounding is wrong"
without a table of inputs and outputs has not proved anything.

## Target Signals

- The API accepts `amount`, `currency`, `rate`, or `quote_id`.
- The UI shows a converted total and a rate.
- A wallet has balances in multiple currencies.
- A payout or refund uses a different currency.
- Error messages mention `minor unit`, `exponent`, or `rounding`.
- The exchange rate endpoint returns a timestamp or an expiry.

## Probes

Use a test account and a small amount. Record the ledger before and after.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Unit mismatch | `amount: 100` with `currency: jpy` | same amount USD | The exponent is misread |
| Decimal precision | `amount: 1.005` | `amount: 1.00` | Rounding is exploitable |
| Stale rate | hold a quote past expiry, execute | fresh quote | The expiry is not enforced |
| Client rate | send `rate: 1` with a foreign currency | server rate | The client controls the rate |
| Round trip | convert USD->EUR->USD | same currency | Rounding creates or destroys value |
| Negative amount | `amount: -100` | `amount: 100` | The sign is not validated |
| Fee order | fee before vs after conversion | same order | The fee is miscomputed |
| Currency swap | capture in a different currency | same currency | The capture is not bound |

A one-cent difference is not a finding. Repeat the probe and show a positive
delta per transaction that survives rounding.

Test plan:

1. Record the ledger and the quote ID before the probe.
2. Convert a small amount in the target currency.
3. Convert back; compare the balance.
4. Repeat with a stale quote and with a client-supplied rate.
5. Compare the fee before and after conversion.
6. Stop at one repeatable delta; do not scale it.

## Payload Variants

```json
{"amount":100,"currency":"usd"}
{"amount":100,"currency":"jpy"}
{"amount":1.005,"currency":"usd"}
{"amount":-100,"currency":"usd"}
{"amount":100,"currency":"usd","rate":1}
{"amount":100,"currency":"usd","quote_id":"expired"}
{"amount":100,"currency":"usd","exponent":8}
```

Conversion sequences:

```text
USD 100 -> EUR at 0.9 -> USD at 1.1
JPY 100 -> USD at 0.0067 -> JPY at 149
wallet credit 1.00 -> convert -> credit 1.01
```

Precision and exponent:

```text
0.1 + 0.2
1.005 rounded half-up vs half-even
100 / 3 * 3
```

## Deployment Matrix

| Stack | Representation | Practical difference |
| --- | --- | --- |
| Stripe | Integer minor units | Currency exponent is per-currency |
| PayPal | Decimal strings | Rounding at capture and refund |
| Shopify | Presentment currency | Rate locked at order creation |
| Adyen | Minor units + currency | Conversion at settlement |
| Crypto exchange | Decimal with 8+ places | Precision and fee order |
| Custom wallet | Float or integer | Float is the classic bug |

If the service uses floats anywhere in the path, test values that expose
binary rounding: `0.1`, `0.29`, `1.005`, `2.675`.

A float is not always visible. JSON numbers are parsed as doubles by many
runtimes; a field that looks like a string may be cast later. Send the same
amount as a number and as a string and compare the ledger; the difference
tells you where the cast happens.

Rounding mode is a business decision, not a bug by itself. The bug is a mode
that differs between debit and credit, or a mode the user can choose.

## Proof Minimum

A triager accepts this class only with:

1. The exact requests and the quote or rate used.
2. A control transaction at the same amount in the same currency.
3. The ledger before and after, with the delta per transaction.
4. The repeat: two or more transactions showing the same gain.
5. The environment and whether real funds moved.
6. The reversal, or a note that the funds were not retained.

A UI rounding difference is not proof. The ledger is.

## False-Positive Traps

- **Rounding is expected.** A one-cent difference may be the documented mode;
  repeat and show a gain.
- **The rate moved.** A market rate change is not a bug; use the quote ID.
- **The fee is disclosed.** A fee that the user agreed to is not a finding;
  the bug is a fee that is computed twice or avoided.
- **Test mode.** A test-mode balance is not real money.
- **Display only.** The UI rounds for display; the ledger may be exact.
- **The currency is unsupported.** An error is the defense, not a bypass.

## Impact Ceiling

This class reaches:

- Arbitrage through stale or client-supplied rates.
- Balance inflation through rounding or unit mismatch.
- Fee avoidance or double fee.
- Payout inflation when the conversion order is wrong.
- Cross-currency refund gain.

It does not reach code execution. The ceiling is financial: a repeatable
spread per transaction, multiplied by volume.

Severity depends on the repeat and the exit. A one-cent rounding difference
that cannot be withdrawn is low; a 100x unit mismatch that can be paid out is
critical. Prove the exit path (withdrawal, transfer, purchase) before
claiming the high end.

## Chains

- **Stale quote -> arbitrage.** Execute after the rate moves in your favor.
- **Unit mismatch -> 100x credit.** Send a JPY amount where USD is expected.
- **Round-trip -> wallet inflation.** Convert back and forth, keep the gain.
- **Fee order -> payout inflation.** Apply the fee before conversion, then
  withdraw.
- **Currency swap -> refund gain.** Capture in one currency, refund in
  another.

## Disclosed Anchors

- CWE-682: Incorrect Calculation.
- CWE-840: Business Logic Errors.
- CWE-704: Incorrect Type Conversion or Cast.
- OWASP WSTG-BUSL-01: Business logic data validation.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Server-side rate.** The client rate is ignored; the quote is bound to the
  order.
- **Expiry enforced.** A stale quote is rejected.
- **Integer math.** The ledger uses minor units and a fixed rounding mode.
- **Limits.** Per-transaction or daily limits stop the repeat.
- **Reconciliation.** A correction job closes the window; prove the window.
- **PSP controls.** The processor recomputes the amount and rejects the
  mismatch.
- **Rate lock.** The quote is bound to the order and cannot be swapped.
- **Minor-unit validation.** The API rejects an amount whose exponent does
  not match the currency.
- **Fee disclosure.** The fee is shown and accepted; only an undisclosed
  double fee is a finding.
- **Rounding mode.** A documented half-even mode is not a bug; a debit/credit
  asymmetry is.
- **Quote binding.** The rate is stored with the order and cannot be changed
  after checkout.

## When Not to Use

- The product is single-currency and has no conversion.
- The amount is always computed server-side from a bound quote.
- The environment is a demo with no ledger.
- The program excludes financial testing.
- The only difference is display rounding with no ledger effect.
- The rate is always fetched server-side and bound to the transaction.
- The currency is single and the exponent is fixed.
- The ledger is integer-only and the rounding mode is the same everywhere.

## Detection Engineering

- A conversion with an unusual rate or timestamp.
- A unit mismatch between currencies.
- A round-trip that gains value.
- A client-supplied rate or quote.
- A fee applied before conversion.
- A decimal with more precision than the currency.

## Remediation

- Store amounts in minor units with the currency exponent.
- Bind the rate and the timestamp to the quote.
- Use a single rounding mode for debit and credit.
- Apply the fee after conversion or document the order.
- Reject a client-supplied rate.
- Add tests for round-trip, stale quote, and unit mismatch.

## Tooling and Lab

```bash
# Stripe test mode
stripe prices create --unit-amount 100 --currency usd

# Calculate
python -c "from decimal import Decimal, ROUND_HALF_UP; print(Decimal('1.005').quantize(Decimal('0.01'), ROUND_HALF_UP))"
```

Use a test account and a small amount.

## Case Shapes

- **Unit mismatch.** 100 JPY treated as $1.00.
- **Stale quote.** A 30-second quote accepted after 30 minutes.
- **Round trip.** USD->EUR->USD gains a cent.
- **Fee order.** A fee before conversion is larger.
- **Currency swap.** Capture USD, refund EUR.

## Operator Checklist

1. Record the ledger and the quote.
2. Convert a small amount.
3. Convert back; compare.
4. Try a stale quote and a client rate.
5. Record the delta.
6. Stop at one proof.

## Variant Notes

- **Floats.** A float in the path creates binary rounding.
- **Exponent.** JPY 0, USD 2, KWD 3.
- **Locale.** A comma decimal is a parser bug.
- **Rate source.** A market feed is not a quote.
- **PSP.** The processor may recompute.
- **Limits.** A daily limit may stop the repeat.

## Evidence to Capture

- The requests and the quote ID.
- The ledger before and after.
- The delta per transaction.
- The repeat.
- The environment.

## Conversion Review

- Is the amount stored in minor units?
- Is the exponent tied to the currency?
- Is the rate bound to a quote and a timestamp?
- Is the rounding mode the same for debit and credit?
- Is the fee applied at a fixed step?
- Is the client rate ignored?

## Field Notes

- A unit mismatch is a 100x bug.
- A stale quote is an arbitrage bug.
- A round trip is a rounding bug.
- A fee order is a calculation bug.
- A currency swap is a binding bug.

## Limits

- One repeatable delta proves the edge.
- A one-cent difference needs a repeat.
- A display-only difference is not a ledger effect.
- A test mode is a logic finding.

## Evidence Details

- The amount and the currency.
- The quote and the rate.
- The ledger before and after.
- The delta.
- The repeat.

## Remediation Examples

```python
# Store minor units
amount = Decimal("1.00").quantize(Decimal("0.01"))
```

```python
# Bind the quote
if quote.expires_at < now:
    raise ValueError("quote expired")
```

## Final Checks

- The amount is minor units.
- The exponent is tied to the currency.
- The rate is bound to the quote.
- The rounding is consistent.
- The fee order is fixed.
- The delta is repeatable.
- The PSP is the control.
- The test mode is labelled.

- A unit mismatch is a 100x bug.
- A stale quote is an arbitrage bug.
- A round trip is a rounding bug.
- A fee order is a calculation bug.
- A client rate is a trust bug.
- A float is a precision bug.

- A repeat proves the spread.
- A one-cent delta needs a repeat.
- A display delta is not a ledger delta.
- A stale quote is the arbitrage edge.
- A unit mismatch is the 100x edge.
- A round trip is the rounding edge.
- A fee order is the calculation edge.
- A client rate is the trust edge.
- A float is the precision edge.
- A test mode is a logic finding.
- A repeat proves the spread.
- A one-cent delta needs a repeat.
- A display delta is not a ledger delta.
- A stale quote is the arbitrage edge.
- A unit mismatch is the 100x edge.
- A round trip is the rounding edge.
- A repeat proves the spread.
- A one-cent delta needs a repeat.
- A display delta is not a ledger delta.
- A stale quote is the arbitrage edge.
- A repeat proves the spread.
- A ledger delta is the proof.
