---
name: sms-verification
category: security
aliases: sms, virtual-number, otp
description: Receive SMS verification codes for your own test accounts on in-scope programs that allow self-registration; use the free self-hosted sms-gate.app gateway (own SIM) first; rent a paid virtual number only if the free path is unavailable or the program is gated.
---

# SMS verification (virtual numbers)

Use this only to create or verify **your own test accounts** on programs that allow self-registration, and only when the program permits virtual numbers. Many programs prohibit them or require purchased lines (for example T-Mobile requires bought postpaid/prepaid lines), so check the program policy first.

## Workflow

1. `get_balance` before spending. Top up on grizzlysms.com when low.
2. `get_services` to find the service code (e.g. `tg`, `wa`, `go`, `fb`, `ig`) and `get_countries` for the country id.
3. `get_prices` for the chosen service/country to confirm cost and availability.
4. `request_number` with the service code and country id. Keep the returned activation id.
5. Poll `get_status` with the activation id until the SMS code arrives (a few seconds to minutes), waiting 20-30s between polls. Do not poll in a tight loop.
6. After using the code, `set_status` with status 6 to complete the activation, or 8 to cancel and release the number if it was not used.

## Rules

- Own accounts only; never register as, or impersonate, another person.
- Respect the program's account rules and rate limits; a virtual number is not a way around them.
- Do not reuse a rented number for a second account or after completion.
- Record which test account was created with which number so evidence is reproducible.
- Record which free methods were tried (gateway provisioned? code received?) before any paid call.
