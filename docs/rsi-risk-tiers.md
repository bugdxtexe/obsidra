# RSI unified risk tiers (R0–R4)

Status: **Slice 6 (US6) implemented** — schema v68 (`findings.risk_tier`, `findings.cold_accepted_*`).

## Canonical definitions

| Tier | Name | Definition | Examples |
|---|---|---|---|
| **R0** | Informational / no security impact | Observation, hardening note, or informational disclosure with no demonstrated security consequence | verbose banner, missing best-practice header without exploit path |
| **R1** | Low impact | Limited, hard-to-exploit, or non-sensitive impact requiring unusual preconditions | low-sensitivity information leak, minor misconfiguration |
| **R2** | Moderate impact | Concrete security impact on a limited scope, data set, or user population, with meaningful exploitability | scoped IDOR on non-sensitive records, self-XSS requiring interaction |
| **R3** | High impact | Serious impact such as unauthorized access to sensitive data or actions for other users, privilege escalation, or significant business-logic abuse | cross-tenant read/write, account takeover, stored XSS with auth bypass |
| **R4** | Critical impact | Widespread or catastrophic compromise of the target, its tenants, or its credentials | unauthenticated RCE, mass data exfiltration, admin compromise |

The definitions live in `db/risk_tiers.go` (`RiskTiers()`) and are returned by `GET /api/rsi/risk-tiers` together with `counts` (`R0..R4`, `unclassified`) and `advisory_only: true`.

## Semantics

- **Advisory only**: risk tiers never widen scope/egress, never change authorization/guards, never prove or block a goal, and never gate capabilities or prioritization. They are classification metadata for operators and reports.
- **Explicit classification only**: findings start unclassified (`risk_tier=''`) and are reported under `unclassified`; nothing maps severity/class to a tier silently. Operators classify/clear via `POST /api/rsi/findings/{id}/risk-tier` with `{risk_tier: R0..R4|"", reason?}`. Every change writes `findings_events` (`kind=risk_tier`) and an RSI audit row (`finding.risk_tier.set`); repeating the same tier is a no-op with no duplicate event/audit.
- **Shared projection**: `DB.RiskTierProjection()` returns canonical definitions + live counts for finding/coverage/capability/prioritization views; `RiskTiers()`/`ValidRiskTier()` are the single source of truth.
- **Compatibility**: legacy findings keep `risk_tier=''` (unclassified, not silently mapped); existing findings/retest responses remain valid (new fields are additive).

## Cold-review acceptance binding (same slice)

Findings also gain `cold_accepted_evidence_version`, `cold_accepted_packet_hash`, `cold_accepted_at` (see `docs/rsi-critic.md`). Acceptance binds the current evidence version + deterministic packet hash when cold review exists; evidence/packet changes invalidate the binding (`valid=false`, `reason=evidence_version_changed|packet_hash_changed`) until re-reviewed. Accepted findings without a binding are flagged `legacy_unbound` and are never treated as valid.

## Finding response projection (T098/T102)

`GET /api/exploration/findings` (list/export) and `GET /api/exploration/findings/{id}` add advisory fields on every finding DTO: `risk_tier` (empty = unclassified), `cold_accepted_evidence_version`, `cold_accepted_packet_hash`, `cold_accepted_at`, `cold_acceptance_valid` (live validity against current packet) and `cold_acceptance_legacy_unbound`. Values come from the stored finding columns/binding read model and are additive; existing clients are unaffected. Coverage/capability/prioritization projections remain listed as follow-ups in `tasks.md`.

## Capability snapshot projection

Capability snapshots include an additive `findings_by_risk_tier` map (window findings grouped by stored tier; unstored tiers count as `unclassified`), so capability history shows the advisory distribution without changing finding/scope semantics. `GET /api/rsi/risk-tiers` returns canonical R0–R4 definitions and current counts; finding list/detail/export DTOs carry `risk_tier`. Coverage/prioritization projections and optional triage-tool `risk_tier` remain follow-ups (`tasks.md` T098).

## Triage-tool classification

`set_finding_triage` accepts an optional `risk_tier` (`R0`–`R4`). The tier is validated before any write (invalid tiers are refused with no triage change) and applied atomically with the verdict in the same transaction as the audited `findings.risk_tier.set` row: a tier persistence or audit failure rolls the triage status/event back too, so the tool never reports a saved verdict without the requested tier. Repeating the finding's current tier inside a triage verdict is a no-op (no duplicate risk-tier event/audit). It remains advisory metadata and never affects scope/egress/proof gates. Coverage/prioritization read-surface projections remain the only T098 follow-ups.

## Coverage and dashboard projections (T098 closure)

- `GET /api/tasks/{id}/coverage` (enabled coverage) attaches the shared `risk_tiers` projection as an additive field alongside existing coverage math; projection failure is logged and never fails coverage.
- `GET /api/rsi/dashboard` already returns `risk_tiers` (definitions + counts); capability snapshots carry `findings_by_risk_tier`; finding list/detail/export DTOs carry `risk_tier`; `set_finding_triage` accepts optional `risk_tier`. All are advisory-only and never affect coverage math, scope, egress, proof or prioritization gates.
