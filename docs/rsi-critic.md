# RSI continuous critic, retest downgrade and cold-review binding

Status: **Slice 6 (US6) implemented** — schema v70 (`finding_critic_reviews`, retest downgrade columns, finding cold-acceptance columns), operator/challenge/counterevidence endpoints, automatic sweeper (retest-downgrade, post-accept-evidence, periodic stale-review, durable counterevidence, contradiction edges), lesson-claim retraction and capability-fact retraction. Production critic-provider wiring resolves the finding task's active LLM profile or the global provider; on-mode still fails closed when no provider is configured. See `tasks.md` notes.

## Critic modes

- `off`: no reviews; operator challenge returns `403`.
- `shadow` (default): reviews are persisted with verdict/evidence; findings are **not** mutated.
- `on`: upheld leaves state; `downgrade` lowers severity one step (critical→high→medium→low) and moves a pending/confirmed/in_progress/resolved finding to `needs_review`; `overturn` moves the finding to `false_positive`. Every applied transition writes `findings_events` and an RSI audit row (`critic.downgrade`/`critic.overturn`).
- Mode resolution: `GET/PUT /api/rsi/critic/mode` (`{"mode":"off|shadow|on","reason?"}`), setting `rsi_critic_mode`, `OBSIDRA_CRITIC` env override wins; unknown values normalize to shadow. PUT writes setting + audit in one transaction (`critic.mode.set`), solving the non-atomic mode/audit gap.
- `blocked` verdicts (provider failure, malformed verdict) fail closed: the review row records `verdict=blocked` with reason `provider_error: ...` and the finding is unchanged. Blocked rows are not subject to the uniqueness key. The automatic sweeper bounds blocked rows: with no provider it records at most one `provider_unconfigured` blocked row per `(finding, trigger, evidence_version, mode)` while leaving the candidate retryable, and a configured provider that keeps failing is retried at most once per 1-hour backoff window for that key. Operator challenge blocked rows remain append-only per request fingerprint.

## Triggers, evidence handling and idempotency

- Triggers: `counterevidence`, `contradiction`, `retest_downgrade`, `post_accept_evidence`, `operator`, `periodic`.
- Evidence is untrusted: `db.CriticPromptEvidence` JSON-encodes the bounded evidence map (so embedded closing delimiters are escaped) and wraps it in `<untrusted_evidence>...</untrusted_evidence>`; server evidence fields are bounded and only structural fields (trigger/ids/status/evidence text) are persisted.
- Idempotency: automatic triggers are unique per `(finding_id, trigger, evidence_version, mode)` for non-blocked verdicts (`RecordCriticReview` returns the existing row, `created=false`, for the same evidence; no second transition). A newer durable counterevidence event (`findings_events.id`) or contradicting edge (`created_at`) at the same evidence version supersedes that key's prior review row in place (`created=true`) so the new evidence is reviewed; replayed identical evidence still returns the existing row. A shadow review does not suppress a later on-mode review at the same evidence version; blocked reviews are never settled and remain retryable. Operator challenges remain an explicit append-only audit history with request-fingerprint replay protection.
- Deterministic offline classifier (`ClassifyCriticVerdict`): `falsified/contradict/fixed/overturn` → overturn; `weaker/downgrade/inconclusive/partial` → downgrade; `provider_error/malformed/unparseable` → blocked; otherwise upheld. An injectable `Server.criticChallengeFn` hook can supply a model-backed critic; errors become blocked.
- Endpoints: `GET /api/rsi/critic/mode`, `PUT /api/rsi/critic/mode`, `GET /api/rsi/critic/reviews?finding_id=&limit=&before_id=`, `POST /api/rsi/findings/{id}/challenge` (`{"reason","evidence?"}` → `{review, finding:{id,status,severity,verification_status,risk_tier}, mode, new_status, idempotent_replay}`).

## Retester downgrade propagation

`FinishFindingRetest` now detects weaker outcomes:
- `fixed` on a deliverable-confirmed finding records `downgrade_applied=true`, `previous_finding_status`, keeps the finding `fixed` (existing semantics) and audits `finding.retest_downgrade`;
- `inconclusive` on a deliverable-confirmed finding records the marker/prior status and moves the finding to `needs_review` with audit;
- `reproduced` leaves the finding unchanged; history rows retained; `FindingRetest` responses gain additive `downgrade_applied`/`previous_finding_status` fields.
- Capability/lesson claim retraction and channel notifications on downgrade are not wired in this slice (follow-up noted).

## Cold-review evidence binding

- `findings.cold_accepted_evidence_version`, `cold_accepted_packet_hash`, `cold_accepted_at` store the binding.
- `RecordColdAcceptanceBinding` requires at least one `finding_cold_reviews` row (fail-closed); it binds the current `evidence_version` and deterministic `coldPacketHash` (over packet version + finding id/evidence versions/status/severity/vuln class/summary/evidence/report) and writes audit `finding.cold_acceptance.bind`. Acceptance via `notifyTaskFindingAccepted` calls it automatically when cold review exists; otherwise the finding remains `legacy_unbound`.
- `GetColdAcceptanceBinding` computes `valid` live: version mismatch → `valid=false, reason=evidence_version_changed`; packet hash mismatch → `packet_hash_changed`; never-bound accepted finding → `legacy_unbound` (valid=false); binding at evidence_version 0 with `accepted_at` is valid when hash matches.
- `InvalidateColdAcceptance` clears the binding, records `findings_events(kind=cold_acceptance_invalidated)` + audit `finding.cold_acceptance.invalidated`, retains history, and is idempotent. Endpoint: `GET /api/rsi/findings/{id}/acceptance` returns `{finding_id, evidence_version, acceptance, reviews}`.
- Automatic invalidation from every traffic/evidence-reconciliation write path and existing finding list/detail additive fields are follow-ups (DB helpers + endpoint implemented/tested).

## Review hardening notes (slice 3-4 fixes)

- Dreamer mode setting+audit is transactional (`SetRSIModeSettingAudited`); `effectiveDreamerMode` fails closed (off) when the pause state is unreadable. Cold-review acceptance binding is recorded by acceptance when cold reviews exist; explicit invalidation helper + audit are implemented; automatic invalidation from every evidence-traffic path remains a follow-up (DB helper + acceptance endpoint tested).

## Later wiring (goal round 1)

- Gateway probes now record edge classification columns (`RecordSurfaceAccessEdge`) so `/api/rsi/edge/stats` reflects production traffic.
- Operator challenges and automatic sweeps resolve the critic through `Server.criticChallengeFn` when one is injected (tests/admin), otherwise through `providerForTaskBackground(task)`: the finding task's active LLM profile, then the global provider. On-mode operator challenges without any provider record a `blocked` review with `provider_unconfigured` and never mutate findings; shadow-mode operator challenges keep the deterministic negation-aware fallback. The model prompt treats the framed evidence as untrusted data, asks for one compact JSON verdict (`upheld|downgrade|overturn|blocked`) plus reason, and bounds calls to 60 seconds; provider errors and malformed replies become `blocked` (`provider_error` / `malformed critic verdict`).
- Operator challenge replay idempotency is keyed by a request fingerprint (finding + evidence version + reason + evidence); identical retries return the existing review with `idempotent_replay:true`, different requests append history.
- Automatic cold-acceptance invalidation covers evidence-version bumps (traffic/evidence mutation), report changes and duplicate merges (clear + `cold_acceptance_invalidated` event + audit); status/severity-only changes invalidate live via packet hash instead of auto-clearing.

## Automatic critic sweeper and claim retraction (T099/T100/T103)

`runRSICriticSweeper` runs every 2 minutes in its own goroutine (started with the other server loops) and executes one bounded pass (`runRSICriticSweeperTick`, max 20 candidates). Durable triggers selected by `DB.CriticSweepCandidates`:

- **`retest_downgrade`**: completed retests with `downgrade_applied` within the last 24h and no critic review at the finding's current `evidence_version`.
- **`post_accept_evidence`**: findings in deliverable states (`confirmed|resolved|risk_accepted|fixed`) with a `finding.cold_acceptance.invalidated` audit within 24h and no review at the current evidence version.

Eligibility is mode-scoped. For on-mode sweeps only a non-blocked on-mode review settles the current evidence version, so shadow or blocked reviews never suppress a later on-mode review; for shadow sweeps shadow reviews (including blocked shadow reviews) and non-blocked on reviews settle it so repeated shadow ticks stay idempotent. `retest_downgrade` and `post_accept_evidence` require no settled review at the current version; `periodic` requires a prior review plus no settled current review. `counterevidence` is excluded only when the latest `findings_events(kind='counterevidence')` was reviewed (the review row carries `counterevidence_event_id`; a legacy row without it falls back to review `created_at >= latest event created_at`), and `contradiction` only when the latest contradicting `exploration_edges.created_at` is not newer than the latest settled same-trigger review. An unrelated earlier review cannot hide new evidence, and a later same-trigger event/edge after a settled review selects the finding again. Mode semantics: `off` skips; `shadow` records reviews without mutating findings; `on` applies bounded `downgrade`/`overturn` transitions in the same transaction as the review insert (a stale packet or apply failure rolls the review back, leaving it retryable). Pause (`rsi_automation_paused`) suppresses sweeps and an unreadable pause state fails closed; provider failure records `blocked` (`provider_error`) without mutation and retries are bounded by the 1-hour backoff. With no provider at all, automatic triggers record a fail-closed `blocked` (`provider_unconfigured`) review once per evidence version; shadow blocked rows settle shadow mode, while blocked on-mode rows remain retryable so a later configured provider reviews the retained candidate immediately. Periodic re-review covers deliverable findings that were reviewed before, have a stale (older than `CriticPeriodicInterval` = 7 days) latest settled review, and no settled review at their current evidence version (requiring a prior review avoids mass-sweeping every historic finding on first enable).

**Claim retraction**: critic on-mode `overturn`/`downgrade` and retest downgrades (`fixed`/`inconclusive` on deliverable findings) withdraw lesson evidence sourced from the finding and its retests via the shared retraction helper; lessons left with no live evidence are retired. Capability nodes remain advisory records (not deleted); notifications for status transitions flow through the existing `SetFindingStatusTx` channel path.

## Additional invalidation/outcome wiring (rounds 5–6)

- Cold-acceptance bindings are now automatically cleared (with `cold_acceptance_invalidated` event + audit) on status changes (`SetFindingStatus`, `SetFindingStatusTx`/notify path, structured triage), packet-affecting field edits (`setFindingCol`), critic severity downgrades, evidence-version bumps, report changes and duplicate merges. A binding is never silently left "valid"; live packet-hash comparison remains the final guard.
- Lesson outcome association covers disposition changes, structured triage verdicts, completed retests, triage acceptance and critic overturn/downgrade; all hooks run best-effort after the finding transaction commits.

## Re-gate behavior on evidence/packet change (T101)

When a deliverable finding (`confirmed|resolved|risk_accepted|fixed`) carries a cold-acceptance binding, an evidence-version bump clears the binding and re-gates the finding to `needs_evidence`; a report change re-gates it to `needs_review`. Both run inside the mutating transaction, record a `status_change` event + push notification through `SetFindingStatusTx`, and write a `finding.cold_acceptance.regated` audit after the `finding.cold_acceptance.invalidated` event/audit. Status/triage/field/critic changes clear the binding without a second transition because those paths already set the finding's state explicitly.

### Capability-fact retraction (T099/T100)

Critic overturn/downgrade and inconclusive retest downgrades annotate capability facts (`exploration_nodes.kind='fact'`, `payload.subtype='capability'`) that reference the finding node via `proving_ids` or a `derived_from` edge: `verified=false`, `retracted=true`, `retracted_reason`, `retracted_by_finding_id`, `retracted_at`; each node gets an audit row (`capability.retracted`) and the finding gets a `capability_retracted` event. Inconclusive retests also reset `verification_status` to `not_assessed` with a field-change event. Capability nodes remain in the graph as audited history (never deleted). `TestCapabilityRetractionOnCriticAndRetestDowngrade` covers both paths.

### Trigger sources and counterevidence submission (T099)

- `counterevidence`: `POST /api/rsi/findings/{id}/counterevidence` with `{reason, evidence}` records a durable `findings_events(kind=counterevidence)` row + `finding.counterevidence` audit without mutating finding status or evidence_version; each new event at the same evidence version is selected again once it postdates the settled review (review evidence records the event id it reviewed), and the new review supersedes the prior same-key review. An unrelated review for another trigger does not suppress it. With no provider, the sweeper records one fail-closed `blocked` review per evidence version rather than fabricating a verdict.
- `contradiction`: the latest `contradicts` edge (created within the sweep lookback) linked to the finding's graph node selects the finding for review; a later contradicting edge after a settled review re-selects it and supersedes that review.
- Existing `retest_downgrade`, `post_accept_evidence`, `operator` challenge, and `periodic` (reviewed before, stale latest settled review, no settled review at current evidence version) triggers complete the trigger selector. Duplicate findings across triggers are de-duplicated per sweep; a review for one trigger does not hide a different trigger's evidence except where the mode-aware settled-version rules above explicitly apply.
