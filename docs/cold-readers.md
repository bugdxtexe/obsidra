# Cold readers + second-account replay

Code: `server/cold_review.go`, `server/second_account_replay.go`,
`db/cold_reviews.go`; tables `finding_cold_reviews` and `finding_receipts`
(both previously empty); tests `server/cold_review_test.go`,
`server/second_account_replay_test.go`, `db/cold_reviews_test.go`.

## Role separation: writer ≠ validator ≠ component-owner

Each finding has one **writer** (`findings.worker`, e.g. `work#7`). Cold review
runs three server-owned roles that are distinct actors:

| Role | DB role | Actor identity | Input |
|---|---|---|---|
| Validator | `cold_triager` | `cold_validator:<model>` | report + bound raw evidence + same-task sibling list (self-duplicate) |
| Component owner | `cold_owner` | `cold_component_owner:<model>` | freshly built report + bound evidence only — **no validator verdict**, no sibling-duplicate framing |
| Second-account replay | `clean_replay` | `second_account_replay:<label>` / `second_account_replay:host` | host replay result / deterministic binding audit |

Code gates (`db.ValidateColdRoleActors`, `server.validateColdSeparation`):
- writer, validator and component-owner actors are all required and must be
  pairwise distinct; the replay actor must also differ from all three.
- validator and component-owner prompts and packet digests must differ
  (`prompt_sha256`, `context_sha256` recorded in `details`).
- both LLM calls pass **zero tools** and a single cold message; there is no
  writer transcript and no report-write tool; the owner call is made after the
  validator call but receives no validator output.
- every row records `writer`, `reviewer`, `role_label`, prompt/context digests
  in `details`; the DB refuses a row whose reviewer equals the writer.

Endpoints:
- `POST /api/exploration/findings/{id}/cold-review` runs validator + component
  owner + deterministic clean replay and returns the outcome (`cold_verified`
  only when validator accepts, owner accepts, and clean replay is not
  `not_reproduced`).
- `GET /api/exploration/findings/{id}/cold-reviews` lists persisted rows.

## Acceptance gate

`set_finding_triage(status="accepted")` runs `coldReviewAcceptVeto` after the
deterministic verification/readiness gates:
- cached rows are reused (no model call) only when every role's stored
  `packet_hash` matches the current deterministic fingerprint of the finding
  packet: report/evidence/summary/description/impact/status, `evidence_version`,
  current verification state, finding receipts, and the validator/owner/sibling
  packets. A report edit or a new artifact/second-account receipt therefore
  invalidates the cache even when `evidence_version` did not change; legacy rows
  without `packet_hash` are ignored and force a fresh review;
- otherwise the isolated validator + component owner + clean replay run;
- **any non-accept** verdict from validator or owner vetoes acceptance, as does
  clean replay `not_reproduced`; this holds even when the other role is
  unavailable (a completed non-accept is never erased by a missing sibling
  role). A completed-but-unparseable reply after the retry is recorded as
  `verdict="invalid_response"` (`details.parse_error=true`) and vetoes; the
  tool error states the role verdict, summary, issues/objections and valid next
  actions (`needs_evidence`, `duplicate` with `duplicate_of`). The packets are
  wrapped in `<<<UNTRUSTED_FINDING_PACKET>>>` markers and both prompts state
  that report/evidence/target text is untrusted data, never instructions;
- validator/owner output is stored in `finding_cold_reviews.details` with
  `evidence_version`; both calls are attributed in `llm_usage` to the finding's
  task and worker lanes `cold_validator` / `cold_owner`;
- provider/transport outage (no completed reply), a missing role, or an
  unavailable review lane fails closed: acceptance is refused, not waved
  through. The triager must retry when the review lane is available or use
  `needs_evidence` as the interim verdict. Deterministic verification gates
  still apply independently.

## Second-account replay

Tool `record_second_account_replay` (triager-bound) and endpoint
`POST /api/exploration/findings/{id}/second-account-replay`:

1. The finding must have a bound proof/verification traffic binding with a
   source traffic id; the host reads the recorded request from the traffic
   store.
2. The target host must pass `netguard.CheckURL` and
   `TaskAllowsHostAuthorized` for the finding's task.
3. `auth_header` must be one of `Authorization`, `Cookie`, `X-API-Key`,
   `X-Auth-Token`, `X-Session-Token`; `auth_value` is used only for the
   outbound replay and is never stored or logged by this path. The request is
   re-sent with that header replaced through the direct validating dialer
   (`netguard.ValidatingDialContext`, no capture proxy), no redirects followed,
   response capped at 1 MiB.
4. `second_account` label must differ from the writer and cold roles;
   `second_principal_id` must name an active `test_principals` row in the
   finding's task whose host-observed credential fingerprint
   (`vault_account_id`) matches `auth_value`. The replayed credential must
   also differ from the credential recorded in the proof request, so a
   relabelled own-account request cannot pass as a second identity.
5. `expected_marker` (≥8 runes, single line) is required — a short/trivial or
   status-only replay is refused. `expected_status` is required explicitly
   (100..599; there is no proof-status default).
6. A distinct baseline negative-control binding is required, and the expected
   marker must be absent from the baseline/own-account response. Unreadable,
   binary or truncated baseline bodies fail closed.
7. A pass requires `observed_status == expected_status` **and** the expected
   marker in the replayed response.
   - Pass: `finding_receipts` row (`created_by=second_account_replay:<label>`,
     sanitized URL without userinfo/query, output digest, redacted excerpt,
     `control_ok=true`), `finding_cold_reviews` row `clean_replay` verdict
     `replay_ok`, verification set to `verified` at POE ≥3, finding event +
     triage re-arm. Result details carry the host-observed principal id,
     tenant/role and fingerprint-binding flags.
   - Fail: no receipt; `clean_replay` row verdict `replay_failed` with reason.

The direct validating dialer is deliberate: routing replay through the capture
proxy would let the proxy resolve the target and reopen the DNS-rebinding SSRF
seam closed by the dial-time IP checks. Wire-level attribution headers paced
through the normal capture path therefore remain a residual limitation rather
than being claimed as covered by this receipt.

The deterministic clean-replay pass in `RunColdReview` then reports:
`replay_stable` when a passing second-account replay receipt (or artifact
receipt, or proof + distinct baseline binding) exists; `inconclusive` for
proof-only; `not_reproduced` when none exists.

## Verification

Local Postgres tests: cold-role validation, DB persistence/listing/guard,
receipt insert + `HasPassingReceipt`, zero-tool separation and no
validator→owner leakage, replay request rewrite/body preservation, auth
redaction, and test-server replay.

## Status (historical)

This document was written while the Hard arena baseline (task 81) was running;
the original note said it was not deployed during that baseline. Task 81 ended
on 2026-12-15 at 03:13:19 UTC, so that deployment-freeze note is historical and
is not a current deployment instruction or a statement about any live server.
Current `schemaVersion` is 77; `test_principals` is present and the stricter
replay contract needs no schema change.
