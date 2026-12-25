# Evidence-gated working-control memory + stale-hint TTL

Code: `db/working_controls.go`, `agent/tools_controls.go`, `db/hint_gc.go`,
`server/memory_gc.go`; feature introduced in schema v59, current
`schemaVersion` is 77; tests `db/working_controls_test.go`,
`agent/tools_controls_test.go`.

## What is stored

`working_controls` holds cross-run target recipes, never opinions:

- **run / evidence pointers**: `run_task_id`, `finding_id`, `evidence_ref`
  (working row) and a distinct `control_ref` (negative/control row). Pointers
  use `activity:<id>`, `finding:<id>`, `node:<id>`, `receipt:<id>` or
  `exchange:<traffic id>`. The capture tool refuses unless both pointers
  resolve to recorded rows (`VerifyWorkingControlRef` for DB rows; the traffic
  verifier for `exchange:` refs).
- **control recipe** (`recipe` JSONB): `action`, `method`, `path_prefix`,
  `required_fields`, `expected_status`, `response_marker`,
  `contradict_status_codes`, `contradict_marker`. Intended to carry only field
  names, markers and statuses — not tokens, cookies, passwords or flag values.
  The `line` is one atomic statement ≤320 chars. Admission uses a heuristic
  secret screen, whose actual scope is described in the next section.
- **last-confirmed expiry**: `last_confirmed_at`, `expires_at`,
  `confirmations`. TTL is code-owned: 24h default; re-capturing the same
  `(host, name)` or `ConfirmWorkingControl` refreshes `last_confirmed_at` and
  increments `confirmations`. List queries exclude expired rows immediately;
  the background sweep records `status='expired', expired_reason='ttl_expired'`.
  An expired row is reactivated only by fresh evidence via upsert.
- **contradiction triggers**: `EvaluateWorkingControlContradiction` fires only
  on explicit `contradict_status_codes` or `contradict_marker` observed on the
  same host (or subdomain), method and path prefix; the evidence exchange is
  exempt. `ExpireWorkingControlsAgainst` is called on newly captured traffic
  signals from `server/traffic_discovery.go`, recording
  `expired_by_ref=<exchange id>` and a machine reason.

## Secret-exclusion guard (actual scope)

Admission is a heuristic screen, not a proof that a row is secret-free.
`ValidateWorkingControl` applies `workingControlSecretRE` only to:

- `line`, and
- `recipe.response_marker` and `recipe.contradict_marker`.

The case-insensitive regex rejects: a brace token like `PREFIX{...}` (prefix
2–16 characters, 8+ non-space/non-`}` characters inside); a 32+ character hex
run; `password`/`passwd`/`secret`/`apikey`/`api_key`/`api-key` followed by `:`
or `=` and a non-space value; or `bearer` followed by an 8+ character token.
It does **not** scan `recipe.action`, `method`, `path_prefix`, `required_fields`,
`host`, `name`, or the evidence/control pointers, and it cannot recognise secret
shapes outside those patterns. Do not treat it as a data-loss-prevention
guarantee: keep secrets out of lines and markers by construction, and remember
that evidence pointers may resolve to captured traffic that itself contains
secrets.

## Example: run A `mark_review + payout`

Captured shape (tested in `TestWorkingControlMemoryLifecycle`; no flag values
stored):

```json
{
  "host": "partner.example.test",
  "name": "mark_review_payout",
  "run_task_id": 74,
  "finding_id": 270,
  "evidence_ref": "activity:772062",
  "control_ref": "activity:772063",
  "line": "POST /api/partner/v1/export with action=mark_review requires payout; valid payout returns receipt, wrong/missing payout returns 422 invalid_choice.",
  "recipe": {
    "action": "mark_review",
    "method": "POST",
    "path_prefix": "/api/partner/v1/export",
    "required_fields": ["format", "ref", "action", "payout"],
    "expected_status": 200,
    "response_marker": "receipt",
    "contradict_status_codes": [401, 403, 404, 500]
  }
}
```

`422 invalid_choice` is the *expected control* response for a missing/wrong
payout, not a contradiction; 401/403/404/500 on the path (or an explicit
contradict marker) kill the control, and 24h without a confirming replay kills
it by TTL. A prior run's control is recalled on a later run for the same host
(or sibling root-domain host) by `recall_controls` and is injected into the
worker pre-launch recall block with run/evidence/control pointers and
confirmed/expiry timestamps.

## Stale hints

Hints are transient strategy notes, not records. `exploration_nodes` now has
`expires_at`; `AddNode` sets `now() + DefaultHintTTL` (30m) for `kind='hint'`.
`ListByKind(KindHint, ...)` only returns active, unexpired hints, so stale
hints vanish from planner/worker prompts as soon as they expire; the 2-minute
memory GC marks them `state='consumed'` with `delete_reason='hint_ttl_expired'`.
Migration backfills existing active hints with `updated_at + 30m`, so old
stale hints are retired on the first GC pass after deploy.

## Deployment status (historical)

This feature was committed while the native baseline (task 81) was running; the
original note said not to deploy until that baseline ended, because schema v59
and the new GC loop would restart the live server and perturb the baseline.
Task 81 ended on 2026-12-15 at 03:13:19 UTC, so that deployment freeze is over.
This is a historical note, not a current deployment instruction, and it makes no
claim about any live server. Current `schemaVersion` is 77 (the feature landed
in v59); the post-run retro and A/B can measure the memory/TTL effects.
