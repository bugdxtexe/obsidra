# Data Model: Lease-Scoped Browser Takeover

**Feature**: `003-browser-takeover`
**Plan**: [plan.md](./plan.md) | **Spec**: [spec.md](./spec.md)

## Overview

Takeover state is stored separately from the existing browser lease lifecycle. A lease without a non-released takeover row is agent-active. A non-released takeover row blocks all agent browser actions for that lease and records the operator handoff state, deadlines, and checkpoint outcome. All state changes append an audit event.

## Entities

### Browser Lease (existing, unchanged status model)

Represents one task-scoped supervised browser session/profile.

Relevant existing fields:
- `id` — lease identifier.
- `task_id` — owning task; all takeover routes must match this task.
- `intent_id` — optional originating intent.
- `engine` — browser engine name (e.g. `obscura-cdp`).
- `profile_path` — isolated browser profile path.
- `status` — existing lifecycle: `active`, `awaiting_approval`, `degraded`, `blocked`, `expired`, `released`, `failed`.
- `awaiting_operation` — pending approval identifier when `status='awaiting_approval'`.
- `artifact_root` — protected directory containing checkpoints and browser evidence.
- `expires_at` — lease TTL deadline.
- `owner` — existing lease owner (`browser_session`).

Takeover eligibility:
- Lease must exist and belong to the route's task.
- Lease status must be `active` or `degraded`.
- Lease must not be expired.
- Engine session must report both `StorageState` and `LiveControl` capabilities.
- No other non-released takeover row may exist for the lease.

### Browser Takeover Session (`browser_takeovers`)

One operator handoff history row for a lease. A lease may have many historical rows; at most one is non-released at a time.

| Field | Type | Notes |
|---|---|---|
| `id` | BIGSERIAL PK | Takeover session id. |
| `lease_id` | BIGINT FK → `browser_leases(id)` ON DELETE CASCADE | Lease being viewed/controlled. |
| `task_id` | BIGINT FK → `tasks(id)` ON DELETE CASCADE | Denormalized for scoped queries; must equal lease task. |
| `operator` | TEXT NOT NULL | Authenticated operator actor (existing JWT subject). |
| `state` | TEXT NOT NULL | `operator_paused`, `operator_controlled`, `releasing`, `interrupted`, `blocked`, `released`. |
| `started_at` | TIMESTAMPTZ NOT NULL DEFAULT now() | Start of handoff session. |
| `last_activity_at` | TIMESTAMPTZ NOT NULL DEFAULT now() | Last operator control/ack activity; drives idle deadline. |
| `idle_deadline_at` | TIMESTAMPTZ NOT NULL | `last_activity_at + idle timeout` (default 15 min). |
| `max_deadline_at` | TIMESTAMPTZ NOT NULL | `started_at + maximum duration` (default 60 min). |
| `ended_at` | TIMESTAMPTZ NULL | Set when state becomes `released`. |
| `end_reason` | TEXT NOT NULL DEFAULT '' | e.g. `operator_release`, `operator_resume`, `idle_timeout`, `max_duration`, `disconnect`, `lease_expired`, `engine_failure`, `service_restart`. |
| `checkpoint_seq` | INTEGER NULL | Sequence of the verified checkpoint for the latest release/resume transition. |
| `checkpoint_status` | TEXT NOT NULL DEFAULT 'none' | `none`, `pending`, `verified`, `failed`. |
| `checkpoint_error` | TEXT NOT NULL DEFAULT '' | Bounded operator-safe error category/message; never secret input. |
| `created_at` | TIMESTAMPTZ NOT NULL DEFAULT now() | Row creation. |
| `updated_at` | TIMESTAMPTZ NOT NULL DEFAULT now() | Last mutation. |

Constraints and indexes:
- `CHECK (state IN ('operator_paused','operator_controlled','releasing','interrupted','blocked','released'))`.
- `CHECK (checkpoint_status IN ('none','pending','verified','failed'))`.
- `CHECK (task_id = (SELECT task_id FROM browser_leases WHERE id = lease_id))` is not expressible as a simple CHECK in PostgreSQL; enforce in the store transaction and via trigger or application invariant. The plan requires the store to lock the lease row and validate `lease.task_id == task_id` before insert/update.
- Partial unique index on `(lease_id)` where `state <> 'released'` — one non-released takeover per lease.
- Index on `(task_id, lease_id, state)` and `(state, idle_deadline_at)`, `(state, max_deadline_at)` for list/reaper queries.
- `updated_at` maintained by the existing schema trigger convention if available, or explicit update in store.

**State meanings**:
- `operator_paused` — operator has paused agent browser actions; agent blocked; live view allowed; operator control not yet granted; release/resume/takeover transitions allowed.
- `operator_controlled` — operator holds control; agent blocked; live view and control allowed.
- `releasing` — checkpoint is being captured/verified; all agent and operator actions blocked; short-lived transitional state.
- `interrupted` — service restarted or live channel was lost without a clean release; agent blocked; operator must recover/release/resume; checkpoint state retained.
- `blocked` — checkpoint failed or engine became unavailable during release/recovery; agent blocked; operator must retry/release explicitly; never auto-resumes.
- `released` — terminal history row; takeover ended. If end reason is a successful operator resume/release-and-resume, the agent may act only after the verified checkpoint and no other non-released row. If the lease itself is expired/failed, the existing lease state still blocks the agent.

**Derived state**:
- `agent_active` — no non-released takeover row for the lease and existing lease gate allows agent actions.
- `controller` — operator value only when state is `operator_controlled`; otherwise no controller.

### Browser Takeover Event (`browser_takeover_events`)

Append-only audit ledger for every attempted and completed state change, control-session lifecycle event, denial, timeout, disconnect, and checkpoint outcome.

| Field | Type | Notes |
|---|---|---|
| `id` | BIGSERIAL PK | Event id. |
| `takeover_id` | BIGINT FK → `browser_takeovers(id)` ON DELETE CASCADE | Takeover session. |
| `lease_id` | BIGINT NOT NULL | Lease id for direct queries. |
| `task_id` | BIGINT NOT NULL | Task id for scoped queries. |
| `actor` | TEXT NOT NULL | Operator actor, `system` for timer/restart, or `agent` for denied agent attempts. |
| `event` | TEXT NOT NULL | e.g. `takeover_started`, `agent_action_refused`, `control_action`, `release_requested`, `checkpoint_verified`, `checkpoint_failed`, `state_changed`, `timeout`, `disconnected`, `recovered`. |
| `prior_state` | TEXT NOT NULL DEFAULT '' | Previous takeover state; empty for first transition. |
| `new_state` | TEXT NOT NULL DEFAULT '' | Resulting takeover state. |
| `reason` | TEXT NOT NULL DEFAULT '' | Bounded reason/error category; never raw operator input. |
| `outcome` | TEXT NOT NULL DEFAULT '' | `allowed`, `denied`, `ok`, `failed`, etc. |
| `metadata` | JSONB NOT NULL DEFAULT '{}' | Safe action metadata only: action kind, coordinates, target URL, length, duration, error code; never text/key values or credentials. |
| `created_at` | TIMESTAMPTZ NOT NULL DEFAULT now() | Event time. |

Indexes on `(takeover_id, id)`, `(task_id, lease_id, id)`. No update/delete API; cascade only when the parent task/lease is deleted.

### Control Action (transient, not persisted as a row)

A single operator command sent over the live channel:

| Kind | Fields | Validation / audit |
|---|---|---|
| `click` | `x`, `y`, optional `button` (`left` default) | Non-negative integer coordinates within viewport bounds; audit kind/coords/outcome only. |
| `type` | `text` | Bounded UTF-8 text length; delivered to page; never logged, audited, acknowledged with text, or stored in UI history. Audit kind/length/outcome only. |
| `key` | `key` | Bounded key name (e.g. `Enter`, `Tab`, `Backspace`); audit kind/key name/outcome; no secret text. |
| `scroll` | `dx`, `dy` | Bounded signed pixel deltas; audit kind/deltas/outcome. |
| `navigate` | `url` | http(s) URL; must pass task navigation gate/flow rules before engine call; audit normalized URL/outcome or refusal reason. |

Control commands are accepted only when takeover state is `operator_controlled` and the connection's operator matches the controller. All control commands update `last_activity_at` and idle deadline within the max deadline.

### Session Checkpoint (existing protected file, extended envelope)

Existing checkpoint files live under `browser_leases.artifact_root` with 0600 file permissions inside 0700 directories; sequence numbers are monotonic per lease and retention/pruning is existing behavior.

Extend `checkpointEnvelope` additively:
- `version`: bump to `2` for new writes; reader accepts `1` (missing new fields are zero/empty).
- `page_url` (optional string): current page URL at capture time when available from the live controller/page info; must be an allowed http(s) URL for restore.
- `takeover_id` (optional int64): takeover session that caused the checkpoint, when applicable.
- `operator` (optional string): operator actor for takeover-originated checkpoints.
- Existing `version`, `lease_id`, `task_id`, `engine`, `seq`, `created_at`, `storage_state` remain.

Checkpoint rules:
- Capture uses the existing `browser.Manager` checkpoint writer; `Checkpoint` returns the new sequence only after the file is written and storage-state JSON validates.
- Release/resume transitions require a checkpoint sequence with `checkpoint_status='verified'` before `released`.
- `restoreCheckpoint` restores storage state first; if `page_url` is present and allowed by the existing scope/flow policy, it restores the page after state import. A restore failure degrades/blocks the lease and is reported; it never silently starts fresh.
- Checkpoint files are protected evidence and are never returned in ordinary API responses, audit metadata, or UI history.

## State Transition Matrix

| Current state | Action / trigger | Next state | Checkpoint requirement | Agent allowed after |
|---|---|---|---|---|
| none (agent-active) | operator pause | `operator_paused` | none | no |
| none (agent-active) | operator takeover | `operator_controlled` | none (after stopping agent action) | no |
| `operator_paused` | operator takeover | `operator_controlled` | none | no |
| `operator_paused` | operator resume | `releasing` → `released` | verified checkpoint required; failure → `blocked` | yes only after `released` |
| `operator_controlled` | operator release (`resume_agent=false`) | `releasing` → `operator_paused` | verified checkpoint required; failure → `blocked` | no |
| `operator_controlled` | operator release (`resume_agent=true`) | `releasing` → `released` | verified checkpoint required; failure → `blocked` | yes only after `released` |
| `operator_paused` / `operator_controlled` | idle timeout, max duration, disconnect grace expiry, lease expiry, engine failure | `releasing` → `operator_paused` or `released` / `blocked` / `interrupted` | checkpoint attempted; failure → `blocked`; lease expiry/failure keeps lease terminal | no unless terminal lease allows (never for expired/failed) |
| any non-released state | service restart | `interrupted` | existing checkpoint retained; no new checkpoint guaranteed | no |
| `interrupted` / `blocked` | operator retry release/resume | `releasing` → `operator_paused` / `released` / `blocked` | verified checkpoint required to leave `blocked`/`interrupted` toward agent-active | only after verified release |
| any non-released state | operator/agent denial attempt | unchanged | none | unchanged (still blocked) |
| any non-released state | lease deleted/task archived | cascade delete rows | N/A | lease gone |

`releasing` is transient; the store sets it before starting checkpoint I/O and updates to the result in a transaction. If the process dies while `releasing`, startup reconciliation changes it to `interrupted`.

## Authorization and Scoping Invariants

1. All takeover queries and mutations are scoped by `task_id` from the route and verified against `browser_leases.task_id`.
2. Only authenticated operators with the existing operator JWT may call takeover endpoints or open the live stream.
3. At most one non-released takeover row per lease; the store uses a transaction with lease-row lock plus the partial unique index.
4. Agent browser actions are allowed only when no non-released takeover row exists, the lease status gate allows them, and the lease is not expired.
5. Only the controller recorded in `operator_controlled` may send control commands; other operators get read-only/denied responses.
6. Operator navigation uses the same task scope/flow gate as agent navigation; no takeover endpoint accepts an out-of-scope bypass.
7. No raw operator `text`/secret values are stored in `browser_takeovers`, `browser_takeover_events`, logs, audit, UI history, or acknowledgements.
8. Audit events are append-only from the API perspective; state transitions and denials always write an event in the same transaction or fail closed.

## Migration Notes

- Schema version becomes `80` in `db/migrate.go`; append `browser_takeovers` and `browser_takeover_events` plus indexes to `db/schema.sql`.
- Existing `browser_leases` rows and status constraints are untouched.
- Existing checkpoint readers must continue to accept version 1 files; new writes use version 2 with optional page URL/takeover provenance.
- Existing tests that assert schema version must be updated to 80 only as part of the migration; no test weakening.
