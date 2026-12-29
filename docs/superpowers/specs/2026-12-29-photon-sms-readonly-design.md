# Photon read-only SMS inbox — design

## Intent

Give Obsidra agents and operators a first-class, read-only SMS inbox for an owned
Photon phone number, so agents can receive OTP/magic-link SMS for their own
authorized test accounts without pretending a cloud number is an Android device
or an IMAP mailbox.

## Confirmed provider constraints

- Photon exposes an official MCP server (`photon-hq/mcp-server`), but the local
  package requires Node 22 and raw MCP tools do not provide Obsidra task leases,
  OTP redaction, message receipts, or a cached searchable inbox.
- Project API keys (`pho_sk_`) are bound to one project and accepted under
  `/v1/projects/{projectId}`; Account Service Keys (`pho_ask_`) also work.
- Read path: `GET /v1/projects/{projectId}/messages` with
  `platform=sms`, `direction=received`, `resourceId=...`, `order=desc`,
  `includeDeleted=false`, `pageSize<=200`, plus `createdSince` for incremental
  sync. Response is `{items, nextPageToken}`.
- Inbound SMS text is returned; Photon's filtered-OTP suppression applies only
  to iMessage/WhatsApp dedicated lines, not SMS.
- **No sending**: the integration only calls GET listMessages. No send API or
  tool action is exposed.

## Goals

- Configure a Photon key (sealed in settings) and one or more owned SMS
  accounts (label, phone, project id, resource id).
- Cache inbound SMS messages encrypted at rest (when master key configured),
  deduplicated by provider message id.
- Let agents claim one account per task, list/wait/get messages, and release the
  lease; another task cannot read or claim the same account.
- Fence SMS bodies/senders as untrusted data and extract OTP candidates only as
  a convenience; keep bodies/OTPs out of durable activity traces, transcripts,
  and LLM records.
- Give operators a Settings card to save the key, add accounts, sync, inspect
  cached messages, release bindings, and delete accounts.

## Non-goals / anti-goals

- No outbound SMS, calls, contact management, or provider writes.
- No raw Photon history dump into prompt context; messages are paginated and
  body/sender fields are fenced.
- No cross-task sharing of a number while bound; no auto-binding to another
  task's lease.
- No reliance on the Photon MCP server for core safety controls.

## Data model (schema v83)

- `sms_accounts`: provider (`photon`), label, phone_e164, project_id,
  resource_id, enabled, last_sync_at, last_sync_error; unique provider+project+
  resource.
- `sms_messages`: account_id, provider_msg_id, platform, direction (received),
  sender, recipient, encrypted-at-rest body, content_type, status, thread_id,
  provider_created_at, received_at, fetched_at; unique account+provider_msg_id.
- `sms_task_bindings`: account_id, task_id, owner, expires_at, released_at;
  partial unique index one active binding per account. Claims serialize via a
  per-account advisory lock; expired leases are released before claims.

## Tool and prompts

- `sms_inbox` actions: `accounts`, `claim`, `release`, `list`, `get`, `wait`.
  Binds to worker, planner, triager, pentest, mobile_pentest.
- `list` syncs then returns newest messages; `wait` polls for new messages with
  a bounded deadline (<=45s), optional `include_existing`, `after_message_id`,
  sender/body filters. OTP candidates are extracted from text for convenience.
- Worker phone-verification ladder includes task-bound Photon inbox first,
  followed by grizzly-sms rental, device SIM inbox, operator OTP last resort.

## Security/redaction

- Photon key is in `photon_api_key` (secret setting, sealed at rest).
- Provider origin fixed to `https://api.photon.codes`; redirects refused;
  project/resource ID patterns validated; message bodies encrypted at rest via
  DB master-key helper.
- Tool result body/sender/recipient fenced; activity trace replaces bodies and
  OTP candidates; durable transcript/LLM-record redactor withholds the whole
  `sms_inbox` result; approval history uses the redacted capture.

## Operator UX

- Settings > SMS inboxes card: configure/replace/clear key; add accounts; sync;
  view cached messages in a dialog; release task binding; delete account.
- API: GET/PUT `/api/sms/settings`, GET/POST `/api/sms/accounts`,
  DELETE `/api/sms/accounts/{id}`, POST `/api/sms/accounts/{id}/sync`,
  GET `/api/sms/accounts/{id}/messages`, POST `/api/sms/accounts/{id}/release`.

## Verification

- DB tests: encryption, idempotent upsert, filters, lease exclusivity/expiry.
- Server tests: fake Photon GET fixture checks auth/version/query and schema; sync
  error preserves cache; tool list/claim/get/wait/release and cross-task denial;
  API validation and key non-echo; `sms_inbox` seeding/binding; tool reset
  registry count updated to 151.
- Agent tests: activity capture strips body/OTP; transcript redactor withholds
  SMS results; approval history redacts them.
- Frontend: TypeScript, static build, node tests, mock handlers for SMS routes.
- Live: Photon `getResource` confirmed active SMS resource; deployment
  verification limited by available message traffic (account currently has 0
  received SMS in cache).
