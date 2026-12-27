---
name: browser-session
category: methodology
description: Driving Obsidra's supervised browser sessions for authorized testing — the browser_session tool's lease, navigation-gate, approval and evidence workflow, when to checkpoint, and how cross-host redirects and downloads are handled. Covers the implemented behavior only; the engine configuration, what is deferred and what is deliberately not enforced are stated explicitly.
aliases: ["logged-in browser", "browser evidence", "capture browser evidence"]
depends_on: []
---

# Browser Session (supervised)

Obsidra can hold a **supervised browser session per task**: a browser engine
process under a crash-safe supervisor, with all traffic flowing through the
in-process capture proxy into the recorded traffic store, and every captured
artifact anchored to the intent that produced it. The agent never drives a
raw browser; it drives the lease.

## Platform Pipeline (implemented)

Obsidra ships one real browser tool: **`browser_session`** (a built-in host
tool; like `recon_run` and `js_pipeline` it is deferred and bound to no agent
by default, so an operator enables it per agent through the platform's tool
bindings before any agent can call it). It is synchronous per action: the
long-lived session persists in the server's session manager, and each call
operates on it.

Actions and what they really do:

- **`open`** acquires (or derives) the current task's browser lease for one
  engine, launches or reattaches the engine, runs the identity audit, and
  reports the lease id, engine, identity report, capabilities and
  `resumed_from` (the checkpoint the session resumed from, 0 for a fresh
  start). The protected artifact root is
  `data/protected/tasks/<taskID>/browser/<leaseID>/`.
- **`navigate`** is gate-checked BEFORE any request leaves. The tool performs
  the top-level request itself through the engine egress path (the capture
  proxy when recording is on), resolving each redirect against the flow
  rules, and only then loads the gate-allowed destination in the engine.
  Subresources the page loads proceed as observations recorded in traffic
  and are never promoted into asset scope.
- **`audit_identity`** re-runs the identity audit (wire user agent,
  `navigator.userAgent`, client hints, platform, webdriver, headless
  markers). A mismatch degrades the lease honestly; it never passes silently.
- **`checkpoint`** snapshots the session's storage state under the lease's
  protected root. Checkpoints also happen automatically after each
  successful navigation.
- **`screenshot`** captures SHA-addressed PNG evidence under the lease's
  protected root, records it in the evidence manifest, and anchors it to the
  intent node. Output is the artifact pointer only, never image bytes.
- **`har`** imports an externally captured HAR into recorded traffic with
  deterministic `har-<sha8>` exchange ids. Re-importing the same HAR stores
  zero new rows. Output is the artifact pointer and counts, never bodies.
- **`pause` / `resume`** hold the lease (blocked) and release it (active).
  They never disturb a pending approval.
- **`close`** stops the engine and releases the lease.
- **`status`** reports the honest lease, session, checkpoint and evidence
  state, including a dead engine and the pending operation id while an
  approval waits.


## Operator takeover (live view/control)

A task's browser lease can be handed to an authorized operator for human-only
steps (sign-in, CAPTCHA, MFA, payment confirmation). Takeover is available
only for active/degraded Obscura CDP leases with storage-state checkpoints;
Playwright MCP is ineligible. The agent's `browser_session` actions are
refused while a takeover row is paused, controlled, releasing, interrupted,
or blocked; `browser_session status` reports `takeover_state`,
`takeover_operator`, and `takeover_reason`.

Use the task detail **Browser** tab (or the `/api/tasks/{id}/browser/leases`
API) to pause, take over, release, release-and-resume, resume, or recover an
interrupted/blocked handoff. Release always attempts a protected checkpoint
(v2 envelope with page URL and takeover provenance) before the agent can act;
a failed checkpoint leaves the lease blocked. Disconnect, idle/max timeout,
lease expiry, engine failure, and service restart never silently return a
lease to agent control. Live frames are transient, and raw operator input is
never written to audit records, logs, acknowledgements, or UI history. See
the repository documentation under `docs/` for states, endpoints, and limitations.

## The gate, in the shape the agent will meet it

- **Agent-initiated navigation** must be inside the task's asset scope. Out
  of scope answers a typed `out_of_scope` refusal naming the host, and the
  request is never sent.
- **Redirects** follow the flow rules: an in-scope target is followed; a
  host declared in the global flow-host list (or the collaborator host
  setting) is followed and observed but never promoted into scope; anything
  else is **not followed**. The refusal is typed
  `redirect_out_of_scope` naming the host, the `Location` header is captured
  in recorded traffic, and the off-scope target receives zero requests. For
  an open-redirect finding, the proof is complete at the header: report the
  redirect, do not try to make the target answer.
- **Subresources** (CDNs, fonts, SSO widgets) proceed and are recorded as
  observations. They never widen scope: navigating to a subresource host
  directly is still refused.
- **Downloads always require explicit approval** (see below). So do form
  fills: `navigate` with a `fill` map is a sensitive request.

## The approval protocol (downloads and form fills)

Sensitive requests never block a worker. The protocol has three moves:

1. **Ask.** The first request answers `APPROVAL_REQUIRED` with an
   `operation_id`. The lease moves to `awaiting_approval`, and a human
   decides the row on the approvals page (the row carries the task, the
   agent and the exact request). Re-invoking the same request polls it.
2. **Approval.** Once a human allows it, the same request answers
   `APPROVED` with a one-use authorization `token`. Nothing has performed
   yet at this point.
3. **Perform.** Re-invoke the same request with the token. The tool verifies
   the token's signature, expiry, lease and action binding, requires the
   request to match the approved one exactly, and consumes the token. The
   action performs exactly once; presenting the same token again is refused
   as already consumed.

A rejection denies the request and returns the lease to active (other
actions can still ask). An approval that times out blocks the lease (held,
never disproved; it can ask again). A lease that crashed to `failed` cannot
enter approval states anymore: close it and open a fresh one.

After a crash, the next action restarts the engine from the newest
checkpoint and reports `resumed_from` honestly; the lease row keeps its
honest `failed` status until closed.

## Evidence discipline

- Every output is pointers and counts: lease, checkpoint and artifact
  references (sha, path, mime, dimensions), never page content, credentials
  or raw bodies. Downloaded payloads and imported HAR bodies live only under
  the lease's protected root and in the recorded traffic store.
- Captures anchor to the intent node as evidence activity rows, so provenance
  from browser action to intent is provable.
- The workspace API refuses the whole `data/protected/tasks/*/browser/**`
  subtree; artifacts are reached through their pointers, not the file
  browser.
- Session secrets (engine bearers) exist only in process RAM and the 0600
  `supervisor.json` crash-custody sidecar under the lease root, which is
  excluded from archives. They never appear in tool output, lease rows,
  manifests, artifact names or errors.

## Engine availability

No engine runs until the deployment names one. An instance that has not
configured engines answers the honest typed `engine ... is not registered on
this server` - it does not pretend a browser exists.

Two engines are wired, and both are proven against real processes:

- **`obscura-cdp`** - Obscura over the Chrome DevTools protocol, run as a
  digest-pinned container. Launch flags carry the lease's user-agent policy,
  the explicit egress proxy, `--allow-private-network` only for an authorized
  lab lease, and the per-lease storage dir.
- **`playwright-mcp`** - Playwright MCP as a local process, bound to
  `127.0.0.1` (the server has no token, so the binding is the boundary), with
  the lease's user agent and profile.

Which engines exist is deployment configuration (`OBSIDRA_BROWSER_ENGINES` and
friends, documented in SETUP.md); a malformed deployment fails startup rather
than at first use. Each lease gets its own engine endpoint and profile, so two
tasks never share a browser.

## Deferred (not implemented; do not assume)

- Engine-internal redirect interception (CDP Fetch domain). Redirects are
  controlled at the tool's request path: the preflight follows only redirects
  the flow rules allow, refuses a redirect target outside them (the `Location`
  header is still recorded), and refuses any hop that resolves to loopback,
  private, link-local or cloud-metadata space. What a PAGE does after it loads -
  its own scripts, subresources, `window.open` - is recorded as observation and
  is not re-gated.
- DNS rebinding between the preflight's resolution and the engine's own
  request. The preflight resolves and checks; the engine then resolves again.
- Trace, WebSocket-frame and SSE-event capture kinds (the vocabulary and
  manifest plumbing exist; the engines do not yet expose the raw capture
  source). Screenshots and HAR import work now.
- Runtime fetch/XHR capture normalized into observations.
- CAPTCHA or manual headed solving. Checkpoints reuse storage state
  headlessly; interactive solving is not attempted.
- Regional profile rotation (`OBSCURA_ROTATE_PROFILE`) and mobile mode.
- UI panels for leases and approvals beyond the existing approvals page.
- Parallel-lease and crash-restart proofs against real engines: the supervisor
  mechanics are proven with real subprocesses and both engines are proven live
  for navigate/evaluate/screenshot, but the two have not yet been exercised
  together against a real engine.
