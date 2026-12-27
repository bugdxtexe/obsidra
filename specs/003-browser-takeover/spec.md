# Feature Specification: Lease-Scoped Browser Takeover

**Feature Branch**: `003-browser-takeover`

**Created**: 2026-12-27

**Status**: Draft

**Input**: User description: "Browser takeover: add a lease-scoped live view/control channel and UI, with explicit operator takeover state, pause/resume handoff, and session checkpoint on release."

## User Scenarios & Testing *(mandatory)*

### User Story 1 - Operator takes over a live browser lease (Priority: P1)

An authorized operator is watching a task whose agent has opened a browser session for an authorized target. The agent reaches a human-only step such as a sign-in challenge, CAPTCHA, MFA prompt, or payment/3-D Secure confirmation. The operator takes over that exact browser lease, sees the current page live, completes the human step in the same authenticated session, and hands control back to the agent without exporting credentials or losing the authenticated session.

**Why this priority**: Human-gated authentication is where black-box agents stall. A live takeover channel turns those dead ends into completed flows while keeping all activity inside the task's existing browser lease and evidence boundary.

**Independent Test**: With an active browser lease on a sign-in page, an authorized operator starts takeover, sees the live page, performs a click, text entry, key press, scroll, and navigation, then releases control. The agent cannot act during operator control and resumes with the authenticated page and session intact after release.

**Acceptance Scenarios**:

1. **Given** a live, checkpoint-capable browser lease owned by the operator's task, **When** the operator starts takeover, **Then** the lease enters the explicit operator-controlled state, the operator sees the current page live, and the agent is blocked from browser actions.
2. **Given** the operator controls a lease, **When** the operator clicks, types, presses a key, scrolls, or navigates, **Then** the action is applied to that same lease and browser profile and the live view reflects the resulting page.
3. **Given** a lease is operator-controlled or operator-paused, **When** the agent attempts any browser action, **Then** the action is refused or deferred with the takeover state and lease identified, and no concurrent browser action occurs.
4. **Given** the operator has completed a sign-in, CAPTCHA, MFA, or payment confirmation, **When** the operator releases control, **Then** a verified session checkpoint is captured before the agent may act again, and the agent resumes from the authenticated session.

---

### User Story 2 - Pause, release, and resume handoff without losing session state (Priority: P2)

An operator pauses an agent's browser use to inspect or intervene, can escalate that pause into full control, and later releases control and resumes the agent. Normal release, explicit pause, operator disconnect, inactivity timeout, lease close, and service restart all produce an honest handoff: the agent never acts during a paused or controlled lease, and the session checkpoint is captured before agent control returns.

**Why this priority**: The value of takeover is lost if the agent and operator can act at the same time, if control returns before state is saved, or if a timeout or restart silently drops the operator's authenticated session. Handoff integrity is the core safety property of the feature.

**Independent Test**: Pause an agent on an authenticated page, enter and leave takeover, and resume. Repeat with operator disconnect, idle timeout, lease close, checkpoint failure, and service restart. In every case, observe the explicit state, the checkpoint outcome, and whether the agent can act.

**Acceptance Scenarios**:

1. **Given** the agent is active on a browser lease, **When** the operator pauses it, **Then** the lease enters the explicit operator-paused state, agent browser actions are refused, and the operator can view the page and either resume the agent or take control.
2. **Given** the operator ends takeover normally, **When** the release completes, **Then** the system captures a verified session checkpoint containing the current page URL and authenticated browser state before the lease can return to agent control.
3. **Given** the operator chooses release-and-resume, **When** the checkpoint succeeds, **Then** the agent is resumed from that checkpoint; **When** the operator chooses release only, **Then** the lease remains paused until the operator explicitly resumes it.
4. **Given** checkpoint capture fails, times out, or is unavailable, **When** the operator releases or the takeover ends, **Then** the lease remains paused or blocked, the failure is shown to the operator, and the agent cannot act until the operator resolves the handoff.
5. **Given** the operator disconnects, becomes inactive beyond the takeover timeout, or the lease expires during takeover, **When** the takeover ends, **Then** the system attempts the release checkpoint, blocks agent control if it fails, and reports the end reason and checkpoint outcome.
6. **Given** the service restarts while a lease is operator-paused or operator-controlled, **When** the service returns, **Then** the lease does not silently become agent-active, the interrupted state is visible to the operator, the agent remains blocked, and an explicit operator action is required to recover, release, or resume.

---

### User Story 3 - Lease-scoped authorization, scope preservation, and audit (Priority: P3)

An operator can take over only a lease they are authorized to operate, only one operator can control a lease at a time, and operator control cannot bypass the task's scope, exclusion, or egress rules. Sensitive input typed by the operator is applied to the page but is not written into audit records, logs, or UI history.

**Why this priority**: Takeover is a high-authority capability. Without deterministic lease scoping, scope preservation, and secret handling, a convenience feature becomes a cross-task access path or a credential leak.

**Independent Test**: Attempt takeover from another task, against an expired or released lease, and by a second operator while a first controls it. Attempt an out-of-scope navigation and type a canary password/OTP. Inspect the audit record, UI, and logs for the canary.

**Acceptance Scenarios**:

1. **Given** an operator is not authorized for the task or lease, **When** they request view or control, **Then** the request is refused and the lease state is unchanged.
2. **Given** one operator controls a lease, **When** a second operator requests control, **Then** the second request is refused or remains view-only and only the first operator can issue control actions.
3. **Given** operator control is active, **When** the operator attempts a navigation or action outside the task's authorized scope or into an excluded destination, **Then** it is refused by the same scope rules that govern agent browser actions; takeover never widens scope.
4. **Given** the operator types a password, OTP, CAPTCHA response, or payment secret, **When** the action is applied, **Then** the value reaches the page but does not appear in audit records, logs, UI history, or non-protected metadata.
5. **Given** any takeover, pause, resume, release, timeout, or failure transition, **When** it occurs, **Then** an audit event records the actor, task, lease, prior and new state, timestamp, reason, and outcome.

---

### Edge Cases

- The lease is not live, has expired, was released, failed, or belongs to another task: takeover, view, and control are refused with an honest reason.
- The browser engine cannot produce a restorable session checkpoint: takeover is shown as unavailable for that lease rather than offering a handoff that would lose the session on release.
- The agent has a browser action in flight when takeover or pause is requested: the system waits for that action to finish or cancels it before granting operator control; it never interleaves agent and operator actions.
- A lease is awaiting an agent approval or is otherwise blocked: takeover cannot start until the operator resolves or clears that state; takeover never auto-approves or cancels a pending approval.
- The operator closes the browser tab or loses the live connection: the takeover ends, a checkpoint is attempted, and the agent stays blocked if the checkpoint fails.
- The operator is inactive beyond the idle limit, or reaches the maximum takeover duration: the takeover ends automatically with the same checkpoint and fail-closed rules as an explicit release.
- The lease expires during takeover: control ends, a checkpoint is attempted, the lease expires, and the agent cannot resume an expired lease.
- The browser engine crashes or restarts during takeover: the live view reports the interruption, the lease is blocked or degraded honestly, and the agent cannot act until the operator resolves the handoff.
- The operator releases and the checkpoint is partially written or fails integrity verification: the checkpoint is not treated as usable; the lease stays blocked and the agent cannot resume.
- A second operator requests takeover while one operator controls the lease: only one controller exists; the other request is refused or read-only and never receives control authority.
- The operator tries to type into a field that existing policy treats as sensitive or approval-gated: operator actions remain subject to the task's scope and browser safety policy; the takeover does not become a policy bypass.
- The browser page navigates to an identity provider or payment host: existing flow-host and scope rules determine whether the destination is allowed; the operator receives a clear refusal when it is not.
- The operator never resumes after a successful release: the lease remains paused until it expires or the operator resumes it; the agent does not act on a paused lease.

## Requirements *(mandatory)*

### Functional Requirements

- **FR-001**: The system MUST allow an authorized operator to start takeover for one specific live browser lease belonging to a task they are authorized to operate.
- **FR-002**: Takeover MUST be available only for a live lease whose browser engine can produce a restorable session checkpoint; otherwise the operator interface MUST show takeover as unavailable with the reason and the lease's existing state MUST remain unchanged.
- **FR-003**: The operator interface MUST present a live view of the lease's current page, including the current URL, page title, and rendered page content, and MUST update as the page changes.
- **FR-004**: While in operator-controlled state, the operator MUST be able to send at least click, text entry, key press, scroll, and navigation actions to the lease and observe their results in the live view.
- **FR-005**: The system MUST expose explicit operator handoff states: agent-active, operator-paused, operator-controlled, releasing, and released/resumed. The current state MUST be visible to the operator and to the agent.
- **FR-006**: While a lease is operator-paused, operator-controlled, or releasing, all agent browser actions for that lease MUST be refused or deferred with the current state and lease identified; the agent MUST NOT perform a browser action concurrently with the operator.
- **FR-007**: Starting takeover or operator pause MUST stop agent control before operator control begins. If an agent action is in flight, the system MUST wait for it to finish or cancel it; if it cannot establish a clean boundary, takeover MUST be refused or left pending rather than interleaving actions.
- **FR-008**: An operator MUST be able to pause an agent's browser actions without taking control; a paused lease allows live viewing, blocks agent browser actions, and lets the operator either resume the agent or escalate to operator control.
- **FR-009**: An operator MUST be able to release operator control. Release MUST capture and verify a session checkpoint before the lease can return to agent control.
- **FR-010**: The session checkpoint MUST capture the current page URL and the authenticated browser session state needed to continue the same signed-in flow, including cookies and browser storage used by the engine, and MUST be bound to the lease, task, and operator session.
- **FR-011**: The system MUST verify the checkpoint before using it. A checkpoint that fails to capture, is incomplete, or fails integrity verification MUST NOT be used to resume the agent.
- **FR-012**: After a successful checkpoint, the operator MUST be able to resume the agent from that checkpoint. The resumed agent MUST see the same authenticated session and current page context that the operator left.
- **FR-013**: The operator MUST be able to choose release-and-resume or release-only. Release-and-resume MUST resume the agent only after the checkpoint succeeds; release-only MUST leave the lease operator-paused until the operator explicitly resumes it.
- **FR-014**: If checkpoint capture fails during any release path, the lease MUST remain paused or blocked, the failure MUST be reported to the operator, and the agent MUST NOT resume.
- **FR-015**: Operator disconnect, idle timeout, maximum takeover duration, lease expiry, or a browser engine failure during takeover MUST end operator control and attempt the same checkpoint and fail-closed handoff as an explicit release.
- **FR-016**: If the service restarts while a lease is operator-paused or operator-controlled, the lease MUST NOT return to agent-active automatically; the interrupted state MUST be visible, the agent MUST remain blocked, and the operator MUST explicitly recover, release, or resume.
- **FR-017**: Takeover MUST be available only for active or degraded leases. A lease that is awaiting an approval, blocked by an unresolved agent state, expired, released, or failed MUST NOT enter takeover until the operator resolves the existing state; takeover MUST NOT auto-approve or cancel an agent approval.
- **FR-018**: Operator view and control MUST be scoped to the operator's authorized task and the specific lease. Requests for another task's lease, an expired or released lease, or a lease the operator is not authorized to operate MUST be refused.
- **FR-019**: Only one operator may control a lease at a time. A second operator's request MUST be refused or limited to read-only viewing and MUST never receive control authority while another controller is active.
- **FR-020**: Operator navigation and actions MUST obey the same task scope, exclusion, egress, and browser safety rules as agent browser actions. Takeover MUST NOT widen scope or bypass an approval or safety gate.
- **FR-021**: Raw operator input that may contain secrets, including passwords, one-time codes, CAPTCHA responses, and payment details, MUST be delivered to the page but MUST NOT be written to audit records, logs, UI history, or non-protected metadata. Only action type, timing, target, and outcome metadata may be recorded.
- **FR-022**: The system MUST audit every takeover state transition and control-session lifecycle event with the actor, task, lease, prior and new state, timestamp, reason, and outcome, including denied attempts, timeouts, disconnects, and checkpoint failures.
- **FR-023**: The operator interface MUST show the task and lease identity, current handoff state, current controller, takeover duration or remaining idle time, checkpoint status, and available actions (pause, take over, release, release-and-resume, resume) and MUST reflect the authoritative state after refresh or reconnect.
- **FR-024**: The agent-facing browser status MUST report whether the lease is operator-paused, operator-controlled, releasing, or resumed, and MUST name the reason when the agent is blocked.
- **FR-025**: Closing or releasing a lease while takeover is active MUST capture and verify the session checkpoint before the engine is released; if the checkpoint cannot be captured, the close or release MUST fail closed and report the reason rather than silently discarding the session.
- **FR-026**: Takeover sessions MUST have a configurable idle timeout and maximum duration. Operator activity MUST extend the idle timer up to the maximum; reaching either limit MUST end control and invoke the release checkpoint path.
- **FR-027**: An agent MUST NOT be able to enter, extend, release, or impersonate operator takeover, pause, or resume actions; only an authorized operator may change operator handoff states.
- **FR-028**: The live view and control channel MUST be usable by the operator independently of the agent model and MUST report connection loss or stale state rather than presenting a frozen view as live.

### Key Entities *(include if feature involves data)*

- **Browser Lease**: The task-scoped, time-bounded browser session and profile being viewed or controlled; carries task identity, engine identity, lease state, expiry, and whether it is checkpoint-capable.
- **Operator Takeover Session**: One operator's bounded view/control relationship with a lease; carries the operator identity, start and end times, current state, last activity, end reason, and controller exclusivity.
- **Handoff State**: The explicit relationship between agent and operator for a lease: agent-active, operator-paused, operator-controlled, releasing, or released/resumed.
- **Session Checkpoint**: A protected, verifiable snapshot of the lease's current page and authenticated browser session state, captured before release and bound to the lease, task, and operator session.
- **Control Action**: One operator click, text entry, key press, scroll, or navigation request, including its target and outcome metadata but never raw secret values.
- **Takeover Audit Event**: An append-only record of a state transition, control-session event, denied attempt, timeout, disconnect, or checkpoint outcome, with actor, task, lease, timestamp, and reason.

## Success Criteria *(mandatory)*

### Measurable Outcomes

- **SC-001**: An authorized operator can start takeover on a live, checkpoint-capable lease and see the live view enter operator-controlled state within 5 seconds in the acceptance test environment.
- **SC-002**: In 100% of concurrency tests, agent browser actions attempted while the lease is operator-paused, operator-controlled, or releasing are refused or deferred, with zero interleaved agent and operator actions.
- **SC-003**: In 100% of normal release tests, a verified session checkpoint is captured before agent control returns, and resuming restores the same authenticated session and current page context.
- **SC-004**: In 100% of checkpoint-failure, disconnect, timeout, lease-expiry, and service-restart tests, the agent does not silently resume; the lease stays blocked or paused until an explicit operator action resolves it.
- **SC-005**: In 100% of authorization tests, cross-task, cross-lease, expired-lease, and unauthorized-operator takeover or control attempts are refused and leave the lease state unchanged.
- **SC-006**: In 100% of audit tests, every attempted and completed handoff transition has a corresponding audit event containing actor, task, lease, prior state, new state, timestamp, reason, and outcome.
- **SC-007**: An operator can complete a human-gated sign-in, CAPTCHA, MFA, or payment confirmation in one takeover session and resume the agent on the authenticated page without exporting credentials.
- **SC-008**: In 100% of secret-input tests, canary passwords, one-time codes, CAPTCHA responses, and payment details never appear in audit records, logs, UI history, or non-protected metadata while still reaching the page.
- **SC-009**: Operator pause, resume, and release actions are reflected in both operator and agent-visible status within 3 seconds of the transition in the acceptance test environment.
- **SC-010**: The operator interface reports connection loss, engine failure, stale view, checkpoint failure, and timeout honestly within 5 seconds; it never presents a disconnected or failed session as live and controllable.

## Assumptions

- The operator is authenticated through the existing Obsidra operator authentication and is authorized for the task that owns the lease; only the task owner or an authorized operator may view or control its lease.
- The feature reuses existing browser leases, supervised browser engines, isolated per-lease profiles, navigation and scope rules, approval handling, checkpoint storage, and audit infrastructure; it does not introduce a separate browser or identity system.
- Takeover is offered only for browser engines that can export and restore a restorable session checkpoint. Engines without that capability show takeover as unavailable until the capability is added.
- Single-controller operation is the default: one operator per lease at a time. Multi-operator collaboration, chat, or shared control is out of scope for this feature.
- Default operator idle timeout is 15 minutes and default maximum takeover duration is 60 minutes; both are configurable by the operator within deployment limits. Activity extends the idle timer up to the maximum.
- Existing agent approval and pause states remain authoritative. A lease awaiting an approval or blocked by an unresolved agent state must be cleared before takeover; takeover never approves, cancels, or bypasses an existing gate.
- Operator control actions are human-authorized actions, but they remain subject to the task's authorized scope, exclusion, egress, and browser safety rules. Existing flow-host allowances determine whether identity-provider or payment-host navigation is allowed.
- Session checkpoints are protected evidence: they may contain authentication cookies or storage and are therefore stored and accessed only under the lease's protected boundary, never exposed in ordinary UI, audit, logs, or agent output.
- The live view and control channel is intended for authorized testing only; it is not a general remote desktop feature and does not include mobile-device or operating-system control.
- Service restart ends any live view/control connection; the operator must re-establish an authorized view after restart, and the lease follows the fail-closed recovery behavior above.
- Existing benchmark thresholds, scoring rules, fixtures, and checklists are unchanged by this feature.
