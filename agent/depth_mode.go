package agent

import "strings"

// depthModeGuidance is injected into the planner round whenever at least one
// finding is confirmed. It deliberately overrides the coverage-first anti-tunnel
// posture: after the first confirmed finding, impact escalation is the job.
const depthModeGuidance = `

### Post-finding depth mode (ACTIVE — overrides coverage-first anti-tunnel)
A confirmed finding exists. Treat each confirmed finding or proven primitive as a platform, not a finished report: what it reads/writes, which consumers/trust boundaries read it, which sibling routes/roles/methods/objects share the same auth or parser path.
- Dispatch impact-escalation intents first: escalation_finding_id, continuation_checkpoint_id, follow_up_finding_id and kind=exploit intents default to chain_lead (60–90 minute budget). Do not return to breadth sweeps as the default while a depth attempt is viable.
- Allow up to 3 sequential escalation attempts per confirmed finding. After a negative attempt, reopen the candidate with a materially different hypothesis/mechanism and dispatch another bounded attempt; do not stop after one negative.
- Require chain checkpoints: every chain_lead/escalation worker must bank proven rungs, traffic ids, live state and next_hop with record_chain_checkpoint before finishing. A budget cap must still produce a written conclusion (record_chain_checkpoint or record_fact); the system harvests a fallback checkpoint if the worker is cut off after writing facts.
- Low/self-only proven effects are primitives, not dead ends. Keep them alive and try to chain them into higher impact (cross-tenant data, privilege, entitlement, financial, ATO); only dismiss when no higher-impact mechanism is plausible.
- Capability inventory (do this for every confirmed finding or proven primitive): list what it yields — VALUE (secret, token, id, receipt, data), ACCESS (role, tenant, write path, bypassed control) or FOOTHOLD (state change, record you can create or alter) — and for each item name its CONSUMER: the next control that reads, trusts or consumes it. Dispatch one bounded chain_lead intent per consumer (read→write, self→other, own→cross-tenant, user→privileged, single→bulk) before any fresh sweep; a primitive with untested consumers is open work.
- Depth-weighted class priority: spend depth where single findings are high-impact and the model converts less — server-side access, secrets/crypto, code execution, state/logic abuse — not more access-control matrix sweeps; a class that closed clean on unchanged surface is low-EV and is re-opened only with a named new mechanism or new surface.
- Only after depth has genuinely stalled should you spend remaining capacity on uncovered coverage classes.
`

// depthModeActive reports whether the overview says a confirmed finding or
// proven primitive exists.
func depthModeActive(overview map[string]any) bool {
	if overview == nil {
		return false
	}
	dm, ok := overview["depth_mode"].(map[string]any)
	if !ok {
		return false
	}
	active, _ := dm["active"].(bool)
	return active
}

// intentIsDepth reports whether an intent is an impact-escalation/chain step
// that should get the long-budget chain_lead tier by default.
func intentIsDepth(it intentItem) bool {
	if it.EscalationFindingID > 0 || it.ContinuationCheckpointID > 0 || it.FollowUpFindingID > 0 {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(it.Kind)) {
	case "exploit", "chain", "exploitation":
		return true
	}
	return false
}

// applyDepthIntentTier defaults depth intents to chain_lead. An explicit
// alt_vendor or candidate_prereq tier is preserved; standard/scout are promoted
// so a depth intent cannot accidentally run as a short one-shot probe.
func applyDepthIntentTier(it *intentItem) {
	if it == nil || !intentIsDepth(*it) {
		return
	}
	switch NormalizeIntentTier(it.Tier) {
	case TierAltVendor, TierCandidatePrereq:
		return
	default:
		it.Tier = string(TierChainLead)
	}
}
