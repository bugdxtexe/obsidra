package server

import (
	"log"
	"strings"
)

// upgradeTriagerEvidenceWorkflow makes the reviewer able to finish the job the acceptance
// gate demands. Live findings sat in needs_review because accepted requires POE L3+ bound
// evidence, the task's HTTP exchanges were not captured/bound, and the triager neither knew
// about bind_reviewer_evidence nor how to obtain a captured proof. This one-shot upgrade
// binds the reviewer tools and appends the evidence procedure to the seeded prompt.
func (s *Server) upgradeTriagerEvidenceWorkflow() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_evidence_workflow_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		s.upgradeTriagerOwnerAdversarialCheck()
		return
	}
	pg := s.m.pg
	if err := pg.AddAgentToToolBinding("triager", []string{"bind_reviewer_evidence", "traffic_search", "traffic_get"}); err != nil {
		log.Printf("[triager] binding evidence tools: %v", err)
	}
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "bind_reviewer_evidence") {
			addition := "\n\n### Bind the proof evidence before accepted\nA finding is accepted only when the host can verify bound evidence (POE L3+). This is how you satisfy it:\n1. get_finding_traffic(finding_id): if a proof/verification binding already exists, read it and use its evidence_version.\n2. If there is no binding: traffic_search(host=<the affected host>, url_contains=<the path/parameter>); traffic_get the candidate exchanges; then bind the ones that genuinely prove the finding with bind_reviewer_evidence(finding_id=<standalone finding id>, traffic_refs=[{traffic_id, role:'proof'}, ...]). Use role 'baseline' for a negative control so the proof reaches L4 when one exists.\n3. If the capture is missing or does not contain the decisive response: reproduce that ONE request through the recording proxy (export HTTP_PROXY=http://127.0.0.1:8788 HTTPS_PROXY=http://127.0.0.1:8788; then curl -i the exact request), run traffic_search again, and bind the new exchange. Reproduce only the decisive path and its control; do not start a new hunt, scan, or broaden scope.\n4. Only then write update_finding_report(..., evidence_version=<read version>, evidence_quotes=[exact lines copied from the bound response]) and set_finding_triage(accepted). If evidence still cannot be bound after one reproduction attempt, use needs_evidence and list exactly what is missing - never accepted without POE L3+."
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+addition, "evidence binding workflow for reviewer acceptance", "system"); err != nil {
				log.Printf("[triager] appending the evidence workflow: %v", err)
				return
			}
			log.Printf("[triager] appended evidence-binding workflow to the triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
	s.upgradeTriagerOwnerAdversarialCheck()
}

// upgradeTriagerOwnerAdversarialCheck strengthens the EXISTING triager agent
// directly (zero extra reviewer agents, zero extra LLM turns) with an explicit
// component-owner sanity check before accepting any finding.
func (s *Server) upgradeTriagerOwnerAdversarialCheck() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_owner_adversarial_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		s.upgradeTriagerHostileGateV2()
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "Adversarial component-owner check") {
			addition := "\n\n### Adversarial component-owner check (before accepted)\nBefore calling set_finding_triage(accepted), briefly challenge the finding as the engineer who owns this component:\n1. Intended behavior / public resource: is the exposed data or action intentionally public or designed for the caller's own account (self-only impact)?\n2. Decoy / soft-404 / canary: does the proof genuinely cross a server-side security boundary, or is it a decoy/echo/client-only check?\n3. Negative control: for authz/IDOR/CSRF/bypass findings, does a bound baseline/control exchange prove the boundary actually held for an unauthorized or normal request?\nIf any of those fail, do NOT accept — triage as quarantined (intended/unpaid/false positive) or needs_evidence with the exact missing control."
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+addition, "add component-owner adversarial check to existing triager", "system"); err != nil {
				log.Printf("[triager] appending component-owner check: %v", err)
				return
			}
			log.Printf("[triager] appended component-owner adversarial check to the existing triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
	s.upgradeTriagerHostileGateV2()
}

const triagerHostileGateV2Addition = `

### Hostile pre-submit gates (mandatory before accepted or duplicate)
1. **Owned-test-account trap & prerequisite_ledger**: Owning test accounts A and B is a test harness, NEVER an attacker capability. For every IDOR / cross-tenant / victim-targeting finding, verify BOTH (a) broken authorization AND (b) attacker-reachable acquisition of the victim identifier/token/state (sequential/predictable ID or a leak reachable from attacker A or unauth). Copying a victim UUIDv4/token from Account B's own dashboard proves (a) only and is ZERO evidence for (b). Separate production-realistic attacker delivery from harness-only actions (DevTools/CDP/copied-B values). Pass ` + "`prerequisite_ledger`" + ` to ` + "`set_finding_triage`" + `: any ` + "`not_reachable`" + ` or ` + "`blocked`" + ` row blocks ` + "`accepted`" + ` — if untested acquisition paths remain, set ` + "`needs_evidence`" + ` naming the exact missing prerequisite and sources to hunt (CANDIDATE prerequisite-first).
2. **Mandatory business_intent & Self-only state gate**: Never guess "intended behavior" from intuition — check official product docs, public UI, and sibling endpoint controls, then pass ` + "`business_intent`" + ` (` + "`security_bug`" + ` | ` + "`intended_but_overexposed`" + ` | ` + "`intended_behavior`" + ` | ` + "`unclear`" + `). Reject self-only state bypasses (modifying your own cart, profile, KYC draft, or pending flag) unless a downstream trust consumer grants unauthorized entitlement, financial, or cross-user impact.
3. **Researcher submission floors (preserve honest technical severity, reject below floor)**:
   - Pure DoS / account lockout / flooding without independent non-DoS impact -> ` + "`quarantined`" + `.
   - SSRF -> final proven impact must reach High/Critical (external-only or blind-ping Medium SSRF without internal/IMDS/file/service impact -> ` + "`quarantined`" + ` as below SSRF floor, or ` + "`needs_evidence`" + ` if internal reach is untested).
   - Login CSRF / attacker-account session-swap -> never label ATO; require proven Medium+ post-swap victim consequence.
   - Rate-limit / lockout / X-Forwarded-For bypass -> hardening miss (` + "`quarantined`" + `) unless carried to actual compromise OR unthrottled guessing extracts low-entropy redeemable value (gift cards/vouchers/coupons).
   - Exposed credentials -> require minimal liveness + negative control + safe no-payload authority probes (capability ceilings, namespace/wildcard attach, denied-op controls, owned-object exercise); liveness alone does not prove Medium impact.
4. **Triager-ready report compression**: Target 500-1,000 words (hard cap 1,500). Open Reproduction with the runnable fastest proof. Strip laboratory metadata (dates, byte counts, hashes, test history) from Summary and Impact.
5. **Root-cause duplicate convergence**: When marking ` + "`duplicate`" + `, pass ` + "`material_contribution`" + ` (` + "`none`" + ` | ` + "`strengthens_canonical`" + ` | ` + "`distinct_security_boundary`" + `). Use ` + "`strengthens_canonical`" + ` with ` + "`unique_material_facts`" + ` whenever a duplicate proves stronger severity, delivery, or scope so the canonical report gets upgraded.`

// upgradeTriagerHostileGateV2 appends the evidence-backed hostile pre-submit
// gates (Owned-Test-Account Trap, Business-Intent & Self-Only gate, Researcher
// submission floors, report compression, and P10 duplicate convergence) once to
// existing triager prompts.
func (s *Server) upgradeTriagerHostileGateV2() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_hostile_gate_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		s.upgradeTriagerReadinessTool()
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "Owned-test-account trap") {
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+triagerHostileGateV2Addition, "add hostile pre-submit gates and P10 duplicate convergence", "system"); err != nil {
				log.Printf("[triager] appending hostile pre-submit gate v2: %v", err)
				return
			}
			log.Printf("[triager] appended hostile pre-submit gates v2 to triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
	s.upgradeTriagerReadinessTool()
}

// upgradeTriagerReadinessTool binds the read-only check_submission_readiness
// tool to the existing triager agent once on startup.
func (s *Server) upgradeTriagerReadinessTool() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_readiness_tool_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" {
		if err := s.m.pg.AddAgentToToolBinding("triager", []string{"check_submission_readiness"}); err != nil {
			log.Printf("[triager] binding check_submission_readiness: %v", err)
			return
		}
		_ = s.m.pg.SetSetting(flag, "true")
		log.Printf("[triager] bound check_submission_readiness to triager")
	}
	s.upgradeTriagerAccessControlFloor()
}

const triagerAccessControlFloorV3Addition = `

### Lead-to-finding rule and access-control floor (code-owned)
- **A demonstrated effect is a finding in its own right.** Grade a lead by reportability, never by whether it produced a new finding: "negative for a new finding" is not a quarantine reason and not a reason to drop a proven effect.
- **Access-control classes sit below the Medium floor.** For IDOR/BOLA, BFLA, authz/auth-bypass, tenant-isolation and privilege-escalation findings the submission floor is one step below the configured floor (default Medium -> Low; settings.submission_floor_min_severity can lower it further). A proven cross-tenant read or state change at honest Low severity is recorded at that severity (update_finding_report + set_finding_triage accepted) instead of being quarantined as "below floor". check_submission_readiness already reflects the effective floor.
- **Quarantine a proven access-control break only when the boundary did not actually hold** (the control shows the request was authorised or intended) or the impact is purely self-only with no cross-user effect. A real Low finding stays in the record for the operator; it is not a false positive.
- When a lead survives its controls, file it at honest severity even if the full chain was not completed - say what the proof does not show in the report.`

// upgradeTriagerAccessControlFloor appends the lead-to-finding rule and the
// lowered access-control submission floor to the existing triager prompt once.
func (s *Server) upgradeTriagerAccessControlFloor() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_access_control_floor_v3"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "Lead-to-finding rule and access-control floor") {
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+triagerAccessControlFloorV3Addition, "add lead-to-finding rule and lowered access-control submission floor", "system"); err != nil {
				log.Printf("[triager] appending access-control floor v3: %v", err)
				return
			}
			log.Printf("[triager] appended lead-to-finding rule and access-control floor to triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
}

// deCTFTriagerWording rewrites the CTF-flavoured sentence that older triager
// prompt versions carry (the lead-to-finding paragraph appended before the
// wording was made target-agnostic) into the current code-default sentence.
// Pure so the rewrite can be tested without a database; returns changed=false
// when the prompt already carries the generic wording (or was edited).
func deCTFTriagerWording(cur string) (string, bool) {
	old := `- **A demonstrated effect is a finding whether or not it returned a flag/proof token.** Grade a lead by reportability, never by whether it produced a new flag: "negative for a new flag" is not a quarantine reason and not a reason to drop a proven effect.`
	new := `- **A demonstrated effect is a finding in its own right.** Grade a lead by reportability, never by whether it produced a new finding: "negative for a new finding" is not a quarantine reason and not a reason to drop a proven effect.`
	if strings.Contains(cur, old) {
		return strings.ReplaceAll(cur, old, new), true
	}
	// Intermediate wording ("produced a proof token") from the first de-CTF pass.
	mid := `- **A demonstrated effect is a finding whether or not it produced a proof token.** Grade a lead by reportability, never by whether it produced a new finding: "negative for a new finding" is not a quarantine reason and not a reason to drop a proven effect.`
	if strings.Contains(cur, mid) {
		return strings.ReplaceAll(cur, mid, new), true
	}
	return cur, false
}

// upgradeTriagerPromptDeCTF rewrites the CTF wording in the live triager prompt
// once (new prompt version, updated_by=system), so old DBs match the generic
// code default. Marker-gated; a prompt without the old sentence is untouched.
func (s *Server) upgradeTriagerPromptDeCTF() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_prompt_dectf_wording_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }()
	pg := s.m.pg
	a, err := pg.GetAgentByKey("triager")
	if err != nil || a == nil {
		return
	}
	cur, err := pg.CurrentPrompt(a.ID)
	if err != nil {
		return
	}
	next, changed := deCTFTriagerWording(cur)
	if !changed {
		return
	}
	if _, err := pg.SavePrompt(a.ID, next, "de-CTF wording: demonstrated effect is a finding in its own right", "system"); err != nil {
		log.Printf("[triager] rewriting CTF wording in prompt: %v", err)
		return
	}
	log.Printf("[triager] rewrote CTF wording in triage prompt (de-CTF, one-shot)")
}

// triagerFeedbackCVSSAddition is appended to the existing triager prompt once:
// the reviewer must leave a concrete suggested_next_test on non-accepted
// verdicts and structured CVSS v3.1 fields on accepted ones (see
// triage_tools.go set_finding_triage).
const triagerFeedbackCVSSAddition = `

### Structured triage output (feedback + CVSS, code-owned)
- needs_evidence: pass missing_evidence (the exact proof items) AND suggested_next_test — one concrete bounded next test the planner can dispatch (which surface/parameter, which request, what observation would prove or disprove it). The host writes both into the planner's triage_feedback block next round.
- quarantined: pass suggested_next_test only when a materially different, bounded test could still turn this lead into a finding (a new mechanism or evidence source, not a retry of the same claim); otherwise leave it empty. Quarantined feedback is also surfaced to the planner so the claim is closed, not silently dropped.
- accepted: pass structured CVSS v3.1 fields — cvss_vector (base vector, e.g. AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N), cvss_score (0.0-10.0), cvss_band (critical 9.0-10.0 | high 7.0-8.9 | medium 4.0-6.9 | low 0.1-3.9; must match the score) and cvss_reasoning (why these metrics, and the delta vs the severity the reporter claimed). The host stores them with the finding and records the delta against the reported severity; accepted is refused without them.`

// upgradeTriagerFeedbackCVSS appends the triage-feedback + structured-CVSS
// paragraph to the existing triager prompt once (new prompt version, system
// actor). Marker-gated: a prompt that already carries the paragraph is untouched.
func (s *Server) upgradeTriagerFeedbackCVSS() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	const flag = "triager_feedback_cvss_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	pg := s.m.pg
	if a, err := pg.GetAgentByKey("triager"); err == nil && a != nil {
		if cur, err := pg.CurrentPrompt(a.ID); err == nil && !strings.Contains(cur, "Structured triage output (feedback + CVSS") {
			if _, err := pg.SavePrompt(a.ID, strings.TrimSpace(cur)+triagerFeedbackCVSSAddition, "add structured triage feedback and CVSS v3.1 output to existing triager", "system"); err != nil {
				log.Printf("[triager] appending triage feedback + CVSS guidance: %v", err)
				return
			}
			log.Printf("[triager] appended structured triage feedback + CVSS v3.1 guidance to the triage prompt")
		}
	}
	_ = pg.SetSetting(flag, "true")
}
