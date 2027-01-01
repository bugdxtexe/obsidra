package agent

import (
	"encoding/json"
	"strings"

	"obsidra/db"
)

// Worker role presets. A planner can attach one to an intent (add_intent.role);
// the worker then receives the role's code-owned contract in addition to the
// normal proof-first harness. Every role ends with a durable handoff and
// coverage notes so the next session does not repeat its work.
const (
	RoleSurfaceMapping        = "surface-mapping"
	RoleThreatModeling        = "threat-modeling"
	RoleCodeAudit             = "code-audit"
	RoleDynamicTesting        = "dynamic-testing"
	RoleCandidateVerification = "candidate-verification"
)

func normalizeIntentRole(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	switch s {
	case "", "none", "default":
		return ""
	case "surface-mapping", "surface-mapper", "surface_mapping", "surface":
		return RoleSurfaceMapping
	case "threat-modeling", "threat-modeler", "threat_modeling", "threat-model", "threat_model":
		return RoleThreatModeling
	case "code-audit", "code-auditor", "code_audit", "source-audit", "source_audit":
		return RoleCodeAudit
	case "dynamic-testing", "dynamic-tester", "dynamic_testing", "dynamic":
		return RoleDynamicTesting
	case "candidate-verification", "candidate-verifier", "candidate_verification", "verifier", "verification":
		return RoleCandidateVerification
	}
	return ""
}

func intentRole(intent *db.Node) string {
	if intent == nil || len(intent.Payload) == 0 {
		return ""
	}
	var p struct {
		Role string `json:"role"`
	}
	if json.Unmarshal(intent.Payload, &p) != nil {
		return ""
	}
	return normalizeIntentRole(p.Role)
}

const roleCommonContract = `

**Role contract (code-owned):** Read the intent, graph_overview, threat_model, list_surface, list_threats, list_findings, and relevant hunt_memory/recall_learnings before acting; do not repeat work already recorded. Before finishing, call record_fact with a concise handoff (what you did, what remains, next step), set_coverage for every surface entry you touched (status plus required note), and report only evidenced candidates via report_finding. Your silence is not evidence that a surface is clean.`

func rolePresetGuidance(role string) string {
	var body string
	switch normalizeIntentRole(role) {
	case RoleSurfaceMapping:
		body = `

**Role: surface-mapping.** You map what is reachable and how; you do not hunt vulnerabilities in this role.
- Enumerate entry points from specs (OpenAPI/GraphQL/sitemaps), client code/JS bundles, route tables, controllers/handlers, CLI entry points and careful low-volume requests. Prefer reading over probing.
- Call upsert_surface_entry once per endpoint/entry point: HTTP method+path (or URL) with params and their locations (query/body/path/header/cookie), or code file+symbol; set auth only when observed (otherwise unknown); add tags/notes for verified facts.
- Link each entry to the threat_model rows that expose it (` + "`elements`" + `) and to any relevant threat keys. Leave coverage_status untested until you actually exercise the entry; use set_coverage with a note when you do.
- If you notice a concrete vulnerability with evidence, check search/list_findings first and report it with report_finding; otherwise record it in notes/record_fact for the next role.`
	case RoleThreatModeling:
		body = `

**Role: threat-modeling.** Build and refine the target model and STRIDE threats that testers work from.
- Read threat_model, list_surface and list_threats first; extend/correct instead of starting over. Record actors, assets, trust boundaries, flows and trigger conditions with record_threat_model (reuse the same key to update).
- For each flow/element crossing a boundary or holding an asset, create real STRIDE threats with upsert_threat (spoofing, tampering, repudiation, information_disclosure, denial_of_service, elevation_of_privilege), linked to the target model key, relevant surface_refs and findings. Record real attack scenarios, likelihood/impact and mitigations; leave unknowns empty rather than guessing.
- Use set_threat_status with a note as work progresses (identified -> needs_test -> tested -> mitigated). Accepting risk is a human decision; do not mark a threat mitigated without evidence that a control works.
- If you find a concrete vulnerability with evidence, report it with report_finding rather than burying it in the threat model.`
	case RoleCodeAudit:
		body = `

**Role: code-audit.** Read the repository/source targets for vulnerabilities and report only what the code supports.
- Trace each candidate from source of untrusted input through the missing/wrong control to the dangerous sink; check middleware, wrappers, framework defaults, validation/encoding/parameterization before concluding.
- Prioritize components crossing trust boundaries, authentication/authorization, secrets, files, serialization, queries and outbound requests. Record the entry point with upsert_surface_entry and mark coverage tested with a note saying what you read.
- Do not execute untrusted repository code or run the app against remote systems from this role. Report a candidate only with exact code excerpts (file/line) and a realistic reachable path; attach evidence and link the finding/surface/threat ids.`
	case RoleDynamicTesting:
		body = `

**Role: dynamic-testing.** Exercise running in-scope targets carefully and report reproducible candidates with evidence.
- Read the scope and surface entries first; start with untested entries and threats marked needs_test. Test one entry point at a time: form a falsifiable hypothesis, send the smallest request that tests it, hold everything else constant, and include a baseline/negative control.
- Keep volume low: no brute forcing, no load, no destructive actions, no real user data beyond what the test needs. Use the recording proxy so every decisive exchange has a real traffic/flow id; cite those ids in report_finding traffic_refs and evidence.
- Set coverage_status in_progress/tested with a note saying what you tried via set_coverage; update linked threats with set_threat_status and a note. A reflected string is not XSS until execution is shown; a differing response is not injection until the effect is shown. Distinguish observed from inferred.`
	case RoleCandidateVerification:
		body = `

**Role: candidate-verification.** Independently verify one named candidate/finding; do not trust the earlier evidence.
- Read the candidate's claim, locations, evidence and linked surface/threat rows. Identify exactly what must be true (input, missing control, effect) and reproduce from scratch using the steps; if incomplete, work out the missing steps.
- Try to disprove it too: look for a control the reporter missed, a configuration that prevents it, or a precondition making it unreachable. Keep tests minimal, in scope, non-destructive and low-volume.
- Attach what you did to the finding with bind_finding_traffic/traffic_refs and evidence (exact requests/responses or code/output, secrets redacted). Conclude explicitly: reproduced, partially reproduced (say what differs), not reproduced (say what you tried), or cannot be tested (say what is missing), with confidence and severity if it differs.
- Update set_coverage and set_threat_status with notes. Do not report a new candidate for the same thing; leave the candidate open unless asked to triage it.`
	default:
		return ""
	}
	return body + roleCommonContract
}
