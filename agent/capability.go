package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// The capability ledger records what the OPERATOR can now do to the target — an
// actor holding a verb over an object — not a permission granted to this agent.
// Scope, constraints and the intercept gate remain the agent's permission model.
// It exists so chain-building has durable state: a goal that needs a capability
// can see it as required, and a capability nobody proved cannot close that goal.

type capabilityPayload struct {
	Subtype      string   `json:"subtype"`
	Status       string   `json:"status"` // held | required | closed
	Holder       string   `json:"holder"`
	Verb         string   `json:"verb"`
	Object       string   `json:"object"`
	Precondition string   `json:"precondition,omitempty"`
	Evidence     string   `json:"evidence"`
	Confidence   string   `json:"confidence"`
	Verified     bool     `json:"verified"`
	CloseReason  string   `json:"close_reason,omitempty"`
	ProvingIDs   []int64  `json:"proving_ids,omitempty"`
	TrafficRefs  []string `json:"traffic_refs,omitempty"`
}

func isCapabilityNode(n *db.Node) (capabilityPayload, bool) {
	if n == nil || n.Kind != db.KindFact {
		return capabilityPayload{}, false
	}
	var p capabilityPayload
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != db.FactSubtypeCapability {
		return capabilityPayload{}, false
	}
	if p.Status == "" {
		p.Status = "held"
	}
	return p, true
}

func (t *ToolSet) recordCapability() actool.CoreTool {
	return t.writeExpTool("record_capability",
		"Record an exploitation capability in the capability ledger: a power the operator has obtained over the target (an actor can now do an action on an object), NOT a permission granted to you. status=held (acquired) | required (an open goal needs it) | closed (proven unreachable, needs close_reason). "+
			"A held capability is stored verified only when proving_ids (finding/fact node ids) or traffic_refs back it; an unverified capability cannot prove a goal. Also use it to state the capability a chain step needs (status=required) so the planner can dispatch the step that obtains it.",
		obj(map[string]any{
			"status":       map[string]any{"type": "string", "enum": []string{"held", "required", "closed"}, "description": "held (acquired), required (needed by an open goal), or closed (proven unreachable)"},
			"holder":       str("actor/principal holding or needing the capability (e.g. member_session, edge_peer, anonymous)"),
			"verb":         str("action verb (e.g. retire_cert, read_enrolment, impersonate_edge)"),
			"object":       str("target object/resource"),
			"precondition": str("optional precondition"),
			"evidence":     str("mandatory: observed evidence, or the goal requirement rationale for status=required"),
			"confidence":   map[string]any{"type": "string", "enum": []string{"observed", "inferred"}, "description": "mandatory confidence level"},
			"proving_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: finding/fact node IDs proving this capability"},
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "optional: related asset IDs"},
			"traffic_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "optional: proving traffic IDs"},
			"close_reason": str("required when status=closed"),
		}, "status", "holder", "verb", "object", "evidence", "confidence"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status       string            `json:"status"`
				Holder       string            `json:"holder"`
				Verb         string            `json:"verb"`
				Object       string            `json:"object"`
				Precondition string            `json:"precondition"`
				Evidence     string            `json:"evidence"`
				Confidence   string            `json:"confidence"`
				ProvingIDs   []json.RawMessage `json:"proving_ids"`
				AssetIDs     []json.RawMessage `json:"asset_ids"`
				TrafficRefs  []string          `json:"traffic_refs"`
				CloseReason  string            `json:"close_reason"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			status := strings.ToLower(strings.TrimSpace(a.Status))
			if status == "" {
				status = "held"
			}
			if status != "held" && status != "required" && status != "closed" {
				return actool.Errorf("status must be held, required, or closed"), nil
			}
			if strings.TrimSpace(a.Holder) == "" || strings.TrimSpace(a.Verb) == "" || strings.TrimSpace(a.Object) == "" {
				return actool.Errorf("holder, verb, and object are required"), nil
			}
			if strings.TrimSpace(a.Evidence) == "" || strings.TrimSpace(a.Confidence) == "" {
				return actool.Errorf("evidence and confidence are mandatory on a capability"), nil
			}
			if status == "closed" && strings.TrimSpace(a.CloseReason) == "" {
				return actool.Errorf("close_reason is required when status=closed"), nil
			}

			var validProving []int64
			for _, raw := range pidList(a.ProvingIDs) {
				n, err := t.ts.GetNodeWithSources(raw)
				if err != nil || n == nil || (n.Kind != db.KindFinding && n.Kind != db.KindFact) {
					return actool.Errorf(fmt.Sprintf("proving_id %d must be an existing finding or fact node", raw)), nil
				}
				validProving = append(validProving, raw)
			}
			// Only a HELD capability can be verified: a required one is a wish and a
			// closed one is a negative result.
			verified := status == "held" && (len(validProving) > 0 || len(a.TrafficRefs) > 0)

			p := map[string]any{
				"subtype":      db.FactSubtypeCapability,
				"status":       status,
				"holder":       strings.TrimSpace(a.Holder),
				"verb":         strings.TrimSpace(a.Verb),
				"object":       strings.TrimSpace(a.Object),
				"precondition": strings.TrimSpace(a.Precondition),
				"evidence":     strings.TrimSpace(a.Evidence),
				"confidence":   strings.TrimSpace(a.Confidence),
				"verified":     verified,
				"summary":      compactCapabilitySummary(status, a.Holder, a.Verb, a.Object, verified),
			}
			if status == "closed" {
				p["close_reason"] = strings.TrimSpace(a.CloseReason)
			}
			if len(validProving) > 0 {
				p["proving_ids"] = validProving
			}
			if len(a.TrafficRefs) > 0 {
				p["traffic_refs"] = a.TrafficRefs
			}
			author := capabilityAuthor(t.worker, t.ownerNode)
			id, err := t.ts.AddNode(db.KindFact, p, 0, "confirmed", author, pidList(a.AssetIDs))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.ownerNode > 0 {
				_ = t.ts.Link(t.ownerNode, db.RelDerivedFrom, id)
			}
			for _, provID := range validProving {
				_ = t.ts.Link(provID, db.RelDerivedFrom, id)
			}
			reopened := 0
			if status == "held" && verified && t.ts.DB() != nil && t.taskID > 0 {
				reopened, _ = t.ts.DB().ReopenEscalationsForNewCapability(t.taskID, fmt.Sprintf("%s %s %s", p["holder"], p["verb"], p["object"]), 3)
			}
			// Wake the planner immediately when a worker records a held/required capability
			// so cross-worker chaining happens in the very next planning round.
			if author == "worker" && (status == "held" || status == "required") {
				msg := fmt.Sprintf("[capability %s #%d] %s %s %s", status, id, p["holder"], p["verb"], p["object"])
				if reopened > 0 {
					msg += fmt.Sprintf(" (reopened %d prior finding escalation(s))", reopened)
				}
				switch {
				case t.notifyHint != nil:
					t.notifyHint([]string{msg})
				case t.notify != nil:
					t.notify()
				}
			}
			return jsonResult(map[string]any{
				"id": id, "status": status, "verified": verified, "reopened_escalations": reopened,
				"holder": p["holder"], "verb": p["verb"], "object": p["object"],
			})
		})
}

// capabilityAuthor determines the provenance label of a recorded capability.
// Planner.Plan sets ownerNode to the task's origin fact (> 0), so checking
// ownerNode alone mislabeled planner-authored capabilities as "worker".
func capabilityAuthor(worker string, ownerNode int64) string {
	if worker == "planner" || ownerNode <= 0 {
		return "planner"
	}
	return "worker"
}

// compactCapabilitySummary keeps the node readable in list_facts/recent_facts,
// where the payload summary is what the planner actually sees.
func compactCapabilitySummary(status, holder, verb, object string, verified bool) string {
	mark := ""
	if status == "held" {
		if verified {
			mark = " [verified]"
		} else {
			mark = " [unverified]"
		}
	}
	return fmt.Sprintf("capability %s: %s %s %s%s", status, strings.TrimSpace(holder), strings.TrimSpace(verb), strings.TrimSpace(object), mark)
}

// capabilityOverview groups the ledger for graph_overview so the planner can see
// what is already obtained, what a goal still needs, and what is out of reach.
func (t *ToolSet) capabilityOverview() (held, required, closed []map[string]any) {
	if t.ts == nil {
		return nil, nil, nil
	}
	nodes, err := t.ts.ListByKind(db.KindFact, 500)
	if err != nil {
		return nil, nil, nil
	}
	for _, n := range nodes {
		p, ok := isCapabilityNode(n)
		if !ok {
			continue
		}
		m := map[string]any{"id": n.ID, "holder": p.Holder, "verb": p.Verb, "object": p.Object, "verified": p.Verified}
		if p.Precondition != "" {
			m["precondition"] = p.Precondition
		}
		switch p.Status {
		case "required":
			required = append(required, m)
		case "closed":
			m["close_reason"] = p.CloseReason
			closed = append(closed, m)
		default:
			held = append(held, m)
		}
	}
	return held, required, closed
}

// ExtractedCapability is a high-signal exploitation primitive deterministically
// derived from an observed positive fact or confirmed finding. Auto-extraction
// ensures the capability ledger and chain_synthesizer receive real typed inputs
// even when models never call record_capability directly.
type ExtractedCapability struct {
	Holder string
	Verb   string
	Object string
}

var negativeCapabilityMarkers = []string{
	"not vulnerable", "no vulnerability", "not exploitable", "clean negative",
	"no ssrf", "no idor", "no xss", "no sqli", "no open redirect", "no cors",
	"no bypass", "cannot bypass", "ownership enforced", "access denied",
	"403 forbidden", "401 unauthorized", "blocked by waf", "payload filtered",
	"failed to ", "unable to ", "properly enforced", "rejected with 40",
	// Producer/provisioning/blocker negatives (observed in live hunts where blocked
	// auth/signup notes were falsely promoted into verified held capabilities):
	"is blocked", "still blocked", "blocked at ", "server-side disabled",
	"signup disabled", "signup is disabled", "is disabled", "could not be minted",
	"cannot be minted", "cannot mint", "cannot be executed", "no valid ",
	"no token", "no bearer", "still requires", "requires a bearer",
	"requires authentication", "user_does_not_exist", "account not found",
	"returns 400", "return 400", "returns 401", "return 401", "returns 403", "return 403",
	"untested", "not yet tested",
	// AG-1: a summary that says the attack was blocked (or that no callback
	// arrived) is a negative result even when filed as a finding.
	"blocked", "no oob", "no callback", "callback not received", "no callback received",
	"nothing arrived", "no hit recorded",
}

// strongNegativeMarkers appear in the detail/evidence as unambiguous
// statements that the probe produced nothing. Unlike the summary markers
// they must not fire on baseline quotes, so the set stays tiny: phrases that
// contradict the capability claim itself.
var strongNegativeMarkers = []string{
	"no oob callback", "no callback received", "callback not received",
	"nothing arrived", "no hit recorded", "no oob hit",
}

// ExtractHeldCapabilitiesFromText parses an observed positive fact or confirmed
// finding into zero or more typed held capabilities. Inferred facts and negative
// observations always return nil so dead ends never pollute the chain ledger.
func ExtractHeldCapabilitiesFromText(summary, detail, vulnClass, confidence string, isFinding bool) []ExtractedCapability {
	return extractHeldCapabilitiesForStatus(summary, detail, vulnClass, confidence, isFinding, "")
}

// extractHeldCapabilitiesForStatus is the status-aware variant: a finding
// whose triage status is not deliverable (pending, quarantined,
// needs_evidence, ...) mints no capabilities at all, however positive its
// text — with the triage agent on, every freshly filed finding is pending,
// and auto-recording verified caps from it poisoned the ledger before
// triage ever judged it (AG-1). An empty findingStatus means "unknown"
// (pure text extraction); facts ignore findingStatus entirely.
func extractHeldCapabilitiesForStatus(summary, detail, vulnClass, confidence string, isFinding bool, findingStatus string) []ExtractedCapability {
	if isFinding && findingStatus != "" && !db.DeliverableFindingStatus(findingStatus) {
		return nil
	}
	if !isFinding && strings.ToLower(strings.TrimSpace(confidence)) != "observed" {
		return nil
	}
	sumLow := strings.ToLower(strings.TrimSpace(summary))
	if sumLow == "" {
		return nil
	}
	// AG-1: negatives apply to findings too. Previously only facts were
	// screened, so any finding mentioning a class verb minted a verified
	// capability even when its own summary said the attack was blocked.
	for _, neg := range negativeCapabilityMarkers {
		if strings.Contains(sumLow, neg) {
			return nil
		}
	}

	fullText := summary + "\n" + detail
	low := strings.ToLower(fullText)
	for _, neg := range strongNegativeMarkers {
		if strings.Contains(low, neg) {
			return nil
		}
	}
	vc := db.NormalizeIntentClass(strings.TrimSpace(vulnClass))

	obj := "target"
	if hosts := extractDiscoveryClaimHosts(fullText); len(hosts) > 0 {
		obj = hosts[0]
	}

	var out []ExtractedCapability
	seen := map[string]bool{}
	add := func(holder, verb, object string) {
		key := holder + "|" + verb + "|" + object
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, ExtractedCapability{Holder: holder, Verb: verb, Object: object})
	}

	// 1. WAF / edge / parser differential bypass
	if strings.Contains(low, "waf bypass") || strings.Contains(low, "bypassed waf") ||
		strings.Contains(low, "bypassed edge") || strings.Contains(low, "..;/") ||
		strings.Contains(low, "path normalization") || strings.Contains(low, "403 bypass") ||
		vc == "request-smuggling" {
		add("attacker", "bypass_edge_or_waf", obj)
	}

	// 2. Acquired privileged role / bearer JWT / API key / session credential
	hasToken := strings.Contains(low, "bearer ") || strings.Contains(low, "jwt") ||
		strings.Contains(low, "api key") || strings.Contains(low, "session token") ||
		strings.Contains(low, "access token") || strings.Contains(low, "admin session") ||
		strings.Contains(low, "valid credential")
	tokenNegated := strings.Contains(low, "no valid ") ||
		strings.Contains(low, "no bearer") || strings.Contains(low, "no token") ||
		strings.Contains(low, "could not be minted") || strings.Contains(low, "still requires") ||
		strings.Contains(low, "blocked at ") || strings.Contains(low, "still blocked")
	// AG-1: being a finding is not an acquisition cue. Mentioning a
	// bearer/JWT produces no capability unless the text also says one was
	// actually obtained.
	tokenAcquired := strings.Contains(low, "extracted") || strings.Contains(low, "obtained") ||
		strings.Contains(low, "minted ") || strings.Contains(low, "leaked") ||
		strings.Contains(low, "captured") || strings.Contains(low, "harvested") ||
		strings.Contains(low, "received a ") || strings.Contains(low, "issued ") ||
		strings.Contains(low, "granted") || strings.Contains(low, "stolen") ||
		strings.Contains(low, "logged in as") || strings.Contains(low, "authenticated as") ||
		strings.Contains(low, "returned 200")
	if hasToken && tokenAcquired && !tokenNegated {
		holder := "authenticated_token"
		if strings.Contains(low, "admin session") || strings.Contains(low, "admin token") ||
			strings.Contains(low, "admin bearer") || strings.Contains(low, "admin jwt") ||
			strings.Contains(low, "logged in as admin") || strings.Contains(low, "superadmin") ||
			strings.Contains(low, "staff session") {
			holder = "admin_session"
		}
		add(holder, "authenticate", obj)
	}

	// 3. Client-side primitives (open redirect, CORS, postMessage, XSS)
	if vc == "open-redirect" || strings.Contains(sumLow, "open redirect") || strings.Contains(sumLow, "open-redirect") {
		add("attacker", "open_redirect", obj)
	}
	if vc == "cors" || (strings.Contains(sumLow, "cors") && (strings.Contains(low, "allow-credentials") || strings.Contains(low, "reflect"))) {
		add("attacker", "cors_read", obj)
	}
	if strings.Contains(low, "postmessage") && (isFinding || strings.Contains(low, "wildcard") || strings.Contains(low, "no origin check")) {
		add("attacker", "postmessage_control", obj)
	}
	if vc == "xss" || strings.Contains(sumLow, "stored xss") || strings.Contains(sumLow, "dom xss") || strings.Contains(sumLow, "reflected xss") || strings.Contains(sumLow, "self-xss") {
		add("attacker", "client_exec", obj)
	}

	// 4. Server-side / authorization primitives (SSRF, IDOR/BOLA, mass assignment, file read)
	if vc == "ssrf" || strings.Contains(sumLow, "ssrf") {
		add("attacker", "ssrf_fetch", obj)
	}
	if vc == "idor" || strings.Contains(sumLow, "cross-tenant") || strings.Contains(sumLow, "idor") || strings.Contains(sumLow, "bola") {
		add("attacker", "cross_tenant_access", obj)
	}
	if vc == "mass-assignment" || strings.Contains(sumLow, "mass assignment") || strings.Contains(sumLow, "privilege escalation") {
		add("attacker", "role_mutation", obj)
	}
	if vc == "path-traversal" || strings.Contains(sumLow, "arbitrary file read") || strings.Contains(sumLow, "path traversal") || strings.Contains(sumLow, "lfi") {
		add("attacker", "file_read", obj)
	}

	// 5. Class-agnostic entitlement, session, state-mutation, execution, and internal-surface primitives
	if vc == "payment-bypass" || vc == "business-logic" ||
		strings.Contains(sumLow, "payment bypass") || strings.Contains(sumLow, "billing bypass") ||
		strings.Contains(sumLow, "quota bypass") || strings.Contains(sumLow, "plan bypass") ||
		strings.Contains(sumLow, "paywall bypass") || strings.Contains(sumLow, "entitlement bypass") ||
		strings.Contains(sumLow, "free tier") && strings.Contains(sumLow, "bypass") {
		add("attacker", "entitlement_bypass", obj)
	}
	if vc == "oauth-oidc" || vc == "saml" || vc == "account-takeover" ||
		strings.Contains(sumLow, "session hijack") || strings.Contains(sumLow, "cookie") && (strings.Contains(sumLow, "stolen") || strings.Contains(sumLow, "forged") || strings.Contains(sumLow, "valid")) ||
		strings.Contains(sumLow, "saml") && strings.Contains(sumLow, "accepted") {
		add("attacker", "session_control", obj)
	}
	if vc == "race-condition" || vc == "bfla" || vc == "tenant-isolation" ||
		strings.Contains(sumLow, "double spend") || strings.Contains(sumLow, "race won") ||
		strings.Contains(sumLow, "unauthorized write") || strings.Contains(sumLow, "state mutation") {
		add("attacker", "state_mutation", obj)
	}
	if vc == "command-injection" || vc == "ssti" || vc == "deserialization" ||
		strings.Contains(sumLow, "code execution") || strings.Contains(sumLow, "rce") ||
		strings.Contains(sumLow, "template injection") {
		add("attacker", "code_execution", obj)
	}
	if vc == "prompt-injection" || strings.Contains(sumLow, "prompt injection") || strings.Contains(sumLow, "tool invocation") && strings.Contains(sumLow, "hijack") {
		add("attacker", "ai_tool_control", obj)
	}

	return out
}

// autoRecordCapabilities persists deduplicated verified held capabilities derived
// from a newly recorded observed fact or confirmed finding, and reopens matching
// escalation candidates automatically. Best-effort: never fails the primary write.
//
// AG-1: for findings the triage status is looked up and fail-closed — only a
// deliverable (confirmed/resolved/fixed/risk-accepted) finding auto-records.
// A freshly filed finding is pending in both triage modes, so at filing time
// this now records nothing from findings; the triage-confirmation path must
// re-drive auto-record once it marks a finding confirmed (server lane).
func (t *ToolSet) autoRecordCapabilities(provingNodeID int64, summary, detail, vulnClass, confidence string, isFinding bool, anchors []int64, trafficRefs []string) int {
	if t.ts == nil || provingNodeID <= 0 {
		return 0
	}
	// P0.4 evidence gate: keyword mentions in prose never mint verified
	// capabilities on their own. Auto-extraction runs only for deliverable
	// findings that carry real proof refs (traffic snapshots or artifact
	// receipts). Facts and unreferenced findings must record capabilities
	// explicitly via record_capability with proving_ids/traffic_refs.
	if !autoCapabilityProofEligible(isFinding, trafficRefs) {
		return 0
	}
	findingStatus := ""
	if isFinding {
		st, found, err := t.ts.FindingStatusForNode(provingNodeID)
		if err != nil || !found || !db.DeliverableFindingStatus(st) {
			return 0
		}
		findingStatus = st
	}
	caps := extractHeldCapabilitiesForStatus(summary, detail, vulnClass, confidence, isFinding, findingStatus)
	if len(caps) == 0 {
		return 0
	}
	held, _, _ := t.capabilityOverview()
	existing := map[string]bool{}
	for _, h := range held {
		key := fmt.Sprintf("%v|%v|%v", h["holder"], h["verb"], h["object"])
		existing[key] = true
	}
	added := 0
	for _, c := range caps {
		key := c.Holder + "|" + c.Verb + "|" + c.Object
		if existing[key] {
			continue
		}
		existing[key] = true
		p := map[string]any{
			"subtype":     db.FactSubtypeCapability,
			"status":      "held",
			"holder":      c.Holder,
			"verb":        c.Verb,
			"object":      c.Object,
			"evidence":    clipChainStr(summary, 240),
			"confidence":  "observed",
			"verified":    true,
			"proving_ids": []int64{provingNodeID},
			"summary":     compactCapabilitySummary("held", c.Holder, c.Verb, c.Object, true),
		}
		if len(trafficRefs) > 0 {
			p["traffic_refs"] = trafficRefs
		}
		id, err := t.ts.AddNode(db.KindFact, p, 0, "confirmed", "system", anchors)
		if err != nil {
			continue
		}
		_ = t.ts.Link(provingNodeID, db.RelDerivedFrom, id)
		added++
		if t.ts.DB() != nil && t.taskID > 0 {
			_, _ = t.ts.DB().ReopenEscalationsForNewCapability(t.taskID, fmt.Sprintf("%s %s %s", c.Holder, c.Verb, c.Object), 3)
		}
	}
	return added
}

// AutoRecordCapabilitiesForFinding re-drives capability auto-extraction for a
// finding whose triage status just became deliverable. Fresh filings are
// pending, so the filing-time auto-record intentionally records nothing
// (AG-1 fail-closed gate); the server triage-confirmation path calls this
// after marking a finding accepted. Best-effort: returns the count added.
func AutoRecordCapabilitiesForFinding(ts *db.ExplorationStore, taskID, provingNodeID int64, summary, detail, vulnClass string, proofRefs []string) int {
	if ts == nil || provingNodeID <= 0 {
		return 0
	}
	t := &ToolSet{ts: ts, taskID: taskID}
	return t.autoRecordCapabilities(provingNodeID, summary, detail, vulnClass, "observed", true, nil, proofRefs)
}

// autoCapabilityProofEligible is the P0.4 gate: only findings with at least one
// real proof reference may auto-mint capabilities. Facts (prose-only) never do.
func autoCapabilityProofEligible(isFinding bool, proofRefs []string) bool {
	return isFinding && len(proofRefs) > 0
}
