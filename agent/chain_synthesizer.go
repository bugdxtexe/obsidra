package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

// chainOppID builds a collision-free opportunity ID from the full identity of
// both chain halves (AG-8): prefix plus a short hash of every identifying
// part, so two real chains that share a verb/object/holder fragment never
// collide and silently drop each other.
func chainOppID(prefix string, parts ...any) string {
	h := sha256.New()
	for _, p := range parts {
		fmt.Fprintf(h, "%v\x00", p)
	}
	return prefix + "-" + hex.EncodeToString(h.Sum(nil)[:6])
}

// ChainOpportunity is a deterministic, ranked multi-hop escalation candidate linking a
// held primitive or finding (Step 1 postcondition) to a concrete target consumer,
// capability gate, or complementary primitive (Step 2 precondition).
type ChainOpportunity struct {
	ID             string `json:"id"`
	Pattern        string `json:"pattern"`
	Score          int    `json:"ev_score"`
	ExpectedImpact string `json:"expected_impact"`
	Step1          string `json:"step1_primitive"`
	Step2          string `json:"step2_consumer"`
	Action         string `json:"recommended_test"`
}

// ChainSynthesisInput collects the compact structured state from a task's exploration
// graph, canonical surface, capability ledger, and traffic gates.
type ChainSynthesisInput struct {
	HeldCapabilities     []map[string]any
	RequiredCapabilities []map[string]any
	Findings             []*db.Node
	Facts                []*db.Node
	Hints                []*db.Node
	CapabilityGates      []db.CapabilityGateRow
	Routes               []db.CanonicalRoute
}

// SynthesizeChainOpportunities pairs non-reportable primitives, Low/Medium findings,
// held capabilities, and target consumers/gates into ranked top-EV multi-hop chain
// candidates (capped at maxOut, default 8). Pure, deterministic, zero LLM calls.
func SynthesizeChainOpportunities(in ChainSynthesisInput, maxOut int) []ChainOpportunity {
	if maxOut <= 0 || maxOut > 20 {
		maxOut = 8
	}

	var out []ChainOpportunity
	seen := map[string]bool{}
	add := func(opp ChainOpportunity) {
		if opp.ID == "" || seen[opp.ID] {
			return
		}
		seen[opp.ID] = true
		out = append(out, opp)
	}

	// Build fast signal indexes from routes, facts, hints, findings, and capabilities.
	var oauthRoutes, mutatingRoutes, adminRoutes, internalRoutes []string
	for _, r := range in.Routes {
		methodLabel := db.CanonicalMethodLabel(r.Method)
		full := strings.TrimSpace(methodLabel + " " + r.Authority + r.PathTemplate)
		lowP := strings.ToLower(r.PathTemplate)
		lowA := strings.ToLower(r.Authority)
		m := methodLabel
		if (strings.Contains(lowP, "oauth") || strings.Contains(lowP, "authorize") || strings.Contains(lowP, "callback") || strings.Contains(lowP, "sso") || strings.Contains(lowP, "oidc")) && len(oauthRoutes) < 3 {
			oauthRoutes = append(oauthRoutes, full)
		}
		if (m == "POST" || m == "PUT" || m == "PATCH" || m == "DELETE") &&
			(strings.Contains(lowP, "admin") || strings.Contains(lowP, "role") || strings.Contains(lowP, "member") ||
				strings.Contains(lowP, "invite") || strings.Contains(lowP, "token") || strings.Contains(lowP, "key") ||
				strings.Contains(lowP, "billing") || strings.Contains(lowP, "transfer") || strings.Contains(lowP, "password") ||
				strings.Contains(lowP, "email") || strings.Contains(lowP, "mfa")) && len(mutatingRoutes) < 4 {
			mutatingRoutes = append(mutatingRoutes, full)
		}
		if (strings.Contains(lowP, "admin") || strings.Contains(lowP, "internal") || strings.Contains(lowP, "staff") || strings.Contains(lowP, "manage") || strings.Contains(lowA, "admin") || strings.Contains(lowA, "internal")) && len(adminRoutes) < 3 {
			adminRoutes = append(adminRoutes, full)
		}
		if (strings.Contains(lowA, "internal") || strings.Contains(lowA, "staging") || strings.Contains(lowA, "dev") || strings.Contains(lowP, "graphql") || strings.Contains(lowP, "grpc")) && len(internalRoutes) < 3 {
			internalRoutes = append(internalRoutes, full)
		}
	}

	// Extract primitive snippets from held capabilities, non-critical findings, facts, and JS mining hints.
	type prim struct {
		source string
		layer  string // client|auth|data|server|infra|business
		kind   string // redirect|cors|postmessage|xss|ssrf|path_norm|info_leak|token_cred|role_write|cloud_bucket
		text   string
	}
	var prims []prim
	classifyText := func(source, text string) {
		low := strings.ToLower(text)
		// AG-8: negative results mint no primitives. "No XSS found" used to
		// synthesize an XSS chain at top score; reuse the capability
		// ledger's negative markers so a dead end can never feed a chain.
		for _, neg := range negativeCapabilityMarkers {
			if strings.Contains(low, neg) {
				return
			}
		}
		for _, neg := range strongNegativeMarkers {
			if strings.Contains(low, neg) {
				return
			}
		}
		// Use independent checks (not switch) so a multi-lead JS mining hint or
		// fact carrying both postMessage + cloud-storage + secrets registers each primitive.
		if strings.Contains(low, "open redirect") || strings.Contains(low, "open-redirect") || strings.Contains(low, "unvalidated redirect") {
			prims = append(prims, prim{source: source, layer: "client", kind: "redirect", text: text})
		}
		if strings.Contains(low, "cors") && (strings.Contains(low, "reflect") || strings.Contains(low, "wildcard") || strings.Contains(low, "credentials") || strings.Contains(low, "allow-origin")) {
			prims = append(prims, prim{source: source, layer: "client", kind: "cors", text: text})
		}
		if strings.Contains(low, "postmessage-listener") || strings.Contains(low, "postmessage-wildcard") || strings.Contains(low, "postmessage") {
			prims = append(prims, prim{source: source, layer: "client", kind: "postmessage", text: text})
		}
		if strings.Contains(low, "self-xss") || strings.Contains(low, "dom-xss") || strings.Contains(low, "stored xss") || strings.Contains(low, "reflected xss") || strings.Contains(low, "html injection") || strings.Contains(low, "xss") {
			prims = append(prims, prim{source: source, layer: "client", kind: "xss", text: text})
		}
		if strings.Contains(low, "ssrf") || strings.Contains(low, "server-side request") || strings.Contains(low, "webhook") {
			prims = append(prims, prim{source: source, layer: "server", kind: "ssrf", text: text})
		}
		if strings.Contains(low, "..;/") || strings.Contains(low, "path normalization") || strings.Contains(low, "parser differential") || strings.Contains(low, "smuggling") || strings.Contains(low, "desync") {
			prims = append(prims, prim{source: source, layer: "server", kind: "path_norm", text: text})
		}
		if strings.Contains(low, "cloud-storage") || strings.Contains(low, "s3.amazonaws.com") || strings.Contains(low, "storage.googleapis.com") || strings.Contains(low, "blob.core.windows.net") {
			prims = append(prims, prim{source: source, layer: "infra", kind: "cloud_bucket", text: text})
		}
		if strings.Contains(low, "bearer") || strings.Contains(low, "jwt") || strings.Contains(low, "api key") || strings.Contains(low, "session token") || strings.Contains(low, "credential") || strings.Contains(low, "secrets(") {
			prims = append(prims, prim{source: source, layer: "auth", kind: "token_cred", text: text})
		}
		if strings.Contains(low, "leak") || strings.Contains(low, "enumerat") || strings.Contains(low, "oracle") || strings.Contains(low, "idor") || strings.Contains(low, "disclos") {
			prims = append(prims, prim{source: source, layer: "data", kind: "info_leak", text: text})
		}
	}

	for _, c := range in.HeldCapabilities {
		desc := fmt.Sprintf("cap#%v (%v %v %v)", c["id"], c["holder"], c["verb"], c["object"])
		classifyText(desc, desc)
		prims = append(prims, prim{source: desc, layer: "auth", kind: "held_cap", text: desc})
	}
	for _, f := range in.Findings {
		var p struct {
			Summary   string `json:"summary"`
			Severity  string `json:"severity"`
			VulnClass string `json:"vulnclass"`
			Status    string `json:"status"`
		}
		_ = json.Unmarshal(f.Payload, &p)
		sev := strings.ToLower(strings.TrimSpace(p.Severity))
		if sev == "critical" {
			continue // already maximum severity
		}
		// AG-8: a finding whose triage status is known and not deliverable
		// (pending/quarantined/rejected/...) feeds no chains and no Stage-C
		// pass. Empty status = unknown (pure input fixtures), allowed.
		if st := strings.ToLower(strings.TrimSpace(p.Status)); st != "" && !db.DeliverableFindingStatus(st) {
			continue
		}
		classifyText(fmt.Sprintf("finding#%d (%s/%s)", f.ID, sev, p.VulnClass), p.VulnClass+" "+p.Summary)
		if sev == "medium" {
			add(ChainOpportunity{
				ID:             fmt.Sprintf("stage-c-scale-%d", f.ID),
				Pattern:        "stage_c_medium_scale_pass",
				Score:          83,
				ExpectedImpact: "High / Critical via Scale, Cross-Tenant Reach, or Zero-Interaction Delivery",
				Step1:          fmt.Sprintf("finding#%d (medium/%s): %s", f.ID, p.VulnClass, clipChainStr(p.Summary, 140)),
				Step2:          "Stage C scale & pairwise pass",
				Action:         "Test whether this confirmed Medium scales into High/Critical: can it be repeated at volume, cross tenant boundaries, reach bulk PII/financial impact, drop victim interaction, or supply a precondition for another confirmed/partial lead?",
			})
		}
	}
	for _, h := range in.Hints {
		var p struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(h.Payload, &p)
		if p.Text != "" {
			classifyText(fmt.Sprintf("hint#%d", h.ID), p.Text)
		}
	}
	for _, fact := range in.Facts {
		var p struct {
			Summary string `json:"summary"`
			Subtype string `json:"subtype"`
		}
		_ = json.Unmarshal(fact.Payload, &p)
		if p.Subtype == db.FactSubtypeCapability || p.Summary == "" {
			continue
		}
		classifyText(fmt.Sprintf("fact#%d", fact.ID), p.Summary)
	}

	// 1. Direct Held Capability <-> Required Capability or Capability Gate match (EV: 95).
	for _, held := range in.HeldCapabilities {
		heldText := strings.ToLower(fmt.Sprintf("%v %v %v", held["holder"], held["verb"], held["object"]))
		heldLabel := fmt.Sprintf("cap#%v: %v %v %v", held["id"], held["holder"], held["verb"], held["object"])
		for _, req := range in.RequiredCapabilities {
			reqText := strings.ToLower(fmt.Sprintf("%v %v %v", req["holder"], req["verb"], req["object"]))
			if tokensOverlap(heldText, reqText) || verbObjectOverlap(held, req) {
				add(ChainOpportunity{
					ID:             chainOppID("cap-req", held["id"], held["holder"], held["verb"], held["object"], req["id"], req["holder"], req["verb"], req["object"]),
					Pattern:        "held_capability_satisfies_required_step",
					Score:          95,
					ExpectedImpact: "Critical / Goal-Advancing Chain",
					Step1:          heldLabel,
					Step2:          fmt.Sprintf("required cap#%v: %v %v %v", req["id"], req["holder"], req["verb"], req["object"]),
					Action:         "Consume the held capability directly against the required step's endpoint and verify whether the protected action succeeds end-to-end.",
				})
			}
		}
		for _, gate := range in.CapabilityGates {
			gateText := strings.ToLower(gate.GateCode + " " + gate.Principal + " " + gate.URLTemplate)
			if tokensOverlap(heldText, gateText) || capMatchesGateHost(held, gate) {
				add(ChainOpportunity{
					ID:             chainOppID("cap-gate", held["id"], held["holder"], held["verb"], held["object"], gate.Host, gate.GateCode, gate.Method, gate.URLTemplate, gate.Principal),
					Pattern:        "held_capability_unlocks_gate",
					Score:          93,
					ExpectedImpact: "High / Critical Authorization Escalation",
					Step1:          heldLabel,
					Step2:          fmt.Sprintf("gate %q on %s %s (%s)", gate.GateCode, gate.Method, gate.URLTemplate, gate.Host),
					Action:         "Replay the gated endpoint using the held capability/principal and compare against the denied baseline.",
				})
			}
		}
	}

	// 2. Primitive x Consumer high-EV bug-bounty chain patterns.
	for _, pr := range prims {
		clipStep1 := clipChainStr(pr.source+": "+pr.text, 160)
		switch pr.kind {
		case "redirect", "postmessage", "cors":
			if len(oauthRoutes) > 0 {
				add(ChainOpportunity{
					ID:             chainOppID("oauth-ato-"+pr.kind, pr.source, pr.text),
					Pattern:        pr.kind + "_to_oauth_token_theft",
					Score:          91,
					ExpectedImpact: "Critical Account Takeover (OAuth code/token theft)",
					Step1:          clipStep1,
					Step2:          "OAuth/SSO routes: " + strings.Join(oauthRoutes, ", "),
					Action:         "Test chaining " + pr.kind + " into OAuth redirect_uri / postMessage / credentialed token fetch to capture an authorization code or access token cross-origin.",
				})
			}
			if pr.kind == "cors" && len(mutatingRoutes) > 0 {
				add(ChainOpportunity{
					ID:             chainOppID("cors-data-exfil", pr.source, pr.text),
					Pattern:        "cors_reflection_to_authenticated_api_theft",
					Score:          86,
					ExpectedImpact: "High Account Data / API Key Theft",
					Step1:          clipStep1,
					Step2:          "Authenticated API routes: " + strings.Join(mutatingRoutes, ", "),
					Action:         "Verify Access-Control-Allow-Origin reflection + Access-Control-Allow-Credentials: true on authenticated token/profile/key endpoints.",
				})
			}
		case "xss":
			if len(mutatingRoutes) > 0 {
				add(ChainOpportunity{
					ID:             chainOppID("xss-to-ato", pr.source, pr.text),
					Pattern:        "client_exec_to_account_takeover",
					Score:          89,
					ExpectedImpact: "High / Critical 1-Click Account or Org Takeover",
					Step1:          clipStep1,
					Step2:          "Privileged state-change routes: " + strings.Join(mutatingRoutes, ", "),
					Action:         "Demonstrate single-request authenticated state change (API key mint, email/MFA change, org admin invite) driven from the XSS origin.",
				})
			}
		case "ssrf", "path_norm":
			seenT := map[string]bool{}
			var targets []string
			for _, t := range append(append([]string(nil), adminRoutes...), internalRoutes...) {
				if !seenT[t] {
					seenT[t] = true
					targets = append(targets, t)
				}
			}
			if len(targets) > 0 {
				add(ChainOpportunity{
					ID:             chainOppID(pr.kind+"-internal-bypass", pr.source, pr.text),
					Pattern:        pr.kind + "_to_internal_or_admin_reach",
					Score:          92,
					ExpectedImpact: "Critical Internal Service / Admin Bypass",
					Step1:          clipStep1,
					Step2:          "Admin/Internal targets: " + strings.Join(targets[:min(3, len(targets))], ", "),
					Action:         "Route the SSRF or path-normalization differential (..;/, %2f, Host/X-Original-URL) into the internal/admin target and prove differential data access or mutation.",
				})
			}
		case "token_cred", "info_leak":
			if len(adminRoutes) > 0 {
				add(ChainOpportunity{
					ID:             chainOppID(pr.kind+"-admin-pivot", pr.source, pr.text),
					Pattern:        pr.kind + "_to_privileged_endpoint",
					Score:          87,
					ExpectedImpact: "High / Critical Cross-Tenant or Admin Escalation",
					Step1:          clipStep1,
					Step2:          "Privileged routes: " + strings.Join(adminRoutes, ", "),
					Action:         "Feed the leaked token/credential/identifier directly into privileged or cross-tenant endpoints and prove unauthorized read/write.",
				})
			} else if len(in.CapabilityGates) > 0 {
				g := in.CapabilityGates[0]
				add(ChainOpportunity{
					ID:             chainOppID(pr.kind+"-gate-pivot", pr.source, pr.text, g.Host, g.GateCode, g.Method, g.URLTemplate),
					Pattern:        pr.kind + "_to_capability_gate",
					Score:          85,
					ExpectedImpact: "High / Critical Gate Bypass",
					Step1:          clipStep1,
					Step2:          fmt.Sprintf("Gate %q on %s %s", g.GateCode, g.Method, g.URLTemplate),
					Action:         "Use the leaked secret/ID/oracle to forge, replay, or satisfy the capability gate's producer route.",
				})
			}
		case "cloud_bucket":
			add(ChainOpportunity{
				ID:             chainOppID("cloud-storage-audit", pr.source, pr.text),
				Pattern:        "js_mined_cloud_storage_to_data_or_write_takeover",
				Score:          84,
				ExpectedImpact: "High Data Exposure / Stored XSS via Bucket Write",
				Step1:          clipStep1,
				Step2:          "Cloud storage endpoint discovered in client bundle",
				Action:         "Check public bucket listing, unauthenticated object read, and public PUT/ACL misconfiguration (never modify production objects).",
			})
		}
	}

	// Class-agnostic Held Capability x Target Capability Gate / Required Capability synthesis:
	// Pairs ANY worker-recorded held capability (billing/entitlement, AI/LLM, SAML, mobile,
	// GraphQL, custom business logic, etc.) against observed target gates or unmet prerequisites
	// without requiring the primitive to appear in a hardcoded vulnerability-class switch.
	for _, hc := range in.HeldCapabilities {
		summary := strings.TrimSpace(fmt.Sprint(hc["summary"]))
		if summary == "" || summary == "<nil>" {
			continue
		}
		verb := strings.TrimSpace(fmt.Sprint(hc["verb"]))
		object := strings.TrimSpace(fmt.Sprint(hc["object"]))
		hcText := strings.ToLower(summary + " " + verb + " " + object)
		for _, rc := range in.RequiredCapabilities {
			rcSummary := strings.TrimSpace(fmt.Sprint(rc["summary"]))
			if rcSummary == "" || rcSummary == "<nil>" {
				continue
			}
			rcText := strings.ToLower(rcSummary + " " + fmt.Sprint(rc["object"]) + " " + fmt.Sprint(rc["verb"]))
			if tokensOverlap(hcText, rcText) || verbObjectOverlap(hc, rc) {
				add(ChainOpportunity{
					ID:             chainOppID("cap-req", hc["id"], hc["holder"], verb, object, summary, rc["id"], rc["holder"], rc["verb"], rc["object"], rcSummary),
					Pattern:        "held_capability_satisfies_required_prerequisite",
					Score:          91,
					ExpectedImpact: "High / Critical Multi-Hop Chain Closure",
					Step1:          clipChainStr(summary, 160),
					Step2:          clipChainStr(rcSummary, 160),
					Action:         "Pivot the verified held capability directly into the blocked prerequisite and prove the downstream trust boundary breaks.",
				})
				break
			}
		}
		for _, g := range in.CapabilityGates {
			gateText := strings.ToLower(g.GateCode + " " + g.Principal + " " + g.URLTemplate)
			if tokensOverlap(hcText, gateText) || capMatchesGateHost(hc, g) {
				add(ChainOpportunity{
					ID:             chainOppID("cap-gate", hc["id"], hc["holder"], verb, object, summary, g.Host, g.GateCode, g.Method, g.URLTemplate, g.Principal),
					Pattern:        "held_capability_to_target_gate",
					Score:          89,
					ExpectedImpact: "High / Critical Authorization or Entitlement Gate Bypass",
					Step1:          clipChainStr(summary, 160),
					Step2:          fmt.Sprintf("Gate %q (principal=%s) on %s %s", g.GateCode, g.Principal, g.Method, g.URLTemplate),
					Action:         "Apply the held capability directly against the gated endpoint or its sibling mutation routes with a paired baseline/control.",
				})
				break
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}

// chainGenericTokens never count toward overlap: function words, transport
// words, and the literal default object "target" (ExtractHeldCapabilities
// stamps object="target" whenever no host was extracted, so every such pair
// shared it and minted 95-score bogus chains, AG-8).
var chainGenericTokens = map[string]bool{
	"the": true, "and": true, "for": true, "with": true, "from": true, "user": true,
	"read": true, "get": true, "post": true, "api": true, "http": true, "https": true,
	"member": true, "session": true, "cap": true, "true": true, "false": true,
	"target": true, "targets": true, "host": true, "hosts": true,
	"holder": true, "verb": true, "object": true, "summary": true,
}

func chainTokenSet(s string) map[string]bool {
	m := map[string]bool{}
	for _, tok := range strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9')
	}) {
		if len(tok) >= 4 && !chainGenericTokens[tok] {
			m[tok] = true
		}
	}
	return m
}

// tokensOverlap requires at least two shared non-generic tokens: one shared
// token (classically the literal "target") is coincidence, not a chain (AG-8).
func tokensOverlap(a, b string) bool {
	ma := chainTokenSet(a)
	shared := 0
	for tok := range chainTokenSet(b) {
		if ma[tok] {
			shared++
			if shared >= 2 {
				return true
			}
		}
	}
	return false
}

// capMatchesGateHost reports whether the held capability's object is exactly
// the gate's host — a same-host capability against that host's gate is a
// chain signal independent of token counting (AG-8).
func capMatchesGateHost(cap map[string]any, gate db.CapabilityGateRow) bool {
	host := strings.ToLower(strings.TrimSpace(gate.Host))
	if host == "" {
		return false
	}
	obj := strings.ToLower(strings.TrimSpace(fmt.Sprint(cap["object"])))
	return obj == host
}

// verbObjectOverlap is the structured alternative to the token count: the two
// capabilities share a non-generic token in their verbs AND one in their
// objects.
func verbObjectOverlap(a, b map[string]any) bool {
	share := func(x, y string) bool {
		mx := chainTokenSet(x)
		for tok := range chainTokenSet(y) {
			if mx[tok] {
				return true
			}
		}
		return false
	}
	return share(fmt.Sprint(a["verb"]), fmt.Sprint(b["verb"])) &&
		share(fmt.Sprint(a["object"]), fmt.Sprint(b["object"]))
}

func clipChainStr(s string, maxLen int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if maxLen <= 0 {
		return ""
	}
	runes := []rune(s)
	if len(runes) <= maxLen {
		return s
	}
	if maxLen <= 3 {
		return string(runes[:maxLen])
	}
	return string(runes[:maxLen-3]) + "..."
}
