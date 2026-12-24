package db

import (
	"sort"
	"strings"
)

// CoverageClassDef is one canonical risk class the sweep must account for.
// Target-agnostic vocabulary: endpoint-scoped classes attach to an eligible
// shape (route/input), target-scoped rows are sweeps over the whole target.
type CoverageClassDef struct {
	Key     string `json:"key"`
	Label   string `json:"label"`
	Scope   string `json:"scope"` // "endpoint" | "target"
	Tier    string `json:"tier"`  // infra | server | access | auth | logic | client | injection
	Demoted bool   `json:"demoted,omitempty"`
}

// CanonicalCoverageClasses is the class matrix: 38 endpoint-scoped classes and
// 9 target-scoped rows. Order is the working priority order (infra and
// exposure first, systematic injection fuzzing last and demoted).
var CanonicalCoverageClasses = []CoverageClassDef{
	// Infrastructure and exposure (target-scoped rows).
	{Key: "public-admin-debug", Label: "Public admin / debug surfaces", Scope: "target", Tier: "infra"},
	{Key: "exposed-code-config", Label: "Exposed code and config artefacts", Scope: "target", Tier: "infra"},
	{Key: "information-disclosure", Label: "Information disclosure", Scope: "target", Tier: "infra"},
	{Key: "dns-takeover", Label: "DNS misconfiguration / subdomain takeover", Scope: "target", Tier: "infra"},
	{Key: "cloud-storage", Label: "Cloud storage misconfiguration", Scope: "target", Tier: "infra"},
	{Key: "open-backends", Label: "Open backend services", Scope: "target", Tier: "infra"},
	{Key: "bundle-secrets", Label: "Secrets in bundles and source maps", Scope: "target", Tier: "infra"},
	{Key: "auth-aware-infra", Label: "Auth-aware infrastructure exposure", Scope: "target", Tier: "infra"},
	{Key: "websockets", Label: "WebSocket endpoints", Scope: "target", Tier: "infra"},

	// Server-side execution.
	{Key: "ssrf", Label: "SSRF on URL / webhook / integration / image-fetch fields", Scope: "endpoint", Tier: "server"},
	{Key: "ssti", Label: "Server-side template injection", Scope: "endpoint", Tier: "server"},
	{Key: "xxe", Label: "XXE", Scope: "endpoint", Tier: "server"},
	{Key: "deser", Label: "Deserialization", Scope: "endpoint", Tier: "server"},
	{Key: "jndi", Label: "JNDI / Log4Shell", Scope: "endpoint", Tier: "server"},
	{Key: "lfi", Label: "Path traversal / LFI", Scope: "endpoint", Tier: "server"},
	{Key: "redirect", Label: "Open redirect", Scope: "endpoint", Tier: "server"},
	{Key: "upload", Label: "Upload server-side processing", Scope: "endpoint", Tier: "server"},

	// Access control.
	{Key: "idor-x", Label: "IDOR matrix, cross-account replay", Scope: "endpoint", Tier: "access"},
	{Key: "idor", Label: "UI-reachable IDOR and access control", Scope: "endpoint", Tier: "access"},
	{Key: "unauth-access", Label: "Unauthenticated API access", Scope: "endpoint", Tier: "access"},
	{Key: "id-walk", Label: "Sequential / predictable ID walk", Scope: "endpoint", Tier: "access"},
	{Key: "path-bypass", Label: "Path bypass for authorization", Scope: "endpoint", Tier: "access"},
	{Key: "method-override", Label: "HTTP method override", Scope: "endpoint", Tier: "access"},
	{Key: "api-version", Label: "API versioning bypass", Scope: "endpoint", Tier: "access"},
	{Key: "func-level", Label: "Function-level access (admin/internal)", Scope: "endpoint", Tier: "access"},
	{Key: "graphql-authz", Label: "GraphQL access control and introspection", Scope: "endpoint", Tier: "access"},

	// Authentication and session.
	{Key: "jwt", Label: "JWT analysis", Scope: "endpoint", Tier: "auth"},
	{Key: "session", Label: "Session management", Scope: "endpoint", Tier: "auth"},
	{Key: "oauth", Label: "OAuth / OIDC / SAML", Scope: "endpoint", Tier: "auth"},
	{Key: "pwreset", Label: "Password reset / email change / magic link", Scope: "endpoint", Tier: "auth"},
	{Key: "token-leak", Label: "Token in URL / referer leakage", Scope: "endpoint", Tier: "auth"},
	{Key: "siwe", Label: "Wallet / signature authentication", Scope: "endpoint", Tier: "auth"},
	{Key: "preauth-bypass", Label: "Auth bypass on pre-auth endpoints", Scope: "endpoint", Tier: "auth"},

	// Business logic.
	{Key: "numeric", Label: "Numeric tampering", Scope: "endpoint", Tier: "logic"},
	{Key: "massassign", Label: "Mass assignment", Scope: "endpoint", Tier: "logic"},
	{Key: "race", Label: "Race conditions", Scope: "endpoint", Tier: "logic"},
	{Key: "idempotency", Label: "Idempotency and replay", Scope: "endpoint", Tier: "logic"},
	{Key: "workflow", Label: "Workflow step-skip / state-machine bypass", Scope: "endpoint", Tier: "logic"},
	{Key: "method-swap", Label: "HTTP method swap (logic side)", Scope: "endpoint", Tier: "logic"},
	{Key: "entitlement", Label: "Entitlement and plan bypass", Scope: "endpoint", Tier: "logic"},

	// Client-side and protocol.
	{Key: "domxss", Label: "DOM XSS / postMessage", Scope: "endpoint", Tier: "client"},
	{Key: "cswsh", Label: "CSWSH (WebSocket origin check)", Scope: "endpoint", Tier: "client"},
	{Key: "cache", Label: "Cache deception and cache poisoning", Scope: "endpoint", Tier: "client"},
	{Key: "header-inj", Label: "Header injection (Host, X-Forwarded-*, CRLF)", Scope: "endpoint", Tier: "client"},
	{Key: "second-order", Label: "Second-order (plant in one surface, fire in another)", Scope: "endpoint", Tier: "client"},
	{Key: "api-abuse", Label: "API abuse patterns", Scope: "endpoint", Tier: "client"},

	// Injection, demoted subset: lowest priority, opportunistic only.
	{Key: "injection", Label: "SQLi / NoSQLi / OS command / CSV / GraphQL injection", Scope: "endpoint", Tier: "injection", Demoted: true},
}

// coverageClassAliases maps free-form risk_area names to canonical keys.
var coverageClassAliases = map[string]string{
	"tenant-isolation":         "idor-x",
	"bfla":                     "func-level",
	"auth-bypass":              "preauth-bypass",
	"business-logic":           "workflow",
	"cache-poisoning":          "cache",
	"cache-deception":          "cache",
	"command-injection":        "injection",
	"sqli":                     "injection",
	"sql-injection":            "injection",
	"nosqli":                   "injection",
	"csv-injection":            "injection",
	"file-upload":              "upload",
	"info-disclosure":          "information-disclosure",
	"network-service-exposure": "open-backends",
	"open-redirect":            "redirect",
	"path-traversal":           "lfi",
	"race-condition":           "race",
	"request-smuggling":        "header-inj",
	"host-header-injection":    "header-inj",
	"xss":                      "domxss",
	"mass-assignment":          "massassign",
	"password-reset":           "pwreset",
	"graphql":                  "graphql-authz",
}

var coverageClassKeys = func() map[string]bool {
	m := make(map[string]bool, len(CanonicalCoverageClasses))
	for _, c := range CanonicalCoverageClasses {
		m[c.Key] = true
	}
	return m
}()

// CanonicalCoverageClass resolves a recorded risk_area to a canonical class key.
// Accepts the canonical key itself or a known alias; case, spaces and
// underscore/hyphen differences are ignored.
func CanonicalCoverageClass(riskArea string) (string, bool) {
	k := normRiskArea(riskArea)
	if k == "" {
		return "", false
	}
	k = strings.ReplaceAll(strings.ReplaceAll(k, " ", "-"), "_", "-")
	if coverageClassKeys[k] {
		return k, true
	}
	if v, ok := coverageClassAliases[k]; ok {
		return v, true
	}
	return "", false
}

// CoverageClassStatus is one class's row in the matrix.
type CoverageClassStatus struct {
	Key           string `json:"key"`
	Label         string `json:"label"`
	Scope         string `json:"scope"`
	Tier          string `json:"tier"`
	Demoted       bool   `json:"demoted,omitempty"`
	Entries       int    `json:"entries"`
	Reported      int    `json:"reported"`
	NoIssue       int    `json:"no_issue_found"`
	RuledOut      int    `json:"ruled_out"`
	NotApplicable int    `json:"not_applicable"`
	NeedsFollowUp int    `json:"needs_follow_up"`
	Claimed       int    `json:"claimed,omitempty"` // terminal entries missing required evidence/reason
	Status        string `json:"status"`            // pending | follow_up | covered
}

// CoverageCellStatus is one recorded (surface, canonical class) cell. The
// class-only view hides which endpoint was tested; a cell makes the claim
// inspectable. Status:
//   - covered: at least one terminal entry with its required evidence/reason
//   - follow_up: needs_follow_up or an unverified terminal entry ("claimed")
//   - claimed: only terminal entries missing the evidence/reason they require
type CoverageCellStatus struct {
	Surface string `json:"surface"`
	Class   string `json:"class"`
	Status  string `json:"status"`
	Entries int    `json:"entries"`
}

// CoverageMatrix is the class x verdict view built from the coverage ledger.
type CoverageMatrix struct {
	Classes  []CoverageClassStatus `json:"classes"`
	Pending  []string              `json:"pending"`
	FollowUp []string              `json:"follow_up"`
	Covered  []string              `json:"covered"`
	Cells    []CoverageCellStatus  `json:"cells,omitempty"`
	// CellsTotal counts distinct recorded (surface, class) cells. It is not a
	// denominator of all eligible surfaces — the canonical worklist/saturation
	// gate supplies that — but it makes the surface granularity explicit.
	CellsTotal    int `json:"cells_total"`
	CellsCovered  int `json:"cells_covered"`
	CellsFollowUp int `json:"cells_follow_up"`
	CellsClaimed  int `json:"cells_claimed"`
	// Unmapped lists recorded risk_area names that are not canonical classes.
	Unmapped []string `json:"unmapped_risk_areas"`
}

// BuildCoverageMatrix maps ledger entries onto the canonical class list.
//
// Status per class: "pending" (no entry at all), "follow_up" (at least one
// needs_follow_up entry, nothing terminal yet) or "covered" (at least one
// terminal entry and no open follow-up). A dead verdict with controlled
// evidence is coverage; an unrecorded class is not.
func BuildCoverageMatrix(entries []CoverageEntry) *CoverageMatrix {
	m := &CoverageMatrix{
		Classes:  make([]CoverageClassStatus, 0, len(CanonicalCoverageClasses)),
		Pending:  []string{},
		FollowUp: []string{},
		Covered:  []string{},
		Cells:    []CoverageCellStatus{},
		Unmapped: []string{},
	}
	idx := make(map[string]int, len(CanonicalCoverageClasses))
	for _, c := range CanonicalCoverageClasses {
		idx[c.Key] = len(m.Classes)
		m.Classes = append(m.Classes, CoverageClassStatus{Key: c.Key, Label: c.Label, Scope: c.Scope, Tier: c.Tier, Demoted: c.Demoted})
	}
	unmapped := map[string]bool{}
	type cellAgg struct {
		surface  string
		class    string
		entries  int
		covered  bool
		followUp bool
		claimed  bool
	}
	cells := map[string]*cellAgg{}
	for _, e := range entries {
		key, ok := CanonicalCoverageClass(e.RiskArea)
		if !ok {
			if n := normRiskArea(e.RiskArea); n != "" {
				unmapped[n] = true
			}
			continue
		}
		st := &m.Classes[idx[key]]
		st.Entries++
		switch e.Outcome {
		case OutcomeReported:
			st.Reported++
		case OutcomeNoIssueFound:
			st.NoIssue++
			if strings.TrimSpace(e.Evidence) == "" {
				st.Claimed++
			}
		case OutcomeRuledOut:
			st.RuledOut++
			if strings.TrimSpace(e.Reason) == "" {
				st.Claimed++
			}
		case OutcomeNotApplicable:
			st.NotApplicable++
			if strings.TrimSpace(e.Reason) == "" {
				st.Claimed++
			}
		case OutcomeNeedsFollowUp:
			st.NeedsFollowUp++
		}
		surface := strings.TrimSpace(e.Surface)
		if surface == "" {
			surface = "(unspecified)"
		}
		cellKey := strings.ToLower(strings.Join(strings.Fields(surface), " ")) + "\x00" + key
		ca := cells[cellKey]
		if ca == nil {
			ca = &cellAgg{surface: surface, class: key}
			cells[cellKey] = ca
		}
		ca.entries++
		switch e.Outcome {
		case OutcomeReported:
			ca.covered = true
		case OutcomeNoIssueFound:
			if strings.TrimSpace(e.Evidence) != "" {
				ca.covered = true
			} else {
				ca.claimed = true
			}
		case OutcomeRuledOut, OutcomeNotApplicable:
			if strings.TrimSpace(e.Reason) != "" {
				ca.covered = true
			} else {
				ca.claimed = true
			}
		case OutcomeNeedsFollowUp:
			ca.followUp = true
		default:
			ca.claimed = true
		}
	}
	for i := range m.Classes {
		st := &m.Classes[i]
		switch {
		case st.Entries == 0:
			st.Status = "pending"
			m.Pending = append(m.Pending, st.Key)
		case st.NeedsFollowUp > 0 || st.Claimed > 0:
			st.Status = "follow_up"
			m.FollowUp = append(m.FollowUp, st.Key)
		default:
			st.Status = "covered"
			m.Covered = append(m.Covered, st.Key)
		}
	}
	for _, ca := range cells {
		cs := CoverageCellStatus{Surface: ca.surface, Class: ca.class, Entries: ca.entries}
		switch {
		case ca.followUp:
			cs.Status = "follow_up"
			m.CellsFollowUp++
		case ca.covered:
			cs.Status = "covered"
			m.CellsCovered++
		default:
			cs.Status = "claimed"
			m.CellsClaimed++
		}
		m.Cells = append(m.Cells, cs)
	}
	sort.Slice(m.Cells, func(i, j int) bool {
		if m.Cells[i].Surface != m.Cells[j].Surface {
			return m.Cells[i].Surface < m.Cells[j].Surface
		}
		return m.Cells[i].Class < m.Cells[j].Class
	})
	m.CellsTotal = len(m.Cells)
	for u := range unmapped {
		m.Unmapped = append(m.Unmapped, u)
	}
	sort.Strings(m.Unmapped)
	return m
}

// CoverageClassCount returns how many canonical classes the matrix defines.
func CoverageClassCount() int { return len(CanonicalCoverageClasses) }
