package db

import (
	"fmt"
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

// CoverageCell is one eligible (surface, canonical class) denominator cell.
type CoverageCell struct {
	Surface string `json:"surface"`
	Class   string `json:"class"`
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
	// Eligible* are the precomputed route x applicable-class denominator (plus
	// target-scoped classes). A cell counts as covered only when a verified
	// terminal entry for that class matches its surface; claimed/follow-up cells
	// and missing cells stay pending.
	EligibleTotal        int                  `json:"eligible_total"`
	EligibleCovered      int                  `json:"eligible_covered"`
	EligiblePending      int                  `json:"eligible_pending"`
	EligiblePendingCells []CoverageCellStatus `json:"eligible_pending_cells,omitempty"`
	// UnknownSurfacePending is true until a complete route/JS discovery
	// artifact is recorded. The eligible denominator can only enumerate
	// discovered routes/inputs; this bucket prevents saturation from treating
	// the discovered map as global assurance.
	DiscoveryComplete     bool   `json:"discovery_complete"`
	UnknownSurfacePending bool   `json:"unknown_surface_pending"`
	UnknownSurfaceReason  string `json:"unknown_surface_reason,omitempty"`
	// CanonicalSurfaceTruncated is true when canonical_routes has more rows than
	// the bounded surface read returned (or the count could not be verified).
	// Saturation must not fire while the eligible denominator may be incomplete.
	CanonicalRoutesTotal      int    `json:"canonical_routes_total"`
	CanonicalRoutesReturned   int    `json:"canonical_routes_returned"`
	CanonicalSurfaceTruncated bool   `json:"canonical_surface_truncated"`
	CanonicalSurfaceReason    string `json:"canonical_surface_reason,omitempty"`
	// Unmapped lists recorded risk_area names that are not canonical classes.
	Unmapped []string `json:"unmapped_risk_areas"`
}

// ApplyDiscoveryCompleteness records whether the task has a complete discovery
// artifact covering route/JS surface discovery.
func (m *CoverageMatrix) ApplyDiscoveryCompleteness(complete bool) {
	if m == nil {
		return
	}
	m.DiscoveryComplete = complete
	m.UnknownSurfacePending = !complete
	if complete {
		m.UnknownSurfaceReason = ""
	} else {
		m.UnknownSurfaceReason = "No complete route/JS discovery artifact is recorded: routes, chains and state not yet discovered are outside the canonical denominator. Record route_discovery coverage with all 5 discovery checks (wordlist_run, nested_paths, parameters_tested, method_matrix, static_docs_js_reviewed) before treating coverage as saturated."
	}
}

// ApplyCanonicalSurfaceCompleteness records whether the bounded canonical
// surface read saw every canonical route. A truncated read must block
// saturation rather than silently shrinking the eligible denominator.
func (m *CoverageMatrix) ApplyCanonicalSurfaceCompleteness(total, returned int, countErr error) {
	if m == nil {
		return
	}
	m.CanonicalRoutesTotal = total
	m.CanonicalRoutesReturned = returned
	if countErr != nil {
		m.CanonicalSurfaceTruncated = true
		m.CanonicalSurfaceReason = "canonical route count lookup failed: " + countErr.Error() + "; eligible denominator may be incomplete"
		return
	}
	if total > returned {
		m.CanonicalSurfaceTruncated = true
		m.CanonicalSurfaceReason = fmt.Sprintf("canonical route read returned %d of %d rows (bounded surface read / scope filter); eligible denominator is incomplete", returned, total)
		return
	}
	m.CanonicalSurfaceTruncated = false
	m.CanonicalSurfaceReason = ""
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
		case ca.claimed:
			cs.Status = "claimed"
			m.CellsClaimed++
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

// ApplyEligibleCells compares the precomputed eligible (route x class) cells
// against the recorded coverage cells. Endpoint cells match their route label
// exactly or by a method + path-prefix comparison (workers often write concrete
// paths in prose); target-scoped classes are satisfied by any verified terminal
// entry for that class, since they apply to the target as a whole.
func (m *CoverageMatrix) ApplyEligibleCells(eligible []CoverageCell) {
	if m == nil {
		return
	}
	targetScoped := map[string]bool{}
	for _, c := range CanonicalCoverageClasses {
		if c.Scope == "target" {
			targetScoped[c.Key] = true
		}
	}
	byKey := map[string]CoverageCellStatus{}
	byClass := map[string][]CoverageCellStatus{}
	for _, c := range m.Cells {
		k := coverageCellKey(c.Surface, c.Class)
		byKey[k] = c
		byClass[c.Class] = append(byClass[c.Class], c)
	}
	seen := map[string]bool{}
	m.EligibleTotal, m.EligibleCovered, m.EligiblePending = 0, 0, 0
	m.EligiblePendingCells = nil
	for _, e := range eligible {
		e.Surface = strings.TrimSpace(e.Surface)
		e.Class = strings.TrimSpace(e.Class)
		if e.Surface == "" || e.Class == "" {
			continue
		}
		key := coverageCellKey(e.Surface, e.Class)
		if seen[key] {
			continue
		}
		seen[key] = true
		m.EligibleTotal++
		status := ""
		if c, ok := byKey[key]; ok {
			status = c.Status
		} else if targetScoped[e.Class] {
			status = coverageClassCellStatus(byClass[e.Class], "")
		} else {
			status = coverageClassCellStatus(byClass[e.Class], e.Surface)
		}
		if status == "" {
			status = "pending"
		}
		if status == "covered" {
			m.EligibleCovered++
			continue
		}
		m.EligiblePending++
		m.EligiblePendingCells = append(m.EligiblePendingCells, CoverageCellStatus{Surface: e.Surface, Class: e.Class, Status: status})
	}
	sort.Slice(m.EligiblePendingCells, func(i, j int) bool {
		if m.EligiblePendingCells[i].Surface != m.EligiblePendingCells[j].Surface {
			return m.EligiblePendingCells[i].Surface < m.EligiblePendingCells[j].Surface
		}
		return m.EligiblePendingCells[i].Class < m.EligiblePendingCells[j].Class
	})
}

func coverageCellKey(surface, class string) string {
	return strings.ToLower(strings.Join(strings.Fields(surface), " ")) + "\x00" + class
}

// coverageClassCellStatus picks the status of recorded cells of one class. When
// routeSurface is non-empty, only cells whose surface covers that route count.
func coverageClassCellStatus(cells []CoverageCellStatus, routeSurface string) string {
	status := ""
	for _, c := range cells {
		if routeSurface != "" && !coverageSurfaceCoversRoute(c.Surface, routeSurface) {
			continue
		}
		switch c.Status {
		case "follow_up":
			return "follow_up"
		case "claimed":
			if status != "claimed" {
				status = "claimed"
			}
		case "covered":
			if status == "" {
				status = "covered"
			}
		}
	}
	return status
}

// coverageSurfaceCoversRoute matches a recorded free-form surface (often a
// concrete request/prose line) to an eligible route label such as
// "GET api.example.com /api/items/{id}".
func coverageSurfaceCoversRoute(recorded, eligible string) bool {
	r := strings.ToLower(strings.Join(strings.Fields(recorded), " "))
	e := strings.ToLower(strings.Join(strings.Fields(eligible), " "))
	if r == "" || e == "" {
		return false
	}
	if r == e {
		return true
	}
	fields := strings.Fields(e)
	if len(fields) < 2 {
		return false
	}
	method := fields[0]
	if !strings.HasPrefix(r, method+" ") {
		return false
	}
	eAuth, ePath := splitRouteSurface(strings.TrimSpace(strings.TrimPrefix(e, method)))
	rAuth, rPath := splitRouteSurface(strings.TrimSpace(strings.TrimPrefix(r, method)))
	if ePath == "" || rPath == "" {
		return false
	}
	// A recorded URL/host must agree with the eligible authority. A path-only
	// observation (no authority supplied) may still satisfy a template.
	if eAuth != "" && rAuth != "" && stripRoutePort(eAuth) != stripRoutePort(rAuth) {
		return false
	}
	prefix := ePath
	if i := strings.Index(prefix, "{"); i > 0 {
		prefix = strings.TrimRight(prefix[:i], "/")
	}
	prefix = strings.TrimRight(prefix, "/")
	if prefix == "" {
		return false
	}
	// Require a path-segment boundary: /api/user/{id} must not match /api/users,
	// /api/items-admin must not match /api/items/{id}, and a different host must
	// never satisfy the cell.
	if rPath == prefix {
		return true
	}
	for _, sep := range []string{"/", "?", "#"} {
		if strings.HasPrefix(rPath, prefix+sep) {
			return true
		}
	}
	return false
}

// splitRouteSurface turns the part after METHOD into (authority, path). It
// accepts "authority/path", "authority /path", "https://authority/path" and
// "/path", truncating a concrete path at the first whitespace/query/fragment.
func splitRouteSurface(rest string) (authority, path string) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", ""
	}
	if i := strings.Index(rest, "://"); i >= 0 {
		rest = rest[i+3:]
	}
	if strings.HasPrefix(rest, "/") {
		return "", routePathPart(rest)
	}
	i := strings.Index(rest, "/")
	if i < 0 {
		return "", ""
	}
	authority = strings.TrimSpace(rest[:i])
	path = routePathPart(rest[i:])
	return authority, path
}

func routePathPart(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexAny(s, " \t\r\n?#"); i >= 0 {
		s = s[:i]
	}
	return strings.TrimRight(s, ".,;:!)]")
}

func stripRoutePort(authority string) string {
	authority = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(authority, "http://"), "https://"))
	if i := strings.LastIndex(authority, ":"); i > 0 && !strings.Contains(authority[i:], "]") {
		return authority[:i]
	}
	return authority
}

// CoverageClassCount returns how many canonical classes the matrix defines.
func CoverageClassCount() int { return len(CanonicalCoverageClasses) }
