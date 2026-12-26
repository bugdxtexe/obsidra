package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Proof-gated coverage frontier. This is the per-method/per-actor layer that
// sits underneath Obsidra's existing coverage ledger (coverage_ledger.go) and
// canonical class matrix (coverage_matrix.go); it does not replace either.
//
// A frontier cell is one (surface, risk_area, method, actor) tuple. A cell only
// leaves the open state (untested/running) when a recorded exchange of this
// task proves the claimed result: a cited exchange must request the cell's
// surface with the cell's HTTP method. An unproven clean/ruled-out claim is
// refused and the cell stays open, so a GET probe can never close a POST cell
// and an anonymous probe can never close an authenticated actor cell.

// Frontier cell states.
const (
	FrontierStateUntested      = "untested"
	FrontierStateRunning       = "running"
	FrontierStateVerifiedClean = "verified_clean"
	FrontierStateVulnerable    = "vulnerable"
	FrontierStateWaived        = "waived"
	FrontierStateOutOfScope    = "out_of_scope"
)

// Limits bounding frontier memory and DB growth per task.
const (
	MaxFrontierCellsPerTask = 2000
	MaxCoverageActor        = 128
	MaxCoverageMethod       = 16
	MaxCoverageEpochs       = 4
	maxWaiverReason         = 500
	maxFrontierProofIDs     = 20
	maxFrontierEvidence     = 2000
	maxFrontierActors       = 8
)

var (
	ErrFrontierInvalidInput = errors.New("invalid coverage frontier input")
	ErrWaiverReasonRequired = errors.New("waiver reason is required")
)

// FrontierKey uniquely identifies one cell in a task's coverage frontier.
// Method is the HTTP verb the cell covers ("" = method-agnostic cell); Actor is
// the caller identity ("anon" or a task credential username, "" = actor-agnostic
// cell). Surface may carry a leading HTTP method ("GET https://host/path"); it
// is normalized into Method by NormalizeFrontierKey.
type FrontierKey struct {
	Surface  string `json:"surface"`
	RiskArea string `json:"risk_area"`
	Method   string `json:"method,omitempty"`
	Actor    string `json:"actor,omitempty"`
}

// FrontierExchange is the minimal recorded-traffic shape the proof gate needs.
// The agent layer resolves cited exchange IDs against the live traffic store
// (Traffic.ReadEvidence) before passing them here; the database never trusts a
// self-attested ID on its own.
type FrontierExchange struct {
	ID     string `json:"id"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status,omitempty"`
}

// FrontierProbe is one structured, executed probe known to the task (for
// example a recorded auth_matrix_cells row joined to its canonical route).
// Only structured probes count for blind-spot coverage; free-text facts do not.
type FrontierProbe struct {
	Host      string `json:"host"`
	Route     string `json:"route"`
	Method    string `json:"method,omitempty"`
	Principal string `json:"principal"` // "anon" or "auth:<label>"
	Status    int    `json:"status,omitempty"`
}

// FrontierCell is one stored coverage_frontier row.
type FrontierCell struct {
	ID                       int64      `json:"id,omitempty"`
	Surface                  string     `json:"surface"`
	RiskArea                 string     `json:"risk_area"`
	Method                   string     `json:"method,omitempty"`
	Actor                    string     `json:"actor,omitempty"`
	State                    string     `json:"state"`
	IntentID                 int64      `json:"intent_id,omitempty"`
	Evidence                 string     `json:"evidence,omitempty"`
	ProofExchangeIDs         []string   `json:"proof_exchange_ids,omitempty"`
	WaiverReason             string     `json:"waiver_reason,omitempty"`
	WaivedBy                 string     `json:"waived_by,omitempty"`
	StagnationCount          int        `json:"stagnation_count,omitempty"`
	LastStagnationExchangeID string     `json:"last_stagnation_exchange_id,omitempty"`
	LastStagnationAt         *time.Time `json:"last_stagnation_at,omitempty"`
	Stalled                  bool       `json:"stalled,omitempty"`
	UpdatedAt                time.Time  `json:"updated_at"`
	Late                     bool       `json:"late,omitempty"`
}

// String formats a compact one-line representation of the cell.
func (c FrontierCell) String() string {
	base := c.RiskArea + " @ " + c.Surface
	if c.Method != "" {
		base = c.Method + " " + base
	}
	if c.Actor != "" {
		base += " [actor=" + c.Actor + "]"
	}
	if c.Stalled || c.StagnationCount > 0 {
		base += " [stalled]"
	}
	return base
}

// CoverageFrontierReport summarizes a task's proof-gated frontier.
type CoverageFrontierReport struct {
	RiskClasses      []string       `json:"coverage_risk_classes"`
	CountsByState    map[string]int `json:"counts_by_state"`
	OpenCount        int            `json:"open_count"`
	TotalCount       int            `json:"total_count"`
	Capped           bool           `json:"capped,omitempty"`
	TopUncovered     []FrontierCell `json:"top_uncovered"`
	StalledCount     int            `json:"stalled_count,omitempty"`
	Epoch            int            `json:"epoch,omitempty"`
	MaxEpochs        int            `json:"max_epochs,omitempty"`
	LateOpenCount    int            `json:"late_open_count,omitempty"`
	ProofGateEnabled bool           `json:"proof_gate_enabled"`
}

// BlockingOpenCount is the number of open cells that gate completion: cells
// found after the current epoch was frozen never do.
func (r *CoverageFrontierReport) BlockingOpenCount() int {
	if r == nil {
		return 0
	}
	if n := r.OpenCount - r.LateOpenCount; n > 0 {
		return n
	}
	return 0
}

// FrontierProofResult is the pure proof-gate decision for one claimed outcome.
type FrontierProofResult struct {
	State            string   `json:"state"`
	Proven           bool     `json:"proven"`
	ProofExchangeIDs []string `json:"proof_exchange_ids,omitempty"`
	Reason           string   `json:"reason,omitempty"`
}

// FrontierOutcomeInput is one proof-gated outcome recording. Exchanges are the
// recorded exchanges resolved from the traffic store for the cited IDs (and/or
// explicit exchange_ids); a claim with no matching recorded exchange never
// closes a cell.
type FrontierOutcomeInput struct {
	Key         FrontierKey        `json:"key"`
	Outcome     string             `json:"outcome"`
	Evidence    string             `json:"evidence,omitempty"`
	Reason      string             `json:"reason,omitempty"`
	ExchangeIDs []string           `json:"exchange_ids,omitempty"`
	Exchanges   []FrontierExchange `json:"exchanges,omitempty"`
	IntentID    int64              `json:"intent_id,omitempty"`
}

// FrontierOutcomeResult reports whether the claimed outcome was proven and
// stored. A non-proven claim leaves the stored cell open and Stored is false.
type FrontierOutcomeResult struct {
	Cell    FrontierCell `json:"cell"`
	Proven  bool         `json:"proven"`
	Stored  bool         `json:"stored"`
	Message string       `json:"message,omitempty"`
}

var frontierHTTPMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "PATCH": true,
	"DELETE": true, "OPTIONS": true, "TRACE": true, "CONNECT": true,
	"PROPFIND": true, "PROPPATCH": true, "MKCOL": true, "COPY": true,
	"MOVE": true, "LOCK": true, "UNLOCK": true, "QUERY": true, "PURGE": true,
}

var frontierMethodTokenRe = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,15}$`)

func isFrontierMethodToken(tok string) bool {
	if frontierHTTPMethods[tok] || tok == CanonicalMethodUnknown {
		return true
	}
	return false
}

func normalizeFrontierMethod(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "*" || m == "ANY" {
		return ""
	}
	return m
}

// NormalizeFrontierKey validates and canonicalizes a frontier key. A leading
// HTTP method in the surface is moved into Method (and a conflicting Method
// field is refused) so "GET host/path" and {surface:"host/path", method:"GET"}
// address the same cell.
func NormalizeFrontierKey(k FrontierKey) (FrontierKey, error) {
	k.Surface = NormalizeCoverageField(k.Surface)
	k.RiskArea = normRiskArea(k.RiskArea)
	k.Method = normalizeFrontierMethod(k.Method)
	k.Actor = NormalizeCoverageField(k.Actor)
	if utf8.RuneCountInString(k.Actor) > MaxCoverageActor {
		return k, fmt.Errorf("%w: actor too long (max %d)", ErrFrontierInvalidInput, MaxCoverageActor)
	}
	fields := strings.Fields(k.Surface)
	if len(fields) >= 2 {
		first := strings.ToUpper(fields[0])
		if isFrontierMethodToken(first) || (k.Method != "" && first == k.Method) {
			if k.Method == "" {
				k.Method = first
			} else if k.Method != first && isFrontierMethodToken(first) {
				return k, fmt.Errorf("%w: surface method %s conflicts with method %s", ErrFrontierInvalidInput, first, k.Method)
			}
			if k.Method == first || first == CanonicalMethodUnknown {
				k.Surface = strings.TrimSpace(strings.TrimPrefix(k.Surface, fields[0]))
			}
		}
	}
	if k.Method != "" {
		if utf8.RuneCountInString(k.Method) > MaxCoverageMethod || !frontierMethodTokenRe.MatchString(k.Method) {
			return k, fmt.Errorf("%w: invalid method %q", ErrFrontierInvalidInput, k.Method)
		}
	}
	if k.Surface == "" || k.RiskArea == "" {
		return k, fmt.Errorf("%w: surface and risk_area are required", ErrFrontierInvalidInput)
	}
	if utf8.RuneCountInString(k.Surface) > maxCoverageSurface {
		return k, fmt.Errorf("%w: surface too long (max %d)", ErrFrontierInvalidInput, maxCoverageSurface)
	}
	if utf8.RuneCountInString(k.RiskArea) > maxCoverageRiskArea {
		return k, fmt.Errorf("%w: risk_area too long (max %d)", ErrFrontierInvalidInput, maxCoverageRiskArea)
	}
	return k, nil
}

// FrontierActorScopedRiskArea reports whether a risk class depends on the
// caller's identity/role and should be materialized per task account.
func FrontierActorScopedRiskArea(riskArea string) bool {
	key := normRiskArea(riskArea)
	if canon, ok := CanonicalCoverageClass(riskArea); ok {
		key = canon
	}
	switch key {
	case "idor", "idor-x", "unauth-access", "id-walk", "path-bypass", "api-version",
		"func-level", "graphql-authz", "jwt", "session", "oauth", "pwreset",
		"token-leak", "siwe", "preauth-bypass",
		// ARTEX vocabulary retained for callers using those names.
		"authn_authz", "authn_bypass", "session_mgmt", "idor_bola",
		"privilege_escalation", "csrf_cors":
		return true
	}
	return false
}

func canonicalCoverageScope(riskArea string) string {
	key := normRiskArea(riskArea)
	if canon, ok := CanonicalCoverageClass(riskArea); ok {
		key = canon
	}
	for _, c := range CanonicalCoverageClasses {
		if c.Key == key {
			return c.Scope
		}
	}
	return ""
}

// BuildFrontierCells deterministically materializes a frontier from Obsidra's
// canonical surface and risk classes:
//   - endpoint-scoped classes become one cell per (route, risk_area, method);
//   - target-scoped classes become one "target" cell;
//   - actor-scoped classes are materialized per actor when accounts exist, else
//     as a single actor-agnostic cell;
//   - generic classes stay actor-agnostic.
//
// Duplicate keys are removed while preserving order.
func BuildFrontierCells(routes []CanonicalRoute, riskAreas []string, actors []string) []FrontierKey {
	cleanRisks := make([]string, 0, len(riskAreas))
	seenRisk := map[string]bool{}
	for _, raw := range riskAreas {
		ra := normRiskArea(raw)
		if ra == "" || seenRisk[ra] {
			continue
		}
		seenRisk[ra] = true
		cleanRisks = append(cleanRisks, ra)
	}
	cleanActors := make([]string, 0, len(actors))
	seenActor := map[string]bool{}
	for _, raw := range actors {
		a, err := normalizeFrontierActor(raw)
		if err != nil || seenActor[a] {
			continue
		}
		seenActor[a] = true
		cleanActors = append(cleanActors, a)
	}
	if len(cleanActors) == 0 {
		cleanActors = []string{""}
	}
	seen := map[FrontierKey]bool{}
	out := make([]FrontierKey, 0, len(routes)*len(cleanRisks))
	add := func(k FrontierKey) {
		nk, err := NormalizeFrontierKey(k)
		if err != nil || seen[nk] {
			return
		}
		seen[nk] = true
		out = append(out, nk)
	}
	for _, ra := range cleanRisks {
		if canonicalCoverageScope(ra) == "target" {
			add(FrontierKey{Surface: "target", RiskArea: ra})
			continue
		}
		for _, r := range routes {
			surface := frontierRouteSurface(r)
			if surface == "" {
				continue
			}
			method := strings.ToUpper(strings.TrimSpace(r.Method))
			if method == "" {
				method = CanonicalMethodUnknown
			}
			if FrontierActorScopedRiskArea(ra) {
				for _, actor := range cleanActors {
					add(FrontierKey{Surface: surface, RiskArea: ra, Method: method, Actor: actor})
				}
				continue
			}
			add(FrontierKey{Surface: surface, RiskArea: ra, Method: method})
		}
	}
	return out
}

func frontierRouteSurface(r CanonicalRoute) string {
	authority := strings.TrimSpace(r.Authority)
	path := strings.TrimSpace(r.PathTemplate)
	if path == "" {
		path = "/"
	}
	if authority == "" {
		return path
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return authority + path
}

func normalizeFrontierActor(actor string) (string, error) {
	a := NormalizeCoverageField(actor)
	if utf8.RuneCountInString(a) > MaxCoverageActor {
		return "", fmt.Errorf("%w: actor too long (max %d)", ErrFrontierInvalidInput, MaxCoverageActor)
	}
	return a, nil
}

// TaskFrontierActors returns the actor identities to materialize for
// actor-scoped risk areas. With no stored task credentials it returns [""]
// (one actor-agnostic cell). With accounts it returns ["anon", usernames...]
// (usernames only, never passwords, capped).
func (s *AssetStore) TaskFrontierActors(taskID int64) []string {
	if s == nil || s.db == nil || taskID <= 0 {
		return []string{""}
	}
	var usernames []string
	if err := s.scanStrings(&usernames, `SELECT DISTINCT btrim(username) FROM task_credentials
WHERE task_id=$1 AND btrim(username)<>'' ORDER BY 1 LIMIT $2`, taskID, maxFrontierActors); err != nil || len(usernames) == 0 {
		return []string{""}
	}
	seen := map[string]bool{"anon": true}
	actors := make([]string, 0, len(usernames)+1)
	actors = append(actors, "anon")
	for _, raw := range usernames {
		a, err := normalizeFrontierActor(raw)
		if err != nil || a == "" || seen[strings.ToLower(a)] {
			continue
		}
		seen[strings.ToLower(a)] = true
		actors = append(actors, a)
	}
	return actors
}

// frontierSurface is the parsed form of a cell surface used by the proof gate.
type frontierSurface struct {
	raw        string
	host, port string
	path       string // canonical template path; "" for host-as-a-whole
	web        bool
}

func frontierEffectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	}
	return ""
}

func frontierCanonicalPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return "/"
	}
	tpl := TemplatePath("/" + strings.Trim(p, "/"))
	segs := strings.Split(tpl, "/")
	for i, s := range segs {
		if strings.HasPrefix(s, "{") || strings.HasPrefix(s, ":") {
			segs[i] = "{}"
		}
	}
	return strings.Join(segs, "/")
}

var frontierHostLikeRe = regexp.MustCompile(`^(?:[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]*[a-z0-9_])?)+|localhost|\[[0-9a-f:.]+\])(?::\d+)?$`)

// ParseFrontierSurface splits a normalized (method-stripped) cell surface into
// host, port, canonical template path, and whether it is web-shaped. Non-web
// surfaces (for example "target" or "class: dns-takeover") return web=false.
func ParseFrontierSurface(surface string) (host, port, path string, web bool) {
	text := strings.TrimSpace(surface)
	if text == "" {
		return "", "", "", false
	}
	lower := strings.ToLower(text)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		u, err := url.Parse(text)
		if err != nil || u.Host == "" {
			return "", "", "", false
		}
		return strings.ToLower(u.Hostname()), frontierEffectivePort(u), frontierCanonicalPath(u.Path), true
	}
	if strings.HasPrefix(text, "/") {
		u, err := url.Parse(text)
		if err != nil {
			return "", "", "", false
		}
		return "", "", frontierCanonicalPath(u.Path), true
	}
	// Bare authority/path (Obsidra canonical route surface) or authority alone.
	if fields := strings.Fields(text); len(fields) == 2 && frontierHostLikeRe.MatchString(strings.ToLower(fields[0])) && strings.HasPrefix(fields[1], "/") {
		text = fields[0] + fields[1]
	}
	hostPart := text
	rest := ""
	if i := strings.IndexAny(text, "/?#"); i >= 0 {
		hostPart = text[:i]
		rest = text[i:]
	}
	if !frontierHostLikeRe.MatchString(strings.ToLower(hostPart)) {
		return "", "", "", false
	}
	u, err := url.Parse("//" + text)
	if err != nil || u.Host == "" {
		return "", "", "", false
	}
	p := ""
	if strings.Trim(rest, "/?#") != "" {
		p = frontierCanonicalPath(u.Path)
	}
	return strings.ToLower(u.Hostname()), frontierEffectivePort(u), p, true
}

func frontierDiscoveryRiskArea(riskArea string) bool {
	r := strings.ToLower(strings.TrimSpace(riskArea))
	if isFrontierRouteDiscoveryRiskArea(r) {
		return true
	}
	return false
}

func isFrontierRouteDiscoveryRiskArea(riskArea string) bool {
	switch r := strings.ToLower(strings.TrimSpace(riskArea)); r {
	case "route_discovery", "api_routes", "routes", "endpoints", "surface_discovery", "route_enumeration", "endpoint_enumeration":
		return true
	default:
		return strings.Contains(r, "route_discovery") || strings.Contains(r, "endpoint_discovery") || strings.Contains(r, "surface_discovery")
	}
}

// FrontierExchangeMatches reports whether a recorded exchange proves a result
// for the cell: same host (and port when the surface names one), same canonical
// path template, and the cell's HTTP method. A method-agnostic cell ("") matches
// any method; a host-only surface matches any path on the host; a route-discovery
// cell also matches paths below its template prefix.
func FrontierExchangeMatches(key FrontierKey, ex FrontierExchange) bool {
	nk, err := NormalizeFrontierKey(key)
	if err != nil {
		return false
	}
	if strings.TrimSpace(ex.URL) == "" {
		return false
	}
	if nk.Method != "" && !strings.EqualFold(strings.TrimSpace(ex.Method), nk.Method) {
		return false
	}
	host, port, path, web := ParseFrontierSurface(nk.Surface)
	if !web {
		// Target-scoped/non-web cells have no URL to compare: any recorded
		// exchange cited as proof is accepted (the caller resolved it).
		return true
	}
	u, err := url.Parse(strings.TrimSpace(ex.URL))
	if err != nil || u.Host == "" {
		return false
	}
	if host != "" && !strings.EqualFold(u.Hostname(), host) {
		return false
	}
	if host != "" && port != "" && frontierEffectivePort(u) != port {
		return false
	}
	exPath := frontierCanonicalPath(u.Path)
	if path == "" {
		return host != ""
	}
	if exPath == path {
		return true
	}
	if frontierDiscoveryRiskArea(nk.RiskArea) {
		prefix := strings.TrimSuffix(path, "/")
		if prefix != "" && strings.HasPrefix(exPath, prefix+"/") {
			return true
		}
	}
	return false
}

// frontierProofNeedsExchange reports whether a claimed outcome requires a
// matching recorded exchange to close the cell.
func frontierProofNeedsExchange(surface string, outcome string) bool {
	_, _, _, web := ParseFrontierSurface(surface)
	switch outcome {
	case OutcomeNoIssueFound, OutcomeRuledOut:
		return true
	case OutcomeNotApplicable:
		// A target-scoped class ("class: dns-takeover") may be marked not
		// applicable with a reason; a concrete route still needs proof it was
		// inspected.
		return web
	}
	return false
}

// EvaluateFrontierProof is the pure proof gate. It maps a claimed coverage
// outcome to the frontier state only when the cited recorded exchanges prove
// it. No matching exchange means the cell stays untested/open.
func EvaluateFrontierProof(key FrontierKey, outcome, evidence, reason string, cited []FrontierExchange) FrontierProofResult {
	res := FrontierProofResult{State: FrontierStateUntested}
	nk, err := NormalizeFrontierKey(key)
	if err != nil {
		res.Reason = "coverage cell stays open: " + err.Error()
		return res
	}
	outcome = strings.ToLower(strings.TrimSpace(outcome))
	evidence = strings.TrimSpace(evidence)
	reason = strings.TrimSpace(reason)

	var matching, otherMethod []string
	seen := map[string]bool{}
	for _, ex := range cited {
		id := strings.TrimSpace(ex.ID)
		if id == "" || seen[id] {
			continue
		}
		if FrontierExchangeMatches(nk, ex) {
			seen[id] = true
			matching = append(matching, id)
		} else if nk.Method != "" && strings.TrimSpace(ex.Method) != "" &&
			FrontierExchangeMatches(FrontierKey{Surface: nk.Surface, RiskArea: nk.RiskArea}, ex) {
			seen[id] = true
			otherMethod = append(otherMethod, id)
		}
		if len(matching) >= maxFrontierProofIDs {
			break
		}
	}
	res.ProofExchangeIDs = matching
	missingReason := func() string {
		if len(otherMethod) > 0 {
			return "coverage cell stays open: what it cites is about another HTTP method. Cite the id of a recorded exchange of this task that requested this surface" + frontierMethodSuffix(nk.Method)
		}
		return "coverage cell stays open: cite the id of a recorded exchange of this task that requested this surface" + frontierMethodSuffix(nk.Method)
	}
	switch outcome {
	case OutcomeReported:
		res.State = FrontierStateVulnerable
		res.Proven = true
	case OutcomeNoIssueFound:
		if evidence == "" {
			res.Reason = "coverage cell stays open: no_issue_found needs evidence citing the id of a recorded exchange"
			return res
		}
		if len(matching) == 0 {
			res.Reason = missingReason()
			return res
		}
		res.State = FrontierStateVerifiedClean
		res.Proven = true
	case OutcomeRuledOut:
		if reason == "" {
			res.Reason = "coverage cell stays open: ruled_out needs a reason"
			return res
		}
		if frontierProofNeedsExchange(nk.Surface, outcome) && len(matching) == 0 {
			res.Reason = missingReason()
			return res
		}
		res.State = FrontierStateOutOfScope
		res.Proven = true
	case OutcomeNotApplicable:
		if reason == "" {
			res.Reason = "coverage cell stays open: not_applicable needs a reason"
			return res
		}
		if frontierProofNeedsExchange(nk.Surface, outcome) && len(matching) == 0 {
			res.Reason = missingReason()
			return res
		}
		res.State = FrontierStateOutOfScope
		res.Proven = true
	case OutcomeNeedsFollowUp:
		res.Reason = "needs_follow_up: coverage cell stays open"
	default:
		res.Reason = "coverage cell stays open: unknown outcome " + outcome
	}
	return res
}

func frontierMethodSuffix(method string) string {
	if method == "" {
		return ""
	}
	return " with " + method
}

// FrontierStateForOutcome maps a raw coverage outcome to its target frontier
// state without proof gating. EvaluateFrontierProof is the gated entry point.
func FrontierStateForOutcome(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case OutcomeReported:
		return FrontierStateVulnerable
	case OutcomeNoIssueFound:
		return FrontierStateVerifiedClean
	case OutcomeRuledOut, OutcomeNotApplicable:
		return FrontierStateOutOfScope
	default:
		return FrontierStateUntested
	}
}

// frontierRiskPriority orders risk areas by workflow stage so discovery precedes
// access-control checks, followed by input/logic checks and client-side classes.
func frontierRiskPriority(riskArea string) int {
	key := normRiskArea(riskArea)
	if canon, ok := CanonicalCoverageClass(riskArea); ok {
		key = canon
	}
	if isFrontierRouteDiscoveryRiskArea(key) {
		return 0
	}
	for _, c := range CanonicalCoverageClasses {
		if c.Key != key {
			continue
		}
		switch c.Tier {
		case "infra":
			return 0
		case "access", "auth":
			return 1
		case "server", "logic":
			return 2
		default:
			return 3
		}
	}
	switch key {
	case "authn_authz", "authn_bypass", "session_mgmt", "idor_bola", "privilege_escalation", "csrf_cors":
		return 1
	case "injection", "sqli", "xss", "ssrf", "business_logic", "misconfig":
		return 2
	}
	return 3
}

// BuildFrontierSummary computes a deterministic CoverageFrontierReport from a
// list of frontier cells (pure function for unit tests and DB aggregation).
func BuildFrontierSummary(riskClasses []string, cells []FrontierCell, topN int) *CoverageFrontierReport {
	if riskClasses == nil {
		riskClasses = []string{}
	}
	counts := map[string]int{}
	open := make([]FrontierCell, 0)
	stalledCount, lateOpen := 0, 0
	for _, c := range cells {
		counts[c.State]++
		if c.StagnationCount > 0 {
			c.Stalled = true
			stalledCount++
		}
		if c.State == FrontierStateUntested || c.State == FrontierStateRunning {
			open = append(open, c)
			if c.Late {
				lateOpen++
			}
		}
	}
	sort.Slice(open, func(i, j int) bool {
		if open[i].Late != open[j].Late {
			return !open[i].Late
		}
		if open[i].State != open[j].State {
			return open[i].State == FrontierStateUntested
		}
		pi, pj := frontierRiskPriority(open[i].RiskArea), frontierRiskPriority(open[j].RiskArea)
		if pi != pj {
			return pi < pj
		}
		if open[i].RiskArea != open[j].RiskArea {
			return open[i].RiskArea < open[j].RiskArea
		}
		if open[i].Surface != open[j].Surface {
			return open[i].Surface < open[j].Surface
		}
		if open[i].Actor != open[j].Actor {
			return open[i].Actor < open[j].Actor
		}
		return open[i].Method < open[j].Method
	})
	if topN <= 0 {
		topN = 10
	}
	top := open
	if len(top) > topN {
		top = top[:topN]
	}
	return &CoverageFrontierReport{
		RiskClasses:      riskClasses,
		CountsByState:    counts,
		OpenCount:        len(open),
		TotalCount:       len(cells),
		Capped:           len(cells) >= MaxFrontierCellsPerTask,
		TopUncovered:     top,
		StalledCount:     stalledCount,
		LateOpenCount:    lateOpen,
		ProofGateEnabled: true,
	}
}

// FrontierEpochs is the frozen completion bar of one task, kept in settings
// under coverage.frontier.epochs.<taskID>. Bounds holds the newest
// coverage_frontier id of each epoch: ids only grow, so a cell above the last
// bound was found after it and does not gate completion.
type FrontierEpochs struct {
	Bounds []int64 `json:"bounds"`
	Inputs string  `json:"inputs"`
}

// Last returns the newest frozen frontier id, or 0 before the first epoch.
func (e FrontierEpochs) Last() int64 {
	if len(e.Bounds) == 0 {
		return 0
	}
	return e.Bounds[len(e.Bounds)-1]
}

// Late reports whether a cell was found after the last epoch was frozen.
// Without an epoch no cell is late: everything holds the task open.
func (e FrontierEpochs) Late(id int64) bool {
	return len(e.Bounds) > 0 && id > e.Last()
}

// Next advances the epoch after a look at the frontier: freeze the first epoch
// at the newest cell, and the next epoch when the current one is covered. Up to
// MaxCoverageEpochs; cells found after the last one are reported as late.
func (e FrontierEpochs) Next(inputs string, newestID int64, open, lateOpen int) FrontierEpochs {
	switch {
	case newestID <= 0:
		return e
	case len(e.Bounds) == 0 || e.Inputs != inputs:
		return FrontierEpochs{Bounds: []int64{newestID}, Inputs: inputs}
	case open == 0 && lateOpen > 0 && len(e.Bounds) < MaxCoverageEpochs:
		bounds := append(append([]int64(nil), e.Bounds...), newestID)
		return FrontierEpochs{Bounds: bounds, Inputs: inputs}
	}
	return e
}

func frontierEpochKey(taskID int64) string {
	return "coverage.frontier.epochs." + strconv.FormatInt(taskID, 10)
}

func readFrontierEpochs(q interface {
	QueryRow(query string, args ...any) *sql.Row
}, taskID int64) (FrontierEpochs, error) {
	var e FrontierEpochs
	var raw string
	err := q.QueryRow(`SELECT value FROM settings WHERE key=$1`, frontierEpochKey(taskID)).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return e, nil
	}
	if err != nil {
		return e, err
	}
	if json.Unmarshal([]byte(raw), &e) != nil {
		return FrontierEpochs{}, nil
	}
	return e, nil
}

// AdvanceFrontierEpoch freezes the first epoch of a task, and the next one when
// the current epoch is covered. inputs identifies the operator-owned inputs
// (scope/risk classes); when empty it is derived from the task's declared scope
// count. A change of inputs restarts the epochs.
func (s *AssetStore) AdvanceFrontierEpoch(taskID int64, inputs string) error {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return err
	}
	old, err := readFrontierEpochs(tx, taskID)
	if err != nil {
		return err
	}
	var newest int64
	var open, lateOpen int
	if err := tx.QueryRow(`SELECT COALESCE(max(id),0),
  COUNT(*) FILTER (WHERE id <= $2 AND state IN ('untested','running')),
  COUNT(*) FILTER (WHERE id > $2 AND state IN ('untested','running'))
FROM coverage_frontier WHERE task_id=$1`, taskID, old.Last()).Scan(&newest, &open, &lateOpen); err != nil {
		return err
	}
	if strings.TrimSpace(inputs) == "" {
		var scopeCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&scopeCount); err != nil {
			return err
		}
		inputs = fmt.Sprintf("scope=%d", scopeCount)
	}
	now := old.Next(inputs, newest, open, lateOpen)
	if len(now.Bounds) == len(old.Bounds) && now.Inputs == old.Inputs {
		if len(now.Bounds) > 0 {
			equal := true
			for i := range now.Bounds {
				if now.Bounds[i] != old.Bounds[i] {
					equal = false
					break
				}
			}
			if equal {
				return nil
			}
		} else {
			return nil
		}
	}
	raw, err := json.Marshal(now)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO settings(key,value) VALUES($1,$2)
ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now()`, frontierEpochKey(taskID), string(raw)); err != nil {
		return err
	}
	return tx.Commit()
}

// ResetFrontierEpochs forgets a task's persisted frontier epochs: a revived run
// is then held to every cell known by the time the next epoch is frozen,
// including cells the previous run left untested.
func (s *AssetStore) ResetFrontierEpochs(taskID int64) error {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil
	}
	_, err := s.db.Exec(`DELETE FROM settings WHERE key=$1`, frontierEpochKey(taskID))
	return err
}

const frontierCellColumns = `id, surface, risk_area, COALESCE(method,''), COALESCE(actor,''), state,
COALESCE(intent_id,0), COALESCE(evidence,''), COALESCE(proof_exchange_ids,'[]'::jsonb),
COALESCE(waiver_reason,''), COALESCE(waived_by,''), COALESCE(stagnation_count,0),
COALESCE(last_stagnation_exchange_id,''), last_stagnation_at, updated_at`

func scanFrontierCell(scan func(dest ...any) error) (*FrontierCell, error) {
	var c FrontierCell
	var raw []byte
	var lastStagnation sql.NullTime
	if err := scan(&c.ID, &c.Surface, &c.RiskArea, &c.Method, &c.Actor, &c.State, &c.IntentID,
		&c.Evidence, &raw, &c.WaiverReason, &c.WaivedBy, &c.StagnationCount,
		&c.LastStagnationExchangeID, &lastStagnation, &c.UpdatedAt); err != nil {
		return nil, err
	}
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &c.ProofExchangeIDs); err != nil {
			return nil, fmt.Errorf("decode frontier proof_exchange_ids: %w", err)
		}
	}
	if lastStagnation.Valid {
		t := lastStagnation.Time
		c.LastStagnationAt = &t
	}
	c.Stalled = c.StagnationCount > 0
	return &c, nil
}

func frontierClip(s string, max int) string {
	s = NormalizeCoverageField(s)
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return strings.TrimSpace(string(r[:max]))
}

func frontierProofIDsJSON(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	raw, _ := json.Marshal(ids)
	return string(raw)
}

// SeedCoverageFrontier inserts untested frontier cells up to
// MaxFrontierCellsPerTask. Existing cells are preserved untouched. It returns
// how many rows were added and whether candidates were omitted at the cap.
func (s *AssetStore) SeedCoverageFrontier(taskID int64, keys []FrontierKey) (int, bool, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(keys) == 0 {
		return 0, false, nil
	}
	seen := map[FrontierKey]bool{}
	valid := make([]FrontierKey, 0, len(keys))
	for _, k := range keys {
		nk, err := NormalizeFrontierKey(k)
		if err != nil || seen[nk] {
			continue
		}
		seen[nk] = true
		valid = append(valid, nk)
	}
	if len(valid) == 0 {
		return 0, false, nil
	}
	surfaces := make([]string, len(valid))
	risks := make([]string, len(valid))
	methods := make([]string, len(valid))
	actors := make([]string, len(valid))
	for i, k := range valid {
		surfaces[i], risks[i], methods[i], actors[i] = k.Surface, k.RiskArea, k.Method, k.Actor
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, false, err
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return 0, false, err
	}
	var missing int
	if err := tx.QueryRow(`
WITH candidates AS (
  SELECT surface, risk_area, method, actor
  FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) AS c(surface, risk_area, method, actor)
)
SELECT COUNT(*) FROM candidates c
WHERE NOT EXISTS (
  SELECT 1 FROM coverage_frontier f
  WHERE f.task_id=$1 AND f.surface=c.surface AND f.risk_area=c.risk_area
    AND f.method=c.method AND f.actor=c.actor
)`, taskID, surfaces, risks, methods, actors).Scan(&missing); err != nil {
		return 0, false, err
	}
	if missing == 0 {
		return 0, false, tx.Commit()
	}
	capacity := MaxFrontierCellsPerTask - current
	if capacity <= 0 {
		return 0, true, tx.Commit()
	}
	candidateCount := missing
	if candidateCount > capacity {
		candidateCount = capacity
	}
	res, err := tx.Exec(`
WITH candidates AS (
  SELECT surface, risk_area, method, actor, ord
  FROM unnest($2::text[], $3::text[], $4::text[], $5::text[]) WITH ORDINALITY AS c(surface, risk_area, method, actor, ord)
), new_candidates AS (
  SELECT c.surface, c.risk_area, c.method, c.actor
  FROM candidates c
  WHERE NOT EXISTS (
    SELECT 1 FROM coverage_frontier f
    WHERE f.task_id=$1 AND f.surface=c.surface AND f.risk_area=c.risk_area
      AND f.method=c.method AND f.actor=c.actor
  )
  ORDER BY c.ord
  LIMIT $6
)
INSERT INTO coverage_frontier(task_id, surface, risk_area, method, actor, state)
SELECT $1, surface, risk_area, method, actor, 'untested' FROM new_candidates
ON CONFLICT (task_id, surface, risk_area, method, actor) DO NOTHING`,
		taskID, surfaces, risks, methods, actors, candidateCount)
	if err != nil {
		return 0, false, err
	}
	added64, _ := res.RowsAffected()
	added := int(added64)
	capped := missing > added
	if err := tx.Commit(); err != nil {
		return 0, false, err
	}
	return added, capped, nil
}

// RecordFrontierOutcome applies the proof gate and, only when the claim is
// proven, stores the resulting state/proof exchange IDs. A result that is not
// proven neither closes nor creates a cell. Existing vulnerable cells are never
// downgraded by a clean claim, and waived cells stay waived unless a
// vulnerability is reported.
func (s *AssetStore) RecordFrontierOutcome(taskID int64, in FrontierOutcomeInput) (*FrontierOutcomeResult, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return nil, fmt.Errorf("%w: valid task_id is required", ErrFrontierInvalidInput)
	}
	outcome := strings.ToLower(strings.TrimSpace(in.Outcome))
	if !ValidCoverageOutcome(outcome) {
		return nil, fmt.Errorf("%w: outcome must be one of reported, no_issue_found, ruled_out, not_applicable, needs_follow_up", ErrFrontierInvalidInput)
	}
	nk, err := NormalizeFrontierKey(in.Key)
	if err != nil {
		return nil, err
	}
	evidence := frontierClip(in.Evidence, maxFrontierEvidence)
	reason := frontierClip(in.Reason, maxFrontierEvidence)
	proof := EvaluateFrontierProof(nk, outcome, evidence, reason, in.Exchanges)
	result := &FrontierOutcomeResult{
		Cell: FrontierCell{
			Surface: nk.Surface, RiskArea: nk.RiskArea, Method: nk.Method, Actor: nk.Actor,
			State: FrontierStateUntested, Evidence: evidence, ProofExchangeIDs: proof.ProofExchangeIDs,
			IntentID: in.IntentID, UpdatedAt: time.Now().UTC(),
		},
		Proven:  proof.Proven,
		Message: proof.Reason,
	}
	if !proof.Proven {
		return result, nil
	}
	state := proof.State
	proofJSON := frontierProofIDsJSON(proof.ProofExchangeIDs)
	var intentArg any
	if in.IntentID > 0 {
		intentArg = in.IntentID
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return nil, err
	}
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM coverage_frontier
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND method=$4 AND actor=$5)`,
		taskID, nk.Surface, nk.RiskArea, nk.Method, nk.Actor).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		row := tx.QueryRow(`UPDATE coverage_frontier
SET state = CASE
      WHEN state IN ('vulnerable','waived') AND $6 <> 'vulnerable' THEN state
      ELSE $6
    END,
    evidence = CASE WHEN $7 <> '' THEN $7 ELSE evidence END,
    proof_exchange_ids = CASE WHEN $8::jsonb <> '[]'::jsonb THEN $8::jsonb ELSE proof_exchange_ids END,
    intent_id = COALESCE($9, intent_id),
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND method=$4 AND actor=$5
RETURNING `+frontierCellColumns,
			taskID, nk.Surface, nk.RiskArea, nk.Method, nk.Actor, state, evidence, proofJSON, intentArg)
		cell, err := scanFrontierCell(func(dest ...any) error { return row.Scan(dest...) })
		if err != nil {
			return nil, err
		}
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		result.Cell = *cell
		result.Stored = true
		return result, nil
	}
	var current int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1`, taskID).Scan(&current); err != nil {
		return nil, err
	}
	if current >= MaxFrontierCellsPerTask {
		result.Message = fmt.Sprintf("coverage frontier full for this task (max %d cells); claim not stored", MaxFrontierCellsPerTask)
		return result, nil
	}
	row := tx.QueryRow(`INSERT INTO coverage_frontier(task_id, surface, risk_area, method, actor, state, intent_id, evidence, proof_exchange_ids)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)
RETURNING `+frontierCellColumns,
		taskID, nk.Surface, nk.RiskArea, nk.Method, nk.Actor, state, intentArg, evidence, proofJSON)
	cell, err := scanFrontierCell(func(dest ...any) error { return row.Scan(dest...) })
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	result.Cell = *cell
	result.Stored = true
	return result, nil
}

// MarkFrontierCellsRunning transitions matching untested cells to running for
// intentID so parallel work does not duplicate the same cell.
func (s *AssetStore) MarkFrontierCellsRunning(taskID, intentID int64, keys []FrontierKey) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 || len(keys) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, err
	}
	updated := 0
	for _, raw := range keys {
		k, err := NormalizeFrontierKey(raw)
		if err != nil {
			continue
		}
		res, err := tx.Exec(`UPDATE coverage_frontier
SET state='running', intent_id=$6, updated_at=now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND method=$4 AND actor=$5 AND state='untested'`,
			taskID, k.Surface, k.RiskArea, k.Method, k.Actor, intentID)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}

// ReleaseFrontierCellsRunning returns running cells for intentID to untested
// when the intent settles without recording a terminal outcome.
func (s *AssetStore) ReleaseFrontierCellsRunning(taskID, intentID int64) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || intentID <= 0 {
		return 0, nil
	}
	res, err := s.db.Exec(`UPDATE coverage_frontier
SET state='untested', updated_at=now()
WHERE task_id=$1 AND intent_id=$2 AND state='running'`, taskID, intentID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// WaiveFrontierCells marks open cells waived by an operator. A non-empty
// reason is required.
func (s *AssetStore) WaiveFrontierCells(taskID int64, keys []FrontierKey, reason, waivedBy string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return 0, fmt.Errorf("%w: valid task_id is required", ErrFrontierInvalidInput)
	}
	reason = NormalizeCoverageField(reason)
	if reason == "" {
		return 0, ErrWaiverReasonRequired
	}
	if utf8.RuneCountInString(reason) > maxWaiverReason {
		return 0, fmt.Errorf("%w: waiver reason too long (max %d)", ErrFrontierInvalidInput, maxWaiverReason)
	}
	if len(keys) == 0 {
		return 0, fmt.Errorf("%w: at least one frontier cell is required", ErrFrontierInvalidInput)
	}
	waivedBy = NormalizeCoverageField(waivedBy)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE`, taskID); err != nil {
		return 0, err
	}
	updated := 0
	for _, raw := range keys {
		k, err := NormalizeFrontierKey(raw)
		if err != nil {
			return 0, err
		}
		res, err := tx.Exec(`UPDATE coverage_frontier
SET state='waived', waiver_reason=$6, waived_by=$7, updated_at=now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND method=$4 AND actor=$5 AND state IN ('untested','running')`,
			taskID, k.Surface, k.RiskArea, k.Method, k.Actor, reason, waivedBy)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}

// MarkFrontierCellsStalled records a repeated response signature on open cells:
// stagnation_count is incremented and the last exchange id/time stored without
// changing state. Callers typically derive keys from the repeated surface.
func (s *AssetStore) MarkFrontierCellsStalled(taskID int64, keys []FrontierKey, exchangeID string) (int, error) {
	if s == nil || s.db == nil || taskID <= 0 || len(keys) == 0 {
		return 0, nil
	}
	exchangeID = frontierClip(exchangeID, 256)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	updated := 0
	for _, raw := range keys {
		k, err := NormalizeFrontierKey(raw)
		if err != nil {
			continue
		}
		res, err := tx.Exec(`UPDATE coverage_frontier
SET stagnation_count = stagnation_count + 1,
    last_stagnation_exchange_id = CASE WHEN $6 <> '' THEN $6 ELSE last_stagnation_exchange_id END,
    last_stagnation_at = CASE WHEN $6 <> '' THEN now() ELSE last_stagnation_at END,
    updated_at = now()
WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND method=$4 AND actor=$5 AND state IN ('untested','running')`,
			taskID, k.Surface, k.RiskArea, k.Method, k.Actor, exchangeID)
		if err != nil {
			return 0, err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			updated += int(n)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return updated, nil
}

// CoverageFrontierSummary returns the task's proof-gated frontier report.
func (s *AssetStore) CoverageFrontierSummary(taskID int64, topN int) (*CoverageFrontierReport, error) {
	if s == nil || s.db == nil || taskID <= 0 {
		return BuildFrontierSummary(nil, nil, topN), nil
	}
	epochs, err := readFrontierEpochs(s.db, taskID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.Query(`SELECT `+frontierCellColumns+`
FROM coverage_frontier WHERE task_id=$1 ORDER BY risk_area, surface, actor, method`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cells := make([]FrontierCell, 0)
	riskSet := map[string]bool{}
	for rows.Next() {
		c, err := scanFrontierCell(rows.Scan)
		if err != nil {
			return nil, err
		}
		c.Late = epochs.Late(c.ID)
		riskSet[c.RiskArea] = true
		cells = append(cells, *c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	risks := make([]string, 0, len(riskSet))
	for r := range riskSet {
		risks = append(risks, r)
	}
	sort.Strings(risks)
	rep := BuildFrontierSummary(risks, cells, topN)
	if rep.Epoch = len(epochs.Bounds); rep.Epoch > 0 {
		rep.MaxEpochs = MaxCoverageEpochs
	}
	return rep, nil
}

// ListFrontierProbesForTask returns the structured, executed probes recorded in
// the task's auth matrix. A row counts only when a verdict was recorded or a
// probe exchange id exists; planned/untested rows are not probes. Free-text
// coverage ledger entries are deliberately not treated as probes here.
func (d *DB) ListFrontierProbesForTask(ctx context.Context, taskID int64) ([]FrontierProbe, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT r.authority, r.path_template, r.method, c.relation,
       COALESCE(p.role_label,''), COALESCE(c.actor_principal_id,0),
       COALESCE(c.probe_status,0)
FROM auth_matrix_cells c
JOIN canonical_routes r ON r.id = c.route_id AND r.task_id = c.task_id
LEFT JOIN test_principals p ON p.id = c.actor_principal_id AND p.task_id = c.task_id
WHERE c.task_id = $1
  AND (c.verdict <> 'untested' OR btrim(COALESCE(c.probe_exchange_id,'')) <> '')
ORDER BY r.authority, r.path_template, r.method, c.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]FrontierProbe, 0)
	for rows.Next() {
		var p FrontierProbe
		var relation, role string
		var actorID int64
		if err := rows.Scan(&p.Host, &p.Route, &p.Method, &relation, &role, &actorID, &p.Status); err != nil {
			return nil, err
		}
		p.Method = strings.ToUpper(strings.TrimSpace(p.Method))
		if relation == "unauthenticated" {
			p.Principal = "anon"
		} else {
			label := strings.TrimSpace(role)
			if label == "" {
				if actorID > 0 {
					label = fmt.Sprintf("principal-%d", actorID)
				} else {
					label = "authenticated"
				}
			}
			p.Principal = "auth:" + label
		}
		out = append(out, p)
	}
	return out, rows.Err()
}
