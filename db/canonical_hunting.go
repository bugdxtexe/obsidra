package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// CanonicalMethodUnknown is the display label for a canonical route whose HTTP
// verb has never been evidenced. The stored method stays empty (see
// CanonicalMethodLabel) so an unevidenced observation is distinct from a
// proven GET route in the canonical key.
const CanonicalMethodUnknown = "UNKNOWN"

// CanonicalMethodLabel returns the display/planning label for a canonical
// route method. Empty values and legacy blanks never become GET: they are
// labelled UNKNOWN so the planner cannot mistake an unproven verb for GET.
func CanonicalMethodLabel(method string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		return CanonicalMethodUnknown
	}
	return m
}

// CanonicalRoute is one authoritative (task, authority, method, path_template) row.
type CanonicalRoute struct {
	ID                int64     `json:"id"`
	TaskID            int64     `json:"task_id"`
	AssetID           *int64    `json:"asset_id,omitempty"`
	Authority         string    `json:"authority"`
	Method            string    `json:"method"`
	PathTemplate      string    `json:"path_template"`
	ContentType       string    `json:"content_type,omitempty"`
	AuthScheme        string    `json:"auth_scheme"`
	ProvenanceSources []string  `json:"provenance_sources,omitempty"`
	FirstExchangeID   string    `json:"first_exchange_id,omitempty"`
	SeenCount         int64     `json:"seen_count"`
	FirstSeenAt       time.Time `json:"first_seen_at"`
	LastSeenAt        time.Time `json:"last_seen_at"`
}

// CanonicalInput is one distinct parameter vector on a CanonicalRoute.
type CanonicalInput struct {
	ID            int64     `json:"id"`
	TaskID        int64     `json:"task_id"`
	RouteID       int64     `json:"route_id"`
	Location      string    `json:"location"` // path|query|header|cookie|json_path|form|multipart|graphql_arg|xml_path
	ParamName     string    `json:"param_name"`
	InferredType  string    `json:"inferred_type"` // string|int|uuid|float|bool|json|jwt|file|unknown
	IsObjectID    bool      `json:"is_object_id"`
	IsStateToken  bool      `json:"is_state_token"`
	TestedClasses []string  `json:"tested_classes,omitempty"`
	FirstSeenAt   time.Time `json:"first_seen_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

// TestPrincipal represents an authenticated (or role-labeled) identity in a task's pool.
type TestPrincipal struct {
	ID              int64             `json:"id"`
	TaskID          int64             `json:"task_id"`
	VaultAccountID  string            `json:"vault_account_id,omitempty"`
	VaultAccountRef string            `json:"vault_account_ref,omitempty"`
	RoleLabel       string            `json:"role_label"`
	TenantLabel     string            `json:"tenant_label"`
	PrivilegeRank   int               `json:"privilege_rank"`
	AuthHeaders     map[string]string `json:"auth_headers,omitempty"`
	SessionStatus   string            `json:"session_status"`
}

// ObservedObject tracks a concrete resource ID owned by a specific principal/tenant.
type ObservedObject struct {
	ID               int64  `json:"id"`
	TaskID           int64  `json:"task_id"`
	ObjectType       string `json:"object_type"`
	ObjectIdentifier string `json:"object_identifier"`
	OwnerPrincipalID *int64 `json:"owner_principal_id,omitempty"`
	TenantLabel      string `json:"tenant_label"`
	SourceRouteID    *int64 `json:"source_route_id,omitempty"`
	SourceExchangeID string `json:"source_exchange_id,omitempty"`
	WorkflowState    string `json:"workflow_state"`
}

// AuthMatrixCell is one (route x object x actor x relation) cell in the authorization matrix.
type AuthMatrixCell struct {
	ID                 int64    `json:"id"`
	TaskID             int64    `json:"task_id"`
	RouteID            int64    `json:"route_id"`
	ObjectID           *int64   `json:"object_id,omitempty"`
	ActorPrincipalID   *int64   `json:"actor_principal_id,omitempty"`
	Relation           string   `json:"relation"` // owner|same_tenant_peer|cross_tenant|lower_role|higher_role|unauthenticated
	BaselineExchangeID string   `json:"baseline_exchange_id,omitempty"`
	ProbeExchangeID    string   `json:"probe_exchange_id,omitempty"`
	ProbeStatus        int      `json:"probe_status"`
	SimilarityScore    *float64 `json:"similarity_score,omitempty"`
	Verdict            string   `json:"verdict"` // untested|enforced|anomaly_candidate|confirmed_bypass|blocked_env
	IntentID           *int64   `json:"intent_id,omitempty"`
}

// Hypothesis is a durable, structured vulnerability lead in the hypotheses table.
type Hypothesis struct {
	ID                     int64   `json:"id"`
	TaskID                 int64   `json:"task_id"`
	ExplorationID          int64   `json:"exploration_id"`
	ParentIntentID         *int64  `json:"parent_intent_id,omitempty"`
	ClaimedIntentID        *int64  `json:"claimed_intent_id,omitempty"`
	RouteID                *int64  `json:"route_id,omitempty"`
	InputID                *int64  `json:"input_id,omitempty"`
	MatrixCellID           *int64  `json:"matrix_cell_id,omitempty"`
	VulnClass              string  `json:"vuln_class"`
	PreconditionExchangeID string  `json:"precondition_exchange_id,omitempty"`
	RequiredPrincipals     []int64 `json:"required_principals,omitempty"`
	ClaimSummary           string  `json:"claim_summary"`
	Confidence             float64 `json:"confidence"`
	State                  string  `json:"state"`          // proposed|queued|testing|confirmed|refuted|blocked
	TerminalCause          string  `json:"terminal_cause"` // clean_negative|waf_filtered|auth_expired|rate_limited|tool_error|budget_exhausted|finding_filed
	Falsifier              string  `json:"falsifier,omitempty"`
	QuestionKey            string  `json:"question_key,omitempty"`
	PredictedOutcome       string  `json:"predicted_outcome,omitempty"`
	CloseReason            string  `json:"close_reason,omitempty"`
	NewEvidence            string  `json:"new_evidence,omitempty"`
	ReopenReason           string  `json:"reopen_reason,omitempty"`
}

// ObservationRow maps to the observations table (schema.sql §H).
type ObservationRow struct {
	TaskID        int64
	ExplorationID int64
	IntentID      int64
	Worker        string
	Host          string
	Method        string
	URLTemplate   string
	Status        int
	StatusClass   string
	ContentType   string
	Shape         string
	BodyHash      string
	Tier          string
	AssetID       int64
	FactNodeID    int64
}

// DeriveCanonicalRouteAndInputs decomposes an endpoint URL and its captured parameter
// metadata into a canonical authority, path template, and typed input vectors across
// path placeholders, query keys, JSON body paths, form fields, headers, cookies, and GraphQL args.
func DeriveCanonicalRouteAndInputs(rawURL, method string, params []map[string]any) (authority, pathTemplate string, inputs []CanonicalInput) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return "", "", nil
	}
	authority = utf8Clean(strings.ToLower(u.Host))
	pathTemplate = TemplatePath(utf8Clean(u.Path))
	if pathTemplate == "" {
		pathTemplate = "/"
	}
	seen := map[string]bool{}
	addInput := func(in CanonicalInput) {
		key := in.Location + "|" + in.ParamName
		if in.ParamName == "" || seen[key] {
			return
		}
		seen[key] = true
		inputs = append(inputs, in)
	}

	// Extract path-parameter slots from normalized segments such as /{id}, /{uuid}, /{hex}, /{token}.
	segs := strings.Split(strings.Trim(pathTemplate, "/"), "/")
	for i, seg := range segs {
		if !strings.HasPrefix(seg, "{") || !strings.HasSuffix(seg, "}") {
			continue
		}
		prefix := fmt.Sprintf("seg%d", i)
		if i > 0 && !strings.HasPrefix(segs[i-1], "{") && segs[i-1] != "" {
			prefix = segs[i-1]
		}
		inferred := "string"
		switch seg {
		case "{id}", "{int}":
			inferred = "int"
		case "{uuid}":
			inferred = "uuid"
		}
		addInput(CanonicalInput{
			Location:     "path",
			ParamName:    prefix + "." + seg,
			InferredType: inferred,
			IsObjectID:   true,
		})
	}

	for _, p := range params {
		name := utf8Clean(strings.TrimSpace(fmt.Sprint(p["name"])))
		if name == "" || name == "<nil>" {
			continue
		}
		loc := normalizeCanonicalLocation(strings.TrimSpace(fmt.Sprint(p["location"])))
		isObj, isState, inferred := classifyParamSemantics(name)
		addInput(CanonicalInput{
			Location:     loc,
			ParamName:    name,
			InferredType: inferred,
			IsObjectID:   isObj,
			IsStateToken: isState,
		})
	}
	return authority, pathTemplate, inputs
}

func normalizeCanonicalLocation(loc string) string {
	switch strings.ToLower(loc) {
	case "path", "path_param":
		return "path"
	case "query":
		return "query"
	case "header":
		return "header"
	case "cookie":
		return "cookie"
	case "json", "json_path", "body":
		return "json_path"
	case "form", "urlencoded":
		return "form"
	case "multipart":
		return "multipart"
	case "graphql", "graphql_arg":
		return "graphql_arg"
	case "xml", "xml_path":
		return "xml_path"
	default:
		return "query"
	}
}

func classifyParamSemantics(name string) (isObjectID, isStateToken bool, inferredType string) {
	lower := strings.ToLower(name)
	if idx := strings.LastIndex(lower, "."); idx >= 0 {
		lower = lower[idx+1:]
	}
	inferredType = "string"
	if strings.Contains(lower, "uuid") || strings.Contains(lower, "guid") {
		inferredType = "uuid"
		isObjectID = true
	}
	if lower == "id" || strings.HasSuffix(lower, "_id") || strings.HasSuffix(lower, "id") && len(lower) > 2 && (strings.Contains(lower, "user") || strings.Contains(lower, "account") || strings.Contains(lower, "org") || strings.Contains(lower, "tenant") || strings.Contains(lower, "order") || strings.Contains(lower, "invoice") || strings.Contains(lower, "doc") || strings.Contains(lower, "project")) {
		isObjectID = true
		if inferredType == "string" {
			inferredType = "int"
		}
	}
	if strings.Contains(lower, "csrf") || strings.Contains(lower, "xsrf") || strings.Contains(lower, "nonce") || lower == "state" || strings.HasSuffix(lower, "_token") {
		isStateToken = true
	}
	if strings.Contains(lower, "amount") || strings.Contains(lower, "price") || strings.Contains(lower, "count") || strings.Contains(lower, "limit") {
		inferredType = "int"
	}
	return isObjectID, isStateToken, inferredType
}

// PlanAuthMatrixCells generates the deterministic authorization test matrix for one
// route, optional target object, and pool of principals.
func PlanAuthMatrixCells(route CanonicalRoute, obj *ObservedObject, principals []TestPrincipal) []AuthMatrixCell {
	var cells []AuthMatrixCell
	var objIDPtr *int64
	var ownerID int64
	noObject := obj == nil
	ownerTenant := "default"
	ownerRank := 10
	if obj != nil {
		id := obj.ID
		objIDPtr = &id
		ownerTenant = obj.TenantLabel
		if obj.OwnerPrincipalID != nil {
			ownerID = *obj.OwnerPrincipalID
		}
	}
	for _, p := range principals {
		if p.ID == ownerID {
			ownerRank = p.PrivilegeRank
			if ownerTenant == "" {
				ownerTenant = p.TenantLabel
			}
			break
		}
	}

	seenRel := map[string]bool{}
	addCell := func(actorID *int64, rel string) {
		actorKey := "nil"
		if actorID != nil {
			actorKey = strconv.FormatInt(*actorID, 10)
		}
		key := actorKey + "|" + rel
		if seenRel[key] {
			return
		}
		seenRel[key] = true
		cells = append(cells, AuthMatrixCell{
			TaskID:           route.TaskID,
			RouteID:          route.ID,
			ObjectID:         objIDPtr,
			ActorPrincipalID: actorID,
			Relation:         rel,
			Verdict:          "untested",
		})
	}

	for i := range principals {
		p := principals[i]
		if p.SessionStatus != "" && p.SessionStatus != "active" {
			continue
		}
		pid := p.ID
		switch {
		case ownerID > 0 && p.ID == ownerID:
			addCell(&pid, "owner")
		case noObject && p.PrivilegeRank < ownerRank:
			addCell(&pid, "lower_role")
		case noObject && p.PrivilegeRank > ownerRank:
			addCell(&pid, "higher_role")
		case noObject:
			addCell(&pid, "same_tenant_peer")
		case p.TenantLabel != ownerTenant:
			addCell(&pid, "cross_tenant")
		case p.PrivilegeRank < ownerRank:
			addCell(&pid, "lower_role")
		case p.PrivilegeRank > ownerRank:
			addCell(&pid, "higher_role")
		default:
			addCell(&pid, "same_tenant_peer")
		}
	}
	addCell(nil, "unauthenticated")
	return cells
}

// DifferentialEvaluation is the result of comparing an owner baseline, a negative
// control (nonexistent ID / unauthenticated error), and a cross-principal probe.
type DifferentialEvaluation struct {
	Verdict           string   `json:"verdict"` // enforced|anomaly_candidate|blocked_env
	SimilarityScore   float64  `json:"similarity_score"`
	MatchedCanaryKeys []string `json:"matched_canary_keys,omitempty"`
}

// EvaluateDifferentialVerdict performs the Tier-1 structural response comparison.
// Unlike a naive status-code or substring check, it compares the probe against BOTH
// the victim owner baseline and the negative control so soft-404s (HTTP 200 error JSON)
// are classified as enforced rather than false-positive IDORs.
func EvaluateDifferentialVerdict(baselineStatus int, baselineBody []byte, negControlStatus int, negControlBody []byte, probeStatus int, probeBody []byte) DifferentialEvaluation {
	if probeStatus == 401 || probeStatus == 403 || probeStatus == 404 || probeStatus == 410 || (probeStatus >= 300 && probeStatus < 400) {
		return DifferentialEvaluation{Verdict: "enforced", SimilarityScore: 0}
	}
	if probeStatus == 429 || probeStatus >= 500 || probeStatus == 0 {
		return DifferentialEvaluation{Verdict: "blocked_env", SimilarityScore: 0}
	}

	baseKV := flattenJSONLeafValues(baselineBody)
	negKV := flattenJSONLeafValues(negControlBody)
	probeKV := flattenJSONLeafValues(probeBody)

	if len(baseKV) > 0 && len(probeKV) > 0 {
		var canaryTotal int
		var matched []string
		for k, baseVal := range baseKV {
			if negVal, inNeg := negKV[k]; inNeg && negVal == baseVal {
				continue // shared boilerplate key/value present in error response too
			}
			canaryTotal++
			if probeVal, ok := probeKV[k]; ok && probeVal == baseVal {
				matched = append(matched, k)
			}
		}
		sort.Strings(matched)
		if canaryTotal == 0 {
			return DifferentialEvaluation{Verdict: "enforced", SimilarityScore: 0}
		}
		score := float64(len(matched)) / float64(canaryTotal)
		if len(matched) > 0 && score >= 0.5 {
			return DifferentialEvaluation{
				Verdict:           "anomaly_candidate",
				SimilarityScore:   score,
				MatchedCanaryKeys: matched,
			}
		}
		return DifferentialEvaluation{Verdict: "enforced", SimilarityScore: score}
	}

	// Fallback for non-JSON responses: compare normalized text against negative control vs baseline.
	baseStr := strings.TrimSpace(string(baselineBody))
	negStr := strings.TrimSpace(string(negControlBody))
	probeStr := strings.TrimSpace(string(probeBody))
	if probeStr == "" || probeStr == negStr {
		return DifferentialEvaluation{Verdict: "enforced", SimilarityScore: 0}
	}
	if baseStr != "" && probeStr == baseStr {
		return DifferentialEvaluation{Verdict: "anomaly_candidate", SimilarityScore: 1.0}
	}
	return DifferentialEvaluation{Verdict: "enforced", SimilarityScore: 0}
}

func flattenJSONLeafValues(raw []byte) map[string]string {
	var obj map[string]any
	if len(raw) == 0 || json.Unmarshal(raw, &obj) != nil || len(obj) == 0 {
		return nil
	}
	out := map[string]string{}
	var walk func(prefix string, m map[string]any, depth int)
	walk = func(prefix string, m map[string]any, depth int) {
		if depth > 4 {
			return
		}
		for k, v := range m {
			full := k
			if prefix != "" {
				full = prefix + "." + k
			}
			if sub, ok := v.(map[string]any); ok {
				walk(full, sub, depth+1)
				continue
			}
			val := fmt.Sprint(v)
			if val != "" && val != "<nil>" {
				out[full] = val
			}
		}
	}
	walk("", obj, 0)
	return out
}

// IngestCanonicalEndpoint upserts one canonical_routes row and all derived
// canonical_inputs rows for a task with unknown auth_scheme.
func (d *DB) IngestCanonicalEndpoint(ctx context.Context, taskID int64, assetID *int64, rawURL, method, source string, params []map[string]any) (int64, error) {
	return d.IngestCanonicalEndpointWithAuth(ctx, taskID, assetID, rawURL, method, source, params, "unknown")
}

// normalizeCanonicalAuthScheme maps an arbitrary auth scheme tag to the valid
// canonical_routes.auth_scheme CHECK constraint set.
func normalizeCanonicalAuthScheme(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "none", "cookie", "bearer", "basic", "api_key", "custom", "multi":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "unknown"
	}
}

// IsNoiseCanonicalPath filters static assets, WAF/CDN challenge endpoints, and
// sitemap/robots boilerplate so brochureware pages never bloat canonical_routes
// or distort wide-scope host rankings.
func IsNoiseCanonicalPath(pathTpl string) bool {
	low := strings.ToLower(strings.TrimSpace(pathTpl))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "/_incapsula_resource") ||
		strings.HasPrefix(low, "/cdn-cgi/") ||
		strings.HasPrefix(low, "/.well-known/acme-challenge") ||
		low == "/robots.txt" ||
		low == "/favicon.ico" ||
		strings.Contains(low, "sitemap") && strings.HasSuffix(low, ".xml") ||
		strings.HasSuffix(low, "/manifest.json") {
		return true
	}
	if i := strings.IndexAny(low, "?#"); i >= 0 {
		low = low[:i]
	}
	for _, ext := range []string{
		".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".avif",
		".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".mp3", ".webm", ".avi",
		".mov", ".pdf", ".map", ".js", ".mjs",
	} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

// IngestDropReason explains why an ingest was dropped without being an error
// (DB-11). Previously every drop returned (0, nil) — indistinguishable from a
// successful upsert that happened to return no id — so silent surface loss was
// invisible to callers and operators.
type IngestDropReason string

const (
	IngestDropNone            IngestDropReason = ""                    // ingested (route id returned)
	IngestDropInvalidTask     IngestDropReason = "invalid_task"        // nil DB or taskID <= 0
	IngestDropInvalidURL      IngestDropReason = "invalid_url"         // unparseable URL / no host / no path
	IngestDropNoisePath       IngestDropReason = "noise_path"          // static-asset/WAF/sitemap noise path
	IngestDropOutOfScope      IngestDropReason = "out_of_scope"        // host not in the task's authorized scope
	IngestDropScopeLookupFail IngestDropReason = "scope_lookup_failed" // scope store errored (fail-closed skip)
)

// promoteUnknownCanonicalRoute turns an empty-method route for the same
// (task, authority, path_template) into a now-proven verb in place. The
// NOT EXISTS guard leaves an already-known concrete row authoritative, so the
// unique canonical key can never be violated; callers fall back to the normal
// upsert when no row is promoted.
func (d *DB) promoteUnknownCanonicalRoute(ctx context.Context, taskID int64, assetID *int64, authority, pathTpl, method, authScheme, srcJSON string) (int64, error) {
	var routeID int64
	err := d.QueryRowContext(ctx, `
UPDATE canonical_routes
SET method = $4,
    asset_id = COALESCE($2, asset_id),
    auth_scheme = CASE
        WHEN $6 IN ('unknown', '') THEN canonical_routes.auth_scheme
        WHEN canonical_routes.auth_scheme IN ('unknown', '') THEN $6
        WHEN canonical_routes.auth_scheme = $6 THEN canonical_routes.auth_scheme
        WHEN canonical_routes.auth_scheme = 'none' THEN $6
        WHEN $6 = 'none' THEN canonical_routes.auth_scheme
        ELSE 'multi'
    END,
    provenance_sources = CASE
        WHEN jsonb_array_length($7::jsonb) = 0 THEN canonical_routes.provenance_sources
        WHEN canonical_routes.provenance_sources @> $7::jsonb THEN canonical_routes.provenance_sources
        ELSE canonical_routes.provenance_sources || $7::jsonb
    END,
    seen_count = canonical_routes.seen_count + 1,
    last_seen_at = now()
WHERE task_id = $1
  AND authority = $3
  AND path_template = $5
  AND method = ''
  AND NOT EXISTS (
      SELECT 1 FROM canonical_routes known
      WHERE known.task_id = $1
        AND known.authority = $3
        AND known.path_template = $5
        AND known.method = $4
  )
RETURNING id`, taskID, assetID, authority, method, pathTpl, authScheme, srcJSON).Scan(&routeID)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return routeID, err
}

// IngestCanonicalEndpointWithAuth upserts one canonical_routes row with its
// observed auth_scheme (never downgrading a concrete auth scheme to unknown/none,
// and promoting distinct concrete schemes to multi) and all derived canonical_inputs.
//
// Kept for compatibility with server/agent callers: drops return (0, nil).
// New db-internal callers should use IngestCanonicalEndpointWithAuthResult to
// observe WHY a drop happened (DB-11).
func (d *DB) IngestCanonicalEndpointWithAuth(ctx context.Context, taskID int64, assetID *int64, rawURL, method, source string, params []map[string]any, authScheme string) (int64, error) {
	id, _, err := d.IngestCanonicalEndpointWithAuthResult(ctx, taskID, assetID, rawURL, method, source, params, authScheme)
	return id, err
}

// IngestCanonicalEndpointWithAuthResult is IngestCanonicalEndpointWithAuth
// plus the typed drop reason. On success reason is IngestDropNone and id is
// the canonical_routes id. A drop is (0, reason, nil); a real failure is
// (0, reason-so-far, err).
func (d *DB) IngestCanonicalEndpointWithAuthResult(ctx context.Context, taskID int64, assetID *int64, rawURL, method, source string, params []map[string]any, authScheme string) (int64, IngestDropReason, error) {
	if d == nil || taskID <= 0 {
		return 0, IngestDropInvalidTask, nil
	}
	authority, pathTpl, inputs := DeriveCanonicalRouteAndInputs(rawURL, method, params)
	if authority == "" || pathTpl == "" {
		return 0, IngestDropInvalidURL, nil
	}
	if IsNoiseCanonicalPath(pathTpl) {
		return 0, IngestDropNoisePath, nil
	}
	if as := d.Assets(); as != nil {
		// Fail closed (DB-1): a failed scope lookup skips the ingest like a
		// denial, so an out-of-scope host cannot enter the canonical surface
		// while the scope store is erroring.
		allowed, lookupErr := as.TaskAllowsHostAuthorized(taskID, stripHostPort(authority))
		if !scopeDecisionAllows(allowed, lookupErr) {
			if lookupErr != nil {
				log.Printf("[canonical] task %d: skipped ingest of %s: scope lookup failed: %v", taskID, stripHostPort(authority), lookupErr)
				return 0, IngestDropScopeLookupFail, nil
			}
			return 0, IngestDropOutOfScope, nil
		}
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	// AF-03/AF-15: no implicit GET. An observation whose verb was never
	// evidenced stays method-less in canonical_routes; consumers label it
	// UNKNOWN through CanonicalMethodLabel.
	authScheme = normalizeCanonicalAuthScheme(authScheme)
	source = strings.TrimSpace(source)
	srcList := []string{}
	if source != "" {
		srcList = []string{source}
	}
	srcJSON, _ := json.Marshal(srcList)
	var routeID int64
	if method != "" {
		// If this path was first stored without an evidenced verb, traffic or
		// another proven observation can promote that same row in place. The
		// route keeps its id, inputs and earlier provenance instead of leaving
		// a duplicate unevidenced row beside the known route.
		promotedID, perr := d.promoteUnknownCanonicalRoute(ctx, taskID, assetID, authority, pathTpl, method, authScheme, string(srcJSON))
		if perr != nil {
			return 0, IngestDropNone, perr
		}
		routeID = promotedID
	}
	var err error
	if routeID == 0 {
		err = d.QueryRowContext(ctx, `
INSERT INTO canonical_routes(task_id, asset_id, authority, method, path_template, auth_scheme, provenance_sources)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
ON CONFLICT (task_id, authority, method, path_template) DO UPDATE
SET asset_id = COALESCE(EXCLUDED.asset_id, canonical_routes.asset_id),
    auth_scheme = CASE
        WHEN EXCLUDED.auth_scheme IN ('unknown', '') THEN canonical_routes.auth_scheme
        WHEN canonical_routes.auth_scheme IN ('unknown', '') THEN EXCLUDED.auth_scheme
        WHEN canonical_routes.auth_scheme = EXCLUDED.auth_scheme THEN canonical_routes.auth_scheme
        WHEN canonical_routes.auth_scheme = 'none' THEN EXCLUDED.auth_scheme
        WHEN EXCLUDED.auth_scheme = 'none' THEN canonical_routes.auth_scheme
        ELSE 'multi'
    END,
    provenance_sources = CASE
        WHEN jsonb_array_length(EXCLUDED.provenance_sources) = 0 THEN canonical_routes.provenance_sources
        WHEN canonical_routes.provenance_sources @> EXCLUDED.provenance_sources THEN canonical_routes.provenance_sources
        ELSE canonical_routes.provenance_sources || EXCLUDED.provenance_sources
    END,
    seen_count = canonical_routes.seen_count + 1,
    last_seen_at = now()
RETURNING id`, taskID, assetID, authority, method, pathTpl, authScheme, string(srcJSON)).Scan(&routeID)
	}
	if err != nil {
		return 0, IngestDropNone, err
	}
	// DB-11: aggregate per-input failures into ONE log line per ingest instead
	// of one line per failed input (a poisoned batch used to spam the log and
	// still look like success to the caller).
	inputFailures := 0
	var firstInputErr error
	for _, in := range inputs {
		if _, ierr := d.ExecContext(ctx, `
INSERT INTO canonical_inputs(task_id, route_id, location, param_name, inferred_type, is_object_id, is_state_token)
VALUES ($1, $2, $3, $4, $5, $6, $7)
ON CONFLICT (route_id, location, param_name) DO UPDATE
SET is_object_id = canonical_inputs.is_object_id OR EXCLUDED.is_object_id,
    is_state_token = canonical_inputs.is_state_token OR EXCLUDED.is_state_token,
    last_seen_at = now()`,
			taskID, routeID, in.Location, in.ParamName, in.InferredType, in.IsObjectID, in.IsStateToken); ierr != nil {
			inputFailures++
			if firstInputErr == nil {
				firstInputErr = ierr
			}
		}
	}
	if inputFailures > 0 {
		log.Printf("[db] canonical_inputs upsert failed for %d/%d input(s) (task=%d route=%d): first error: %v",
			inputFailures, len(inputs), taskID, routeID, firstInputErr)
	}
	return routeID, IngestDropNone, nil
}

// RecordObservation writes a deduplicated per-response observation into the
// observations table (schema.sql §H).
func (d *DB) RecordObservation(ctx context.Context, obs ObservationRow) error {
	if d == nil || obs.TaskID <= 0 || obs.Host == "" || obs.URLTemplate == "" {
		return nil
	}
	_, err := d.ExecContext(ctx, `
INSERT INTO observations(task_id, exploration_id, intent_id, worker, host, method, url_template, status, status_class, content_type, shape, body_hash, tier, asset_id, fact_node_id)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)
ON CONFLICT (task_id, host, method, url_template, status, (md5(shape))) DO NOTHING`,
		obs.TaskID, obs.ExplorationID, obs.IntentID, utf8Clean(obs.Worker),
		utf8Clean(obs.Host), utf8Clean(obs.Method), utf8Clean(obs.URLTemplate),
		obs.Status, utf8Clean(obs.StatusClass), utf8Clean(obs.ContentType),
		utf8Clean(obs.Shape), utf8Clean(obs.BodyHash), utf8Clean(obs.Tier),
		obs.AssetID, obs.FactNodeID)
	return err
}

// ProposeHypothesis persists a structured vulnerability lead in the hypotheses ledger.
func (d *DB) ProposeHypothesis(ctx context.Context, h Hypothesis) (int64, error) {
	if d == nil || h.TaskID <= 0 || h.ExplorationID <= 0 {
		return 0, fmt.Errorf("propose_hypothesis requires an active task and exploration context")
	}
	state := strings.TrimSpace(h.State)
	if state == "" {
		state = "proposed"
	}
	conf := h.Confidence
	if conf <= 0 || conf > 1 {
		conf = 0.5
	}
	// F6 (slice-4 review): experiment metadata on hypotheses is bounded and
	// control-free; overlong/NUL values are refused rather than silently stored.
	if strings.ContainsRune(h.Falsifier, 0) || len([]rune(strings.TrimSpace(h.Falsifier))) > 500 {
		return 0, fmt.Errorf("falsifier must be control-free and <=500 characters")
	}
	if strings.ContainsRune(h.QuestionKey, 0) || len([]rune(strings.TrimSpace(h.QuestionKey))) > 200 {
		return 0, fmt.Errorf("question_key must be control-free and <=200 characters")
	}
	if strings.ContainsRune(h.PredictedOutcome, 0) || len([]rune(strings.TrimSpace(h.PredictedOutcome))) > 500 {
		return 0, fmt.Errorf("predicted_outcome must be control-free and <=500 characters")
	}
	principals := h.RequiredPrincipals
	if principals == nil {
		principals = []int64{}
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO hypotheses(task_id, exploration_id, parent_intent_id, claimed_intent_id, route_id, input_id, matrix_cell_id, vuln_class, precondition_exchange_id, required_principals, claim_summary, confidence, state, terminal_cause, falsifier, question_key, predicted_outcome)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17)
RETURNING id`,
		h.TaskID, h.ExplorationID, h.ParentIntentID, h.ClaimedIntentID,
		h.RouteID, h.InputID, h.MatrixCellID, utf8Clean(h.VulnClass),
		utf8Clean(h.PreconditionExchangeID), principals, utf8Clean(h.ClaimSummary),
		conf, state, utf8Clean(h.TerminalCause), utf8Clean(h.Falsifier), strings.TrimSpace(h.QuestionKey), utf8Clean(h.PredictedOutcome)).Scan(&id)
	if err != nil {
		return 0, err
	}
	// A lead filed already refuted takes its coordinates out of the backlog
	// immediately; blocked leads (WAF/auth/rate-limit/budget) must NOT mark
	// coordinates tested so temporary blockers never suppress retries.
	if shouldMarkHypothesisCoordinatesTested(state) {
		h.ID = id
		h.VulnClass = strings.TrimSpace(h.VulnClass)
		d.markHypothesisCoordinatesTested(ctx, h)
	}
	return id, nil
}

// shouldMarkHypothesisCoordinatesTested reports whether a hypothesis state proves
// the direction was actually tested and disproven. Only "refuted" qualifies:
// "blocked" means WAF, auth expiry, rate limiting, tool errors, or budget stopped
// testing before the direction was exercised.
func shouldMarkHypothesisCoordinatesTested(state string) bool {
	return strings.TrimSpace(state) == "refuted"
}

// blockingTerminalCauses classify a closed hypothesis as blocked (could not test)
// rather than refuted (tested, disproven).
var blockingTerminalCauses = map[string]bool{
	"waf_filtered": true, "auth_expired": true, "rate_limited": true,
	"tool_error": true, "budget_exhausted": true,
	// needs_source: a value-gated direction whose value's source is not known
	// yet. It closes as blocked (coordinates are NOT marked tested) and the
	// variant guard skips it, so the direction stays open for new variants.
	"needs_source":      true,
	"edge_rate_limited": true, "edge_challenge": true, "edge_soft_404": true,
	"edge_waf_block": true, "edge_gateway_error": true, "edge_timeout": true, "edge_ambiguous": true,
}

// confirmedTerminalCauses classify a closed hypothesis as proven. finding_filed
// means the hypothesis was accepted as a finding, not merely disproven.
var confirmedTerminalCauses = map[string]bool{
	"finding_filed": true,
}

// validTerminalCauses mirrors the hypotheses.terminal_cause CHECK constraint.
var validTerminalCauses = map[string]bool{
	"": true, "clean_negative": true, "waf_filtered": true, "auth_expired": true,
	"rate_limited": true, "tool_error": true, "budget_exhausted": true, "finding_filed": true,
	"edge_rate_limited": true, "edge_challenge": true, "edge_soft_404": true,
	"edge_waf_block": true, "edge_gateway_error": true, "edge_timeout": true, "edge_ambiguous": true,
	"genuine": true, "needs_source": true,
}

// CloseStateForCause maps a terminal cause to the terminal state: a blocking
// cause means the direction was never really tested, so it is blocked, not
// refuted; finding_filed means the hypothesis was proven and accepted as a
// finding, so it is confirmed.
func CloseStateForCause(cause string) string {
	if confirmedTerminalCauses[cause] {
		return "confirmed"
	}
	if blockingTerminalCauses[cause] {
		return "blocked"
	}
	return "refuted"
}

// CloseHypothesis moves a hypothesis to a terminal state (confirmed|refuted|blocked)
// with a free-text close_reason, and marks its canonical coordinates tested for the
// hypothesis's class so the canonical backlog stops offering the dead direction:
// the first line of defense is that no variant intent is ever dispatched.
func (d *DB) CloseHypothesis(ctx context.Context, id int64, state, closeReason, terminalCause string) (Hypothesis, error) {
	return d.closeHypothesis(ctx, 0, id, state, closeReason, terminalCause)
}

// CloseHypothesisForTask is CloseHypothesis scoped to one task. The UPDATE
// predicate includes task_id, so a sequential id belonging to another task can
// neither be closed nor have its canonical coordinates marked tested.
func (d *DB) CloseHypothesisForTask(ctx context.Context, taskID, id int64, state, closeReason, terminalCause string) (Hypothesis, error) {
	if taskID <= 0 {
		return Hypothesis{}, fmt.Errorf("closing a hypothesis requires a positive task id")
	}
	return d.closeHypothesis(ctx, taskID, id, state, closeReason, terminalCause)
}

func (d *DB) closeHypothesis(ctx context.Context, taskID, id int64, state, closeReason, terminalCause string) (Hypothesis, error) {
	if d == nil {
		return Hypothesis{}, fmt.Errorf("no database")
	}
	state = strings.TrimSpace(state)
	if state == "" {
		state = CloseStateForCause(terminalCause)
	}
	if state != "confirmed" && state != "refuted" && state != "blocked" {
		return Hypothesis{}, fmt.Errorf("close state must be confirmed, refuted or blocked, got %q", state)
	}
	closeReason = strings.TrimSpace(closeReason)
	if closeReason == "" {
		return Hypothesis{}, fmt.Errorf("close_reason is required when closing a hypothesis")
	}
	terminalCause = strings.TrimSpace(terminalCause)
	if !validTerminalCauses[terminalCause] {
		return Hypothesis{}, fmt.Errorf("unknown terminal_cause %q", terminalCause)
	}
	if terminalCause != "" {
		if want := CloseStateForCause(terminalCause); want != state {
			return Hypothesis{}, fmt.Errorf("close state %q does not match terminal cause %q (expected %q)", state, terminalCause, want)
		}
	}
	query := `
UPDATE hypotheses SET state=$2, close_reason=$3, terminal_cause=$4
WHERE id=$1 AND state NOT IN ('refuted','blocked','confirmed')`
	args := []any{id, state, utf8Clean(closeReason), utf8Clean(terminalCause)}
	if taskID > 0 {
		query += ` AND task_id=$5`
		args = append(args, taskID)
	}
	res, err := d.ExecContext(ctx, query, args...)
	if err != nil {
		return Hypothesis{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if taskID > 0 {
			return Hypothesis{}, fmt.Errorf("hypothesis #%d not found in task %d or already closed", id, taskID)
		}
		return Hypothesis{}, fmt.Errorf("hypothesis #%d not found or already closed", id)
	}
	var h Hypothesis
	if taskID > 0 {
		h, err = d.GetHypothesisForTask(ctx, taskID, id)
	} else {
		h, err = d.GetHypothesis(ctx, id)
	}
	if err != nil {
		return Hypothesis{}, err
	}
	if shouldMarkHypothesisCoordinatesTested(h.State) {
		d.markHypothesisCoordinatesTested(ctx, h)
	}
	return h, nil
}

// ReopenHypothesis returns a refuted/blocked hypothesis to proposed. Both the new
// evidence and the reason the old close no longer holds are required, so a reopened
// direction carries its own justification for the audit trail.
func (d *DB) ReopenHypothesis(ctx context.Context, id int64, newEvidence, reopenReason string) (Hypothesis, error) {
	return d.reopenHypothesis(ctx, 0, id, newEvidence, reopenReason)
}

// ReopenHypothesisForTask scopes the reopen mutation to taskID; a hypothesis
// owned by another task is untouched and reported as not found.
func (d *DB) ReopenHypothesisForTask(ctx context.Context, taskID, id int64, newEvidence, reopenReason string) (Hypothesis, error) {
	if taskID <= 0 {
		return Hypothesis{}, fmt.Errorf("reopening a hypothesis requires a positive task id")
	}
	return d.reopenHypothesis(ctx, taskID, id, newEvidence, reopenReason)
}

func (d *DB) reopenHypothesis(ctx context.Context, taskID, id int64, newEvidence, reopenReason string) (Hypothesis, error) {
	if d == nil {
		return Hypothesis{}, fmt.Errorf("no database")
	}
	newEvidence = strings.TrimSpace(newEvidence)
	reopenReason = strings.TrimSpace(reopenReason)
	if newEvidence == "" || reopenReason == "" {
		return Hypothesis{}, fmt.Errorf("reopening a closed hypothesis requires both new_evidence and reopen_reason")
	}
	query := `
UPDATE hypotheses SET state='proposed', terminal_cause='', new_evidence=$2, reopen_reason=$3
WHERE id=$1 AND state IN ('refuted','blocked')`
	args := []any{id, utf8Clean(newEvidence), utf8Clean(reopenReason)}
	if taskID > 0 {
		query += ` AND task_id=$4`
		args = append(args, taskID)
	}
	res, err := d.ExecContext(ctx, query, args...)
	if err != nil {
		return Hypothesis{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if taskID > 0 {
			return Hypothesis{}, fmt.Errorf("hypothesis #%d not found in task %d or not closed", id, taskID)
		}
		return Hypothesis{}, fmt.Errorf("hypothesis #%d not found or not closed", id)
	}
	if taskID > 0 {
		return d.GetHypothesisForTask(ctx, taskID, id)
	}
	return d.GetHypothesis(ctx, id)
}

// GetHypothesis returns one hypothesis row by id. required_principals is write-only
// through ProposeHypothesis: pgx stdlib returns bigint[] as text through
// database/sql, and no read path needs it here (the choice ListTaskCanonicalSurface
// already makes).
func (d *DB) GetHypothesis(ctx context.Context, id int64) (Hypothesis, error) {
	return d.getHypothesis(ctx, 0, id)
}

// GetHypothesisForTask returns one hypothesis only when it belongs to taskID.
func (d *DB) GetHypothesisForTask(ctx context.Context, taskID, id int64) (Hypothesis, error) {
	if taskID <= 0 {
		return Hypothesis{}, fmt.Errorf("hypothesis lookup requires a positive task id")
	}
	return d.getHypothesis(ctx, taskID, id)
}

func (d *DB) getHypothesis(ctx context.Context, taskID, id int64) (Hypothesis, error) {
	var h Hypothesis
	query := `
SELECT id, task_id, exploration_id, parent_intent_id, claimed_intent_id, route_id, input_id, matrix_cell_id,
       vuln_class, precondition_exchange_id, claim_summary, confidence, state, terminal_cause,
       COALESCE(falsifier,''), COALESCE(question_key,''), COALESCE(predicted_outcome,''),
       close_reason, new_evidence, reopen_reason
FROM hypotheses WHERE id=$1`
	args := []any{id}
	if taskID > 0 {
		query += ` AND task_id=$2`
		args = append(args, taskID)
	}
	err := d.QueryRowContext(ctx, query, args...).Scan(
		&h.ID, &h.TaskID, &h.ExplorationID, &h.ParentIntentID, &h.ClaimedIntentID,
		&h.RouteID, &h.InputID, &h.MatrixCellID, &h.VulnClass, &h.PreconditionExchangeID,
		&h.ClaimSummary, &h.Confidence, &h.State, &h.TerminalCause,
		&h.Falsifier, &h.QuestionKey, &h.PredictedOutcome,
		&h.CloseReason, &h.NewEvidence, &h.ReopenReason)
	return h, err
}

// TaskHypotheses lists a task's hypotheses newest-first for the planner overview.
func (d *DB) TaskHypotheses(ctx context.Context, taskID int64, limit int) ([]Hypothesis, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, exploration_id, parent_intent_id, claimed_intent_id, route_id, input_id, matrix_cell_id,
       vuln_class, precondition_exchange_id, claim_summary, confidence, state, terminal_cause,
       COALESCE(falsifier,''), COALESCE(question_key,''), COALESCE(predicted_outcome,''),
       close_reason, new_evidence, reopen_reason
FROM hypotheses WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Hypothesis{}
	for rows.Next() {
		var h Hypothesis
		if err := rows.Scan(&h.ID, &h.TaskID, &h.ExplorationID, &h.ParentIntentID, &h.ClaimedIntentID,
			&h.RouteID, &h.InputID, &h.MatrixCellID, &h.VulnClass, &h.PreconditionExchangeID,
			&h.ClaimSummary, &h.Confidence, &h.State, &h.TerminalCause,
			&h.Falsifier, &h.QuestionKey, &h.PredictedOutcome,
			&h.CloseReason, &h.NewEvidence, &h.ReopenReason); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// ClosedHypothesesForTask returns the refuted/blocked hypotheses the add_intent
// guard matches variants against.
func (d *DB) ClosedHypothesesForTask(ctx context.Context, taskID int64) ([]Hypothesis, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	hyps, err := d.TaskHypotheses(ctx, taskID, 500)
	if err != nil {
		return nil, err
	}
	out := hyps[:0]
	for _, h := range hyps {
		if h.State == "refuted" || h.State == "blocked" {
			out = append(out, h)
		}
	}
	return out, nil
}

// markHypothesisCoordinatesTested stamps the hypothesis's vuln class onto the
// tested_classes of its canonical coordinates, so a closed direction leaves the
// backlog. Best-effort: a hypothesis without coordinates marks nothing.
func (d *DB) markHypothesisCoordinatesTested(ctx context.Context, h Hypothesis) {
	class := NormalizeIntentClass(h.VulnClass)
	if class == "" {
		class = strings.TrimSpace(h.VulnClass)
	}
	if class == "" || (h.RouteID == nil && h.InputID == nil) {
		return
	}
	if h.InputID != nil {
		if _, err := d.ExecContext(ctx, `
UPDATE canonical_inputs
SET tested_classes = (SELECT array(SELECT DISTINCT c FROM unnest(tested_classes || ARRAY[$2]::text[]) AS c)),
    last_seen_at = now()
WHERE id = $1 AND NOT ($2 = ANY(tested_classes))`, *h.InputID, class); err != nil {
			logDiscarded(fmt.Sprintf("markHypothesisCoordinatesTested input_id=%d class=%s", *h.InputID, class), err)
		}
	}
	if h.RouteID != nil {
		if _, err := d.ExecContext(ctx, `
UPDATE canonical_inputs
SET tested_classes = (SELECT array(SELECT DISTINCT c FROM unnest(tested_classes || ARRAY[$2]::text[]) AS c)),
    last_seen_at = now()
WHERE route_id = $1 AND NOT ($2 = ANY(tested_classes))`, *h.RouteID, class); err != nil {
			logDiscarded(fmt.Sprintf("markHypothesisCoordinatesTested route_id=%d class=%s", *h.RouteID, class), err)
		}
	}
}

// ListTaskCanonicalSurface returns the canonical routes, inputs, and active hypotheses
// for a task so the planner and workers can inspect the structured denominator.
func (d *DB) ListTaskCanonicalSurface(ctx context.Context, taskID int64, limit int) (routes []CanonicalRoute, inputs []CanonicalInput, hypotheses []Hypothesis, err error) {
	if d == nil || taskID <= 0 {
		return nil, nil, nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	// Collect candidate routes and CLOSE rRows before running any scope authorization
	// checks: calling TaskAllowsHostAuthorized while holding an open cursor caused
	// connection starvation and 62% context-deadline-exceeded failures on wildcard tasks.
	rRows, err := d.QueryContext(ctx, `
SELECT id, task_id, asset_id, authority, method, path_template, content_type, auth_scheme, seen_count, first_seen_at, last_seen_at
FROM canonical_routes WHERE task_id = $1 ORDER BY last_seen_at DESC, id DESC LIMIT $2`, taskID, limit*4)
	if err != nil {
		return nil, nil, nil, err
	}
	var candidates []CanonicalRoute
	for rRows.Next() {
		var r CanonicalRoute
		if err := rRows.Scan(&r.ID, &r.TaskID, &r.AssetID, &r.Authority, &r.Method, &r.PathTemplate, &r.ContentType, &r.AuthScheme, &r.SeenCount, &r.FirstSeenAt, &r.LastSeenAt); err != nil {
			rRows.Close()
			return nil, nil, nil, err
		}
		candidates = append(candidates, r)
	}
	if err := rRows.Err(); err != nil {
		rRows.Close()
		return nil, nil, nil, err
	}
	rRows.Close()

	as := d.Assets()
	hostAllowed := map[string]bool{}
	allowedRouteIDs := make([]int64, 0, limit)
	for _, r := range candidates {
		if as != nil {
			h := stripHostPort(r.Authority)
			ok, seen := hostAllowed[h]
			if !seen {
				var aerr error
				ok, aerr = as.TaskAllowsHostAuthorized(taskID, h)
				if !scopeDecisionAllows(ok, aerr) {
					// Fail closed (DB-1): a failed lookup excludes the host
					// from the surface instead of admitting it.
					if aerr != nil {
						log.Printf("[canonical] task %d: excluded %s from surface: scope lookup failed: %v", taskID, h, aerr)
					}
					ok = false
				}
				hostAllowed[h] = ok
			}
			if !ok {
				continue
			}
		}
		allowedRouteIDs = append(allowedRouteIDs, r.ID)
		routes = append(routes, r)
		if len(routes) >= limit {
			break
		}
	}

	if len(allowedRouteIDs) > 0 {
		idParts := make([]string, len(allowedRouteIDs))
		for i, id := range allowedRouteIDs {
			idParts[i] = strconv.FormatInt(id, 10)
		}
		idArray := "{" + strings.Join(idParts, ",") + "}"
		iRows, err := d.QueryContext(ctx, `
SELECT id, task_id, route_id, location, param_name, inferred_type, is_object_id, is_state_token, tested_classes, first_seen_at, last_seen_at
FROM canonical_inputs
WHERE task_id = $1 AND route_id = ANY($2::bigint[])
ORDER BY (COALESCE(array_length(tested_classes, 1), 0) = 0) DESC, is_object_id DESC, id DESC
LIMIT $3`, taskID, idArray, limit*2)
		if err != nil {
			return routes, nil, nil, err
		}
		defer iRows.Close()
		for iRows.Next() {
			var in CanonicalInput
			if err := iRows.Scan(&in.ID, &in.TaskID, &in.RouteID, &in.Location, &in.ParamName, &in.InferredType, &in.IsObjectID, &in.IsStateToken, (*stringArray)(&in.TestedClasses), &in.FirstSeenAt, &in.LastSeenAt); err != nil {
				return routes, nil, nil, err
			}
			inputs = append(inputs, in)
		}
	}

	hRows, err := d.QueryContext(ctx, `
SELECT id, task_id, exploration_id, parent_intent_id, route_id, input_id, vuln_class, precondition_exchange_id, claim_summary, confidence, state, terminal_cause, COALESCE(falsifier,''), COALESCE(question_key,''), COALESCE(predicted_outcome,'')
FROM hypotheses WHERE task_id = $1 ORDER BY confidence DESC, id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return routes, inputs, nil, err
	}
	defer hRows.Close()
	for hRows.Next() {
		var h Hypothesis
		if err := hRows.Scan(&h.ID, &h.TaskID, &h.ExplorationID, &h.ParentIntentID, &h.RouteID, &h.InputID, &h.VulnClass, &h.PreconditionExchangeID, &h.ClaimSummary, &h.Confidence, &h.State, &h.TerminalCause, &h.Falsifier, &h.QuestionKey, &h.PredictedOutcome); err != nil {
			return routes, inputs, nil, err
		}
		hypotheses = append(hypotheses, h)
	}
	return routes, inputs, hypotheses, nil
}

// ListTaskCanonicalSurfaceAll returns every authorized canonical route and its
// inputs for a task, paging through canonical_routes by primary-key id instead
// of stopping at a fixed limit. examined is the number of raw route rows read
// (before the task-scope filter), so callers can distinguish a complete read
// from a failed/partial one without treating out-of-scope routes as dropped
// denominator work.
// CountTaskCanonicalRoutes returns the task's full canonical route count. The
// canonical-surface API returns at most 300 rows; this is the true denominator
// shown next to the capped list.
func (d *DB) CountTaskCanonicalRoutes(ctx context.Context, taskID int64) (int, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	var n int
	err := d.QueryRowContext(ctx, `SELECT count(*) FROM canonical_routes WHERE task_id = $1`, taskID).Scan(&n)
	return n, err
}

// CountTaskCanonicalRoutesByMethod returns the task's full canonical route counts
// per HTTP method (the list endpoint only returns the first 300 rows).
func (d *DB) CountTaskCanonicalRoutesByMethod(ctx context.Context, taskID int64) (map[string]int, error) {
	out := map[string]int{}
	if d == nil || taskID <= 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT method, count(*) FROM canonical_routes WHERE task_id = $1 GROUP BY method`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		var n int
		if err := rows.Scan(&m, &n); err != nil {
			return nil, err
		}
		out[CanonicalMethodLabel(m)] += n
	}
	return out, rows.Err()
}

func (d *DB) ListTaskCanonicalSurfaceAll(ctx context.Context, taskID int64) (routes []CanonicalRoute, inputs []CanonicalInput, examined int, err error) {
	if d == nil || taskID <= 0 {
		return nil, nil, 0, nil
	}
	const pageSize = 500
	as := d.Assets()
	hostAllowed := map[string]bool{}
	var afterID int64
	for {
		rows, qerr := d.QueryContext(ctx, `
SELECT id, task_id, asset_id, authority, method, path_template, content_type, auth_scheme, seen_count, first_seen_at, last_seen_at
FROM canonical_routes WHERE task_id=$1 AND id > $2 ORDER BY id ASC LIMIT $3`, taskID, afterID, pageSize)
		if qerr != nil {
			return routes, inputs, examined, qerr
		}
		page := make([]CanonicalRoute, 0, pageSize)
		for rows.Next() {
			var r CanonicalRoute
			if serr := rows.Scan(&r.ID, &r.TaskID, &r.AssetID, &r.Authority, &r.Method, &r.PathTemplate, &r.ContentType, &r.AuthScheme, &r.SeenCount, &r.FirstSeenAt, &r.LastSeenAt); serr != nil {
				rows.Close()
				return routes, inputs, examined, serr
			}
			page = append(page, r)
		}
		if rerr := rows.Err(); rerr != nil {
			rows.Close()
			return routes, inputs, examined, rerr
		}
		rows.Close()
		if len(page) == 0 {
			break
		}
		examined += len(page)
		afterID = page[len(page)-1].ID

		var allowedIDs []int64
		for _, r := range page {
			if as != nil {
				h := stripHostPort(r.Authority)
				ok, seen := hostAllowed[h]
				if !seen {
					var aerr error
					ok, aerr = as.TaskAllowsHostAuthorized(taskID, h)
					if !scopeDecisionAllows(ok, aerr) {
						if aerr != nil {
							log.Printf("[canonical] task %d: excluded %s from surface: scope lookup failed: %v", taskID, h, aerr)
						}
						ok = false
					}
					hostAllowed[h] = ok
				}
				if !ok {
					continue
				}
			}
			routes = append(routes, r)
			allowedIDs = append(allowedIDs, r.ID)
		}
		if len(allowedIDs) == 0 {
			if len(page) < pageSize {
				break
			}
			continue
		}
		idParts := make([]string, len(allowedIDs))
		for i, id := range allowedIDs {
			idParts[i] = strconv.FormatInt(id, 10)
		}
		idArray := "{" + strings.Join(idParts, ",") + "}"
		iRows, ierr := d.QueryContext(ctx, `
SELECT id, task_id, route_id, location, param_name, inferred_type, is_object_id, is_state_token, tested_classes, first_seen_at, last_seen_at
FROM canonical_inputs
WHERE task_id = $1 AND route_id = ANY($2::bigint[])
ORDER BY (COALESCE(array_length(tested_classes, 1), 0) = 0) DESC, is_object_id DESC, id DESC`, taskID, idArray)
		if ierr != nil {
			return routes, inputs, examined, ierr
		}
		for iRows.Next() {
			var in CanonicalInput
			if serr := iRows.Scan(&in.ID, &in.TaskID, &in.RouteID, &in.Location, &in.ParamName, &in.InferredType, &in.IsObjectID, &in.IsStateToken, (*stringArray)(&in.TestedClasses), &in.FirstSeenAt, &in.LastSeenAt); serr != nil {
				iRows.Close()
				return routes, inputs, examined, serr
			}
			inputs = append(inputs, in)
		}
		if rerr := iRows.Err(); rerr != nil {
			iRows.Close()
			return routes, inputs, examined, rerr
		}
		iRows.Close()
		if len(page) < pageSize {
			break
		}
	}
	return routes, inputs, examined, nil
}

// SyncReconObservationsToCanonical promotes a task's recon_observations (including
// archive and JS endpoints whose HTTP verb was not statically proven) into
// canonical_routes and canonical_inputs so they enter the structured denominator.
// Uses per-host stratified selection (top 40 high-signal parameterized/API routes
// per host, total cap 2000) and filters static/challenge noise so one noisy host
// in a 60k-observation wide-scope hunt never starves the other hosts.
func (d *DB) SyncReconObservationsToCanonical(ctx context.Context, taskID int64) (int, error) {
	if d == nil || taskID <= 0 {
		return 0, nil
	}
	rows, err := d.QueryContext(ctx, `
WITH ranked AS (
    SELECT canonical,
           method,
           promoted_asset_id,
           attributes,
           ROW_NUMBER() OVER (
               PARTITION BY COALESCE(lower(substring(canonical from '^https?://([^/?#]+)')), '')
               ORDER BY (position('?' in canonical) > 0) DESC,
                        (canonical ~* '/(api|graphql|v[0-9]+|oauth|oidc|auth|login|token|admin|internal|rpc|rest|account|user|order|payment|upload|export|webhook|swagger|openapi|actuator|debug)') DESC,
                        id DESC
           ) AS rn
    FROM recon_observations
    WHERE task_id = $1
      AND kind = 'endpoint'
      AND canonical <> ''
      AND canonical !~* '\.(css|png|jpg|jpeg|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|mp3|pdf|map|js|mjs)(\?|#|$)'
      AND canonical !~* '/(_incapsula_resource|cdn-cgi/)'
)
SELECT canonical, method, promoted_asset_id, COALESCE(attributes, '{}'::jsonb)::text
FROM ranked
WHERE rn <= 40
ORDER BY rn ASC, canonical ASC
LIMIT 2000`, taskID)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type item struct {
		canonical string
		method    string
		assetID   *int64
		attrs     string
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.canonical, &it.method, &it.assetID, &it.attrs); err != nil {
			return 0, err
		}
		items = append(items, it)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	synced := 0
	for _, it := range items {
		var queryParams []map[string]any
		seenParam := map[string]bool{}
		addParam := func(location, name string) {
			name = strings.TrimSpace(name)
			if name == "" {
				return
			}
			location = normalizeCanonicalLocation(strings.TrimSpace(location))
			key := location + "|" + name
			if seenParam[key] {
				return
			}
			seenParam[key] = true
			queryParams = append(queryParams, map[string]any{"name": name, "location": location})
		}
		if u, err := url.Parse(it.canonical); err == nil {
			for k := range u.Query() {
				addParam("query", k)
			}
		}
		// AF-04: JS analysis records persist the full observed parameter set
		// (including json_path/form/graphql_arg/header/cookie) in
		// recon_observations.attributes["params"]. Sync must carry them into
		// canonical_inputs instead of rebuilding only URL query keys.
		var attrs map[string]any
		if json.Unmarshal([]byte(it.attrs), &attrs) == nil {
			if rawParams, ok := attrs["params"].([]any); ok {
				for _, entry := range rawParams {
					param, ok := entry.(map[string]any)
					if !ok {
						continue
					}
					name, _ := param["name"].(string)
					location, _ := param["location"].(string)
					if name == "" {
						continue
					}
					addParam(location, name)
				}
			}
		}
		if routeID, err := d.IngestCanonicalEndpoint(ctx, taskID, it.assetID, it.canonical, it.method, "recon_observation", queryParams); err == nil && routeID > 0 {
			synced++
		}
	}
	return synced, nil
}

// MarkInputTested records one intent's vulnerability class against a single
// specific canonical input (when the intent targeted input_id directly), so
// testing one parameter does not falsely mark unrelated parameters on the route.
func (d *DB) MarkInputTested(ctx context.Context, taskID, inputID int64, class string) (int, error) {
	if d == nil || taskID <= 0 || inputID <= 0 {
		return 0, nil
	}
	class = NormalizeIntentClass(class)
	if class == "" {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
UPDATE canonical_inputs
SET tested_classes = (SELECT array(SELECT DISTINCT c FROM unnest(tested_classes || ARRAY[$3]::text[]) AS c)),
    last_seen_at = now()
WHERE task_id = $1 AND id = $2 AND NOT ($3 = ANY(tested_classes))`, taskID, inputID, class)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// MarkInputsTestedForIntent records one intent's vulnerability class against every
// canonical input on the routes anchored to that intent. This is the write path of the
// coverage ledger: canonical_inputs.tested_classes existed in the schema from v41 but no
// code wrote it, so "which inputs were tested with which classes" was unanswerable and the
// untested-input backlog could not drive dispatch. Idempotent (array union).
func (d *DB) MarkInputsTestedForIntent(ctx context.Context, taskID, intentID int64, class string) (int, error) {
	if d == nil || taskID <= 0 || intentID <= 0 {
		return 0, nil
	}
	class = NormalizeIntentClass(class)
	if class == "" {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
UPDATE canonical_inputs ci
SET tested_classes = (SELECT array(SELECT DISTINCT c FROM unnest(ci.tested_classes || ARRAY[$3]::text[]) AS c)),
    last_seen_at = now()
FROM canonical_routes cr
WHERE ci.route_id = cr.id
  AND cr.task_id = $1
  AND cr.asset_id IN (SELECT asset_id FROM exploration_anchors WHERE node_id = $2)
  AND NOT ($3 = ANY(ci.tested_classes))`, taskID, intentID, class)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// UntestedCanonicalInputs returns the canonical inputs of a task that no intent has yet
// exercised with any class, object-ID inputs first (the IDOR/BOLA backlog).
func (d *DB) UntestedCanonicalInputs(ctx context.Context, taskID int64, limit int) ([]CanonicalInput, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, task_id, route_id, location, param_name, inferred_type, is_object_id, is_state_token, tested_classes, first_seen_at, last_seen_at
FROM canonical_inputs
WHERE task_id = $1 AND cardinality(tested_classes) = 0
ORDER BY is_object_id DESC, is_state_token DESC, id ASC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CanonicalInput
	for rows.Next() {
		var in CanonicalInput
		if err := rows.Scan(&in.ID, &in.TaskID, &in.RouteID, &in.Location, &in.ParamName, &in.InferredType, &in.IsObjectID, &in.IsStateToken, (*stringArray)(&in.TestedClasses), &in.FirstSeenAt, &in.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}
