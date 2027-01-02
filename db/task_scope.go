package db

import (
	"database/sql"
	"fmt"
	"log"
	"net"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
)

// TaskScope is one row of a task's test scope — the coverage denominator and the
// per-task authorization edge. Rows come either from insertAssets (source='auto',
// conservative, one per explicitly-inserted asset) or from the add_task_scope tool
// (source='agent', for company / domain / network / ICP / keyword scope).
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
		err    error
	)
	if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), so derived assets never widen the scope blindly.
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	// Discovery may not grow the task's AUTHORIZED scope sideways. An asset can be
	// inserted from a foreign task, a hallucinated planner id, or global traffic;
	// widening scope from that write is how unrelated hosts once became "in scope"
	// (worker pre-run auto-scope of AIG/Visa assets on a vulnbank task). The host
	// must already be inside operator/agent-authorized scope to be recorded.
	host := DomainKey(domainFromAsset(assetType, domain, rawURL))
	if host != "" {
		// Authorization covers IP-literal hosts too: an endpoint at 203.0.113.9 is not
		// inside a target declared only as a domain, and discovery must not widen it.
		// Fail closed (DB-1): a failed lookup is a refusal, not permission.
		allowed, lookupErr := s.TaskAllowsHostAuthorized(taskID, host)
		if !scopeDecisionAllows(allowed, lookupErr) {
			if lookupErr != nil {
				log.Printf("[scope] task %d: refused to auto-scope %s: scope lookup failed: %v (declare it with add_task_scope first)", taskID, host, lookupErr)
			} else {
				log.Printf("[scope] task %d: refused to auto-scope %s (outside authorized scope; declare it with add_task_scope first)", taskID, host)
			}
			return nil
		}
	}
	switch assetType {
	case "ip":
		return s.addAutoIPScope(taskID, ip)
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d})
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d})
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host})
		}
		if host != "" {
			// The authorized host IS this IP-literal endpoint; its fallback ip is the same
			// asset, not a new one, so record it without a second scope authorization.
			if c := ipToHostCIDR(ip); c != "" {
				return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
			}
		}
		// No host at all → the fallback IP needs its own authorization.
		return s.addAutoIPScope(taskID, ip)
	}
	return nil
}

// addAutoIPScope records an IP-scoped auto scope, but only when the address is
// already inside the task's authorized scope: auto-discovery cannot widen the
// network range a task may egress to.
func (s *AssetStore) addAutoIPScope(taskID int64, ip string) error {
	c := ipToHostCIDR(ip)
	if c == "" {
		return nil
	}
	host := strings.TrimSuffix(strings.SplitN(c, "/", 2)[0], "/32")
	allowed, lookupErr := s.TaskAllowsHostAuthorized(taskID, host)
	if !scopeDecisionAllows(allowed, lookupErr) {
		if lookupErr != nil {
			log.Printf("[scope] task %d: refused to auto-scope %s: scope lookup failed: %v (declare it with add_task_scope first)", taskID, host, lookupErr)
		} else {
			log.Printf("[scope] task %d: refused to auto-scope %s (outside authorized scope; declare it with add_task_scope first)", taskID, host)
		}
		return nil
	}
	return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// company: value = company name or id (must already exist). root_domain/subdomain:
// value = a domain. ip/cidr: value = an IP or CIDR (bare IP → /32,/128).
// AddTaskDependencyScope records an essential dependency of an authorized target: the
// SPA at example.com calling https://target.api.example.railway.app is in scope to be
// tested, but only that exact host — never a wildcard and never its siblings. The caller
// must supply the evidence (the URL from the app's own bundle/config or the captured
// request); the row is marked source=dependency so it is auditable and cannot authorize
// subdomain enumeration.
func (s *AssetStore) AddTaskDependencyScope(taskID int64, host, evidence string) (TaskScope, error) {
	ts := TaskScope{TaskID: taskID, Kind: "dependency", Source: "dependency", Reason: evidence}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	host = DomainKey(strings.TrimSpace(host))
	if host == "" {
		return ts, fmt.Errorf("host is required")
	}
	if strings.Contains(host, "*") {
		return ts, fmt.Errorf("a dependency is an exact host, not a wildcard")
	}
	if net.ParseIP(host) == nil && !strings.Contains(host, ".") {
		return ts, fmt.Errorf("host must be a domain or IP")
	}
	ts.Domain = host
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	return ts, nil
}

func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id is required")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value must not be empty")
	}
	switch kind {
	case "company":
		if s.company == nil {
			return ts, fmt.Errorf("company store is not enabled")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company not found: %s (confirm with list_companies, or create the company first)", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("invalid root domain: %s", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("invalid subdomain: %s", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		v := value
		if !strings.Contains(v, "/") {
			v = ipToHostCIDR(stripHostPort(v))
			ts.Kind = "ip"
		} else {
			ts.Kind = "cidr"
		}
		if v == "" {
			return ts, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			return ts, fmt.Errorf("invalid ip/cidr: %s", value)
		}
		ts.Net = v
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("unsupported kind: %s (company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	return ts, nil
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	return s.DeleteTaskScopeAs(taskID, scopeID, "operator")
}

// DeleteTaskScopeAs removes one scope row and labels the audit trail with actor
// (operator from the UI/API, agent from a tool, or a maintenance job name).
func (s *AssetStore) DeleteTaskScopeAs(taskID, scopeID int64, actor string) (bool, error) {
	if actor == "" {
		actor = "operator"
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	// set_config(..., true) is transaction-local, so the audit trigger sees this
	// actor only for the delete below and the setting dies with the transaction.
	if _, err := tx.Exec(`SELECT set_config('obsidra.scope_actor', $1, true)`, actor); err != nil {
		return false, err
	}
	res, err := tx.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's asset examination coverage. Denominator = assets matching
// any active task_scope row; Tested = assets anchored to at least one fact /
// finding / completed intent, or closed by a closure surface verdict
// (out_of_budget / blocked / not_confirmed). A `verified` surface verdict (auto
// written per finding) and traffic-observed routes do NOT count as tested.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // whether asset coverage is enabled; when false the remaining fields are zero
	ScopeRows   int              `json:"scope_rows"`  // 0 -> scope not anchored
	Denominator int              `json:"denominator"` // assets inside the scope
	Tested      int              `json:"tested"`      // tested (approx.)
	Pct         *float64         `json:"pct"`         // coverage; null when the denominator is 0
	ByType      []CoverageByType `json:"by_type"`     // total/tested per asset type
	// ObservedTemplates is the number of distinct (host, method, template) request
	// shapes seen in recorded facts — a route-level figure independent of the
	// asset-level count.
	ObservedTemplates int `json:"observed_templates"`
	// TrafficObserved is the number of in-scope assets whose canonical route was
	// seen in captured traffic. Observed is not examined: never part of Tested.
	TrafficObserved int `json:"traffic_observed"`
	// RiskTiers is the additive advisory R0-R4 projection (definitions + live
	// counts) attached to coverage reads when the server has a projection; it
	// never affects coverage math or scope/egress decisions.
	RiskTiers *RiskTierProjection `json:"risk_tiers,omitempty"`
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). Missing row / error → true (fail open to the default),
// so unknown/legacy tasks keep the historical behavior. taskID<=0 → true.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	var enabled bool
	if err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = `
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2
    AND (en.kind IN ('fact','finding') OR (en.kind='intent' AND en.state IN ('done','exhausted')))
  UNION
  -- Closure verdicts only; verified (auto-written per finding) must not blanket
  -- a host subtree as tested. Mirrors contextCoverageCTE in task_assets_context.go.
  SELECT DISTINCT a.id
  FROM assets a
  JOIN surface_verdict sv ON sv.task_id = $1 AND (
    sv.surface = a.domain
    OR sv.surface LIKE a.domain || '/%'
    OR COALESCE(a.url,'') LIKE '%' || sv.surface || '%'
  )
  WHERE a.type='endpoint' AND COALESCE(a.domain,'') <> ''
    AND sv.verdict IN ('not_confirmed','blocked','out_of_budget')
),
traffic_observed AS (
  SELECT DISTINCT cr.asset_id
  FROM canonical_routes cr
  WHERE cr.task_id = $1 AND cr.asset_id IS NOT NULL AND cr.provenance_sources @> '["traffic"]'::jsonb
)`

// ObservedTemplateCount reports distinct (host, method, template) request shapes
// recorded as facts in one exploration. The coverage API's denominator counts any
// fact anchor, so this is the honest route-level figure shown next to it.
func (d *DB) ObservedTemplateCount(expID int64) int {
	if d == nil || expID <= 0 {
		return 0
	}
	var n int
	logDiscarded(fmt.Sprintf("ObservedTemplateCount exploration_id=%d", expID), d.QueryRow(`SELECT count(DISTINCT tpl) FROM (
  SELECT concat(
    COALESCE((regexp_match(payload->>'detail','host=([^ ]+)'))[1],''),'|',
    COALESCE((regexp_match(payload->>'detail','method=([A-Z]+)'))[1],''),'|',
    COALESCE((regexp_match(payload->>'detail','template=([^ ]+)'))[1],'')
  ) AS tpl
  FROM exploration_nodes
  WHERE exploration_id=$1 AND kind='fact' AND COALESCE(payload->>'detail','') LIKE 'host=%'
  UNION
  SELECT concat(host,'|',method,'|',url_template) AS tpl
  FROM observations
  WHERE exploration_id=$1 AND host<>'' AND url_template<>''
  UNION
  SELECT concat(COALESCE(a.domain, a.root_domain, ''),'|',COALESCE(NULLIF(a.method,''),'GET'),'|',a.url) AS tpl
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  JOIN assets a ON a.id = ea.asset_id
  WHERE en.exploration_id=$1 AND en.kind='fact' AND a.type='endpoint' AND COALESCE(a.url,'')<>''
) shapes WHERE tpl <> '||'`, expID).Scan(&n))
	return n
}

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	logDiscarded(fmt.Sprintf("TaskCoverage scope rows task_id=%d", taskID), s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows))
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	cov.ObservedTemplates = s.db.ObservedTemplateCount(expID)
	var traffic int
	logDiscarded(fmt.Sprintf("TaskCoverage traffic_observed task_id=%d", taskID), s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id IN (SELECT asset_id FROM traffic_observed)`, taskID, expID).Scan(&traffic))
	cov.TrafficObserved = traffic
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain", "dependency":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.QueryRow(`SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$1 LIMIT 1`, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID > 0 {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context.
	for id := range companyIDs {
		key := companyKey(id)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.QueryRow(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id,
			Label: name, AssetID: 0})
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			link(n.Key, firstOf(subByDomain[n.Domain], ipByAddr[n.IP], rootByDomain[n.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	logDiscarded(fmt.Sprintf("ListUntestedAssets untested total task_id=%d", taskID), s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total))
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// scopeDecisionAllows is the fail-closed scope predicate every db/ gate uses:
// a host is allowed only when the lookup succeeded AND said allowed. A lookup
// error is a denial, never permission (DB-1). Callers log the error case so a
// broken scope store is visible instead of silently widening egress.
func scopeDecisionAllows(allowed bool, err error) bool {
	return err == nil && allowed
}

// TaskAllowsHost reports whether a task's declared scope covers a host. A task with
// NO scope rows allows everything (returns true, nil): scope here is the operator's
// declared target set, and the broader system widens it as a run explores, so an
// empty scope means "not declared yet", not "nothing allowed" - the approval gate is
// still in front of the action.
func (s *AssetStore) TaskAllowsHost(taskID int64, host string) (bool, error) {
	return s.taskAllowsHost(taskID, host, false)
}

// TaskAllowsHostAuthorized is the AUTHORIZATION check: it ignores scope rows that
// were accumulated automatically from discovery (source='auto'). Only operator- or
// agent-declared scope authorizes egress. A task with no authorized rows still
// returns true (permissive "scope not declared yet", matching TaskAllowsHost);
// tasks with declared scope get a strict check.
func (s *AssetStore) TaskAllowsHostAuthorized(taskID int64, host string) (bool, error) {
	return s.taskAllowsHost(taskID, host, true)
}

// authorizedScopeSnapshot is a one-load copy of a task's authorized scope
// rows for loops that check MANY hosts (DB-15: the wide-scope portfolio used
// to re-run taskAllowsHost — full scope scan plus per-company/icp subqueries —
// once per host). Pure row kinds (root_domain, subdomain/dependency, ip/cidr,
// keyword glob) evaluate in memory exactly as taskAllowsHost does; if any
// company/icp row (which needs asset-table lookups) is present, or there are
// no rows at all (the declared==0 target-parsing fallback), decided is false
// and callers must fall back to TaskAllowsHostAuthorized per host.
type authorizedScopeSnapshot struct {
	decided bool
	rows    []struct {
		kind, domain, value, network string
	}
}

func (s *AssetStore) authorizedScopeSnapshot(taskID int64) (*authorizedScopeSnapshot, error) {
	snap := &authorizedScopeSnapshot{decided: true}
	rows, err := s.db.Query(`SELECT kind, COALESCE(domain,''), COALESCE(value,''), COALESCE(net::text,'')
FROM task_scope WHERE task_id=$1 AND COALESCE(source,'') <> 'auto'`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r struct{ kind, domain, value, network string }
		if err := rows.Scan(&r.kind, &r.domain, &r.value, &r.network); err != nil {
			return nil, err
		}
		if r.kind == "company" || r.kind == "icp" {
			snap.decided = false // needs asset-table lookups; per-host fallback
			continue
		}
		snap.rows = append(snap.rows, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(snap.rows) == 0 {
		snap.decided = false // declared==0 fallback lives in taskAllowsHost
	}
	return snap, nil
}

// allowsHost evaluates the snapshot for one host with the same pure rules as
// taskAllowsHost. Only meaningful when decided is true.
func (snap *authorizedScopeSnapshot) allowsHost(host string) bool {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		return false
	}
	for _, r := range snap.rows {
		switch r.kind {
		case "root_domain":
			candidate := strings.ToLower(strings.TrimSuffix(r.domain, "."))
			if candidate != "" && (trimmed == candidate || strings.HasSuffix(trimmed, "."+candidate)) {
				return true
			}
		case "subdomain", "dependency":
			candidate := strings.ToLower(strings.TrimSuffix(r.domain, "."))
			if candidate != "" && trimmed == candidate {
				return true
			}
		case "ip", "cidr":
			if r.network == "" {
				continue
			}
			if address, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
				if prefix, prefixErr := netip.ParsePrefix(r.network); prefixErr == nil && prefix.Contains(address) {
					return true
				}
			}
		case "keyword":
			if r.value == "" || strings.ContainsAny(r.value, " \t") || !strings.Contains(r.value, ".") {
				continue
			}
			if ok, matchErr := path.Match(r.value, trimmed); matchErr == nil && ok {
				return true
			}
		}
	}
	return false
}

func (s *AssetStore) taskAllowsHost(taskID int64, host string, authorizedOnly bool) (bool, error) {
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		// An empty host is never authorized (DB-1): callers that failed to
		// extract a hostname must not proceed as if it had been checked.
		return false, nil
	}
	if taskID <= 0 || s == nil {
		// No-task-context sentinel, kept deliberately: taskID <= 0 (or a nil
		// store) means there is no task whose scope could be checked, which
		// global flows rely on. It is the absence of a check, not a failed
		// one; a real taskID with a real host always reaches the query below.
		// Locked by TestTaskAllowsHostNoTaskContextKeepsPermissiveSemantics.
		return true, nil
	}
	query := `SELECT kind, COALESCE(domain,''), COALESCE(value,''), COALESCE(net::text,''), COALESCE(company_id,0)
FROM task_scope WHERE task_id=$1`
	if authorizedOnly {
		query += ` AND COALESCE(source,'') <> 'auto'`
	}
	rows, err := s.db.Query(query, taskID)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	declared := 0
	allowed := false
	for rows.Next() {
		var kind, domain, value, network string
		var companyID int64
		if err := rows.Scan(&kind, &domain, &value, &network, &companyID); err != nil {
			return false, err
		}
		declared++
		switch kind {
		case "root_domain":
			// A root-domain (wildcard program asset) authorizes the whole tree.
			candidate := strings.ToLower(strings.TrimSuffix(domain, "."))
			if candidate == "" {
				continue
			}
			if trimmed == candidate || strings.HasSuffix(trimmed, "."+candidate) {
				allowed = true
			}
		case "subdomain", "dependency":
			// A declared host (or an exact-host essential dependency) authorizes exactly
			// that host: "app.example.com" does not make "evil.app.example.com" in scope.
			candidate := strings.ToLower(strings.TrimSuffix(domain, "."))
			if candidate != "" && trimmed == candidate {
				allowed = true
			}
		case "ip", "cidr":
			if network == "" {
				continue
			}
			if address, parseErr := netip.ParseAddr(trimmed); parseErr == nil {
				if prefix, prefixErr := netip.ParsePrefix(network); prefixErr == nil && prefix.Contains(address) {
					allowed = true
				}
			}
		case "company":
			// Company-linked tasks (and tasks created with CompanyIDs) scope by
			// company row, not by a domain string: a host is authorized when it
			// belongs to the company's asset space or its synced program scope.
			// Without this branch a company task's own assets were reported
			// "outside authorized scope".
			if companyID <= 0 {
				continue
			}
			var n int
			if err := s.db.QueryRow(`SELECT count(*) FROM assets
WHERE company_id=$1 AND (
      lower(COALESCE(domain,''))=$2 OR lower(COALESCE(root_domain,''))=$2
   OR $2 LIKE '%.'||lower(COALESCE(root_domain,''))
)`, companyID, trimmed).Scan(&n); err == nil && n > 0 {
				allowed = true
				continue
			}
			if pRows, perr := s.db.Query(`SELECT cps.asset_type, cps.identifier
FROM company_program_scope cps
JOIN company_programs cp ON cp.id = cps.company_program_id
WHERE cp.company_id=$1 AND cps.eligible_for_submission=true`, companyID); perr == nil {
				for pRows.Next() {
					var aType, ident string
					if pRows.Scan(&aType, &ident) != nil {
						continue
					}
					pKind, pDom, ok := programScopeToTaskScope(aType, ident)
					if !ok || pDom == "" {
						continue
					}
					if pKind == "root_domain" && (trimmed == pDom || strings.HasSuffix(trimmed, "."+pDom)) {
						allowed = true
						break
					}
					if pKind == "subdomain" && trimmed == pDom {
						allowed = true
						break
					}
				}
				pRows.Close()
			}
		case "keyword":
			// Keyword rows are declared identifiers. Two shapes exist: company
			// keyword filters ("Acme Security", no host shape) and host globs the
			// planner declares for goal-enumerated targets ("prod-*.nu.com.mx").
			// Only a host-shaped keyword (dotted, no spaces) can authorize a host;
			// a glob is matched against the whole hostname, so prod-*.nu.com.mx
			// covers prod-global-auth.nu.com.mx. Without this branch a declared
			// wildcard authorized nothing and the egress gate blocked hosts the
			// task goal explicitly named (task 489: 30 refusals in ten minutes).
			if value == "" || strings.ContainsAny(value, " \t") || !strings.Contains(value, ".") {
				continue
			}
			if ok, matchErr := path.Match(value, trimmed); matchErr == nil && ok {
				allowed = true
			}
		case "icp":
			if value == "" {
				continue
			}
			// The asset's own ICP filing authorizes it (task scope by ICP filing).
			var n int
			if err := s.db.QueryRow(`SELECT count(*) FROM assets
WHERE (lower(COALESCE(domain,''))=$1 OR lower(COALESCE(root_domain,''))=$1 OR $1 LIKE '%.'||lower(COALESCE(root_domain,'')))
  AND lower(regexp_replace(COALESCE(icp,''), '[[:space:]]+', '', 'g'))=$2`, trimmed, value).Scan(&n); err == nil && n > 0 {
				allowed = true
			}
		}
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if declared == 0 {
		if authorizedOnly {
			// No declared scope rows: fall back to the task input's explicit targets.
			// A single host authorizes exactly that host; *.domain authorizes its
			// subtree; no declared target authorizes no host. Discovery never widens
			// this, which is what kept the planner from attacking an APK's backend.
			var desc, goal string
			logDiscarded(fmt.Sprintf("taskTargetsAllow fallback task desc/goal task_id=%d", taskID), s.db.QueryRow(`SELECT COALESCE(description,''), COALESCE(goal,'') FROM tasks WHERE id=$1`, taskID).Scan(&desc, &goal))
			targets := ParseTaskTargets(desc + "\n" + goal)
			if len(targets) == 0 {
				return false, nil
			}
			return taskTargetsAllow(trimmed, targets), nil
		}
		return true, nil
	}
	if !allowed && trimmed != "" {
		// Hosts an in-scope target actually uses (API gateway origin, CDN, identity)
		// are reachable by dependency even though they are not authorization rows.
		// The materialized closure covers chains (dependency of a dependency); the
		// direct edge table stays as the fallback for databases that predate it.
		var n int
		if err := s.db.QueryRow(`SELECT count(*) FROM task_dependency_closure WHERE task_id=$1 AND host=$2`, taskID, trimmed).Scan(&n); err == nil && n > 0 {
			allowed = true
		}
		if !allowed {
			if err := s.db.QueryRow(`SELECT count(*) FROM task_dependency_host WHERE task_id=$1 AND host=$2`, taskID, trimmed).Scan(&n); err == nil && n > 0 {
				allowed = true
			}
		}
	}
	if allowed {
		// Explicit exclusions override any authorizing row: open-scope programs list
		// out-of-scope assets here, and a declared asset can be excluded too.
		exclRows, xerr := s.db.Query(`SELECT COALESCE(domain,'') FROM task_scope_exclusion WHERE task_id=$1`, taskID)
		if xerr != nil {
			return false, xerr
		}
		defer exclRows.Close()
		for exclRows.Next() {
			var ex string
			if err := exclRows.Scan(&ex); err != nil {
				return false, err
			}
			if exclusionMatchesHost(ex, trimmed) {
				return false, nil
			}
		}
		if err := exclRows.Err(); err != nil {
			return false, err
		}
	}
	return allowed, nil
}

// exclusionMatchesHost reports whether host is covered by one out-of-scope
// exclusion rule. Path-scoped rules are stored as "host/path" and never match
// a bare host; wildcard labels such as "mta*.stripchat.com" or
// "*.atlassian.net" are matched with path.Match.
func exclusionMatchesHost(ex, host string) bool {
	ex = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ex), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ex == "" || host == "" || strings.Contains(ex, "/") {
		return false
	}
	if strings.ContainsAny(ex, "*?[") {
		ok, err := path.Match(ex, host)
		return err == nil && ok
	}
	return host == ex || strings.HasSuffix(host, "."+ex)
}

// TaskExcludesURL reports whether a full URL is covered by a path-scoped
// out-of-scope rule. The rule is stored as "host/path-pattern" in
// task_scope_exclusion so the schema stays backward compatible while path
// exclusions (for example https://stripchat.com/wiki) never become host-wide
// exclusions.
func (s *AssetStore) TaskExcludesURL(taskID int64, rawURL string) (bool, string, error) {
	if s == nil || taskID <= 0 {
		return false, "", nil
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Hostname() == "" {
		return false, "", nil
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	cleanReqPath := func(p string) string {
		if strings.TrimSpace(p) == "" {
			return "/"
		}
		if cleaned := path.Clean(p); cleaned != "" {
			return cleaned
		}
		return p
	}
	reqPaths := []string{cleanReqPath(u.Path)}
	if escaped := u.EscapedPath(); escaped != "" && escaped != u.Path {
		reqPaths = append(reqPaths, cleanReqPath(escaped))
	}
	rows, err := s.db.Query(`SELECT COALESCE(domain,''), COALESCE(reason,'') FROM task_scope_exclusion WHERE task_id=$1 AND domain LIKE '%/%'`, taskID)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var rule, reason string
		if err := rows.Scan(&rule, &reason); err != nil {
			return false, "", err
		}
		slash := strings.IndexByte(rule, '/')
		if slash <= 0 || slash == len(rule)-1 {
			continue
		}
		ruleHost, pattern := rule[:slash], rule[slash:]
		if !pathRuleHostMatches(ruleHost, host) {
			continue
		}
		pathMatched := false
		for _, reqPath := range reqPaths {
			if pathExclusionMatches(pattern, reqPath) {
				pathMatched = true
				break
			}
		}
		if !pathMatched {
			continue
		}
		if reason == "" {
			reason = "explicitly excluded out-of-scope path (" + rule + ")"
		}
		return true, reason, nil
	}
	return false, "", rows.Err()
}

// TaskExcludesPackage reports whether a mobile package/bundle id is explicitly
// excluded out-of-scope. Package rules are stored as "pkg:<id>" (or a wildcard
// such as "pkg:com.paypal.*") so they never masquerade as host exclusions.
func (s *AssetStore) TaskExcludesPackage(taskID int64, pkg string) (bool, string, error) {
	if s == nil || taskID <= 0 {
		return false, "", nil
	}
	pkg = strings.ToLower(strings.TrimSpace(pkg))
	pkg = strings.TrimPrefix(pkg, "pkg:")
	if pkg == "" {
		return false, "", nil
	}
	rows, err := s.db.Query(`SELECT COALESCE(domain,''), COALESCE(reason,'') FROM task_scope_exclusion WHERE task_id=$1 AND lower(domain) LIKE 'pkg:%'`, taskID)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var rule, reason string
		if err := rows.Scan(&rule, &reason); err != nil {
			return false, "", err
		}
		rule = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(rule)), "pkg:")
		if rule == "" {
			continue
		}
		match := rule == pkg
		if !match && strings.ContainsAny(rule, "*?[") {
			ok, merr := path.Match(rule, pkg)
			match = merr == nil && ok
		}
		if !match {
			continue
		}
		if reason == "" {
			reason = "explicitly excluded out-of-scope package (" + pkg + ")"
		}
		return true, reason, nil
	}
	return false, "", rows.Err()
}

// pathRuleHostMatches keeps a path-scoped rule on its named host (or an
// explicit wildcard such as *.example.com) instead of widening a root-domain
// path exclusion to every subdomain.
func pathRuleHostMatches(ruleHost, host string) bool {
	ruleHost = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(ruleHost), "."))
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if ruleHost == "" || host == "" {
		return false
	}
	if strings.ContainsAny(ruleHost, "*?[") {
		ok, err := path.Match(ruleHost, host)
		return err == nil && ok
	}
	return ruleHost == host
}

// pathExclusionMatches matches a path rule such as "/wiki", "/page*", or
// "/api/*/internal". A non-wildcard rule covers the exact path and its subtree.
func pathExclusionMatches(pattern, reqPath string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if pattern == "" {
		return false
	}
	reqPath = strings.ToLower(reqPath)
	if !strings.HasPrefix(pattern, "/") {
		pattern = "/" + pattern
	}
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(reqPath, strings.TrimSuffix(pattern, "*"))
	}
	if strings.ContainsAny(pattern, "*?[") {
		ok, err := path.Match(pattern, reqPath)
		return err == nil && ok
	}
	pattern = strings.TrimSuffix(pattern, "/")
	return reqPath == pattern || strings.HasPrefix(reqPath, pattern+"/")
}

// TaskDeclaresScope reports whether the task has any explicit scope rows. The egress
// gate uses it to distinguish "scope not declared yet" (permissive, matching the
// historical task model) from "scope declared and this host is outside it" (deny).
func (s *AssetStore) TaskDeclaresScope(taskID int64) (bool, error) {
	if s == nil || taskID <= 0 {
		return false, nil
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		return false, err
	}
	return n > 0, nil
}

// AddScopeExclusion records an explicit out-of-scope domain for a task idempotently.
func (s *AssetStore) AddScopeExclusion(taskID int64, domain, reason, source string) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	d := normalizeScopeExclusion(domain)
	if d == "" {
		return nil
	}
	if source == "" {
		source = "policy"
	}
	// DB-19: ON CONFLICT against uq_task_scope_exclusion_task_domain
	// (task_id, lower(domain)) — race-free idempotence, replacing the
	// NOT EXISTS pre-check that two concurrent writers could both pass.
	_, err := s.db.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason, source)
VALUES ($1, $2, $3, $4)
ON CONFLICT (task_id, lower(domain)) DO NOTHING`,
		taskID, d, reason, source)
	return err
}

// normalizeScopeExclusion lowercases host/package identifiers while preserving
// the case of path-scoped rules, which may be case-sensitive on the target.
func normalizeScopeExclusion(domain string) string {
	d := strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if strings.HasPrefix(strings.ToLower(d), "pkg:") {
		return "pkg:" + strings.ToLower(strings.TrimSpace(d[4:]))
	}
	if slash := strings.IndexByte(d, '/'); slash > 0 {
		return strings.ToLower(d[:slash]) + d[slash:]
	}
	return strings.ToLower(d)
}

// PruneDescriptionScopeExclusions removes stale policy-derived exclusions for a
// task that are no longer present in the description (for example a root-domain
// row created by an older parser from https://host/wiki). Program- and
// agent-sourced exclusions are never touched.
func (s *AssetStore) PruneDescriptionScopeExclusions(taskID int64, keep []string) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	if keep == nil {
		keep = []string{}
	}
	_, err := s.db.Exec(`DELETE FROM task_scope_exclusion
WHERE task_id=$1 AND source='policy' AND reason LIKE 'description out-of-scope%'
  AND NOT (lower(domain) = ANY($2::text[]))`, taskID, keep)
	return err
}

// PruneProgramScopeExclusions removes stale legacy rows written by the
// company-scope policy sync (reason "program out-of-scope …") that no longer
// match that sync (for example a host-wide row created from a path-scoped
// program entry such as https://host/page*). Rows written by ImportProgramScope
// ("program exclusion …") are owned by the importer and are preserved: a
// closed-scope task has no company scope row, so this company-only sync would
// otherwise delete every imported exclusion on the next policy refresh.
func (s *AssetStore) PruneProgramScopeExclusions(taskID int64, keep []string) error {
	if s == nil || taskID <= 0 {
		return nil
	}
	if keep == nil {
		keep = []string{}
	}
	_, err := s.db.Exec(`DELETE FROM task_scope_exclusion
WHERE task_id=$1 AND source='program'
  AND reason LIKE 'program out-of-scope%'
  AND NOT (lower(domain) = ANY($2::text[]))`, taskID, keep)
	return err
}

// TaskExcludesHost reports whether host matches an explicit out-of-scope exclusion row
// in task_scope_exclusion for this task. Unlike general warn-mode scope notices, an
// explicit exclusion MUST always be hard-blocked.
func (s *AssetStore) TaskExcludesHost(taskID int64, host string) (bool, string, error) {
	if s == nil || taskID <= 0 {
		return false, "", nil
	}
	trimmed := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if trimmed == "" {
		return false, "", nil
	}
	rows, err := s.db.Query(`SELECT COALESCE(domain,''), COALESCE(reason,'') FROM task_scope_exclusion WHERE task_id=$1`, taskID)
	if err != nil {
		return false, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var ex, reason string
		if err := rows.Scan(&ex, &reason); err != nil {
			return false, "", err
		}
		if exclusionMatchesHost(ex, trimmed) {
			if reason == "" {
				reason = "explicitly excluded out-of-scope asset (" + ex + ")"
			}
			return true, reason, nil
		}
	}
	return false, "", rows.Err()
}

// domainFromAsset derives the host a scope row would carry for an ingested asset.
func domainFromAsset(assetType, domain, rawURL string) string {
	switch assetType {
	case "root_domain", "subdomain":
		return domain
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		return host
	}
	return ""
}

// ScopeHost returns the network host that task_scope matches for this asset:
// its hostname for domain/service/endpoint assets, its address for ip assets.
// Empty means the asset has no network host identity (app, company, icp), so
// scope-based authorization cannot express it.
func (a *Asset) ScopeHost() string {
	if a == nil {
		return ""
	}
	if a.Type == "ip" {
		return strings.TrimSpace(a.IP)
	}
	return DomainKey(domainFromAsset(a.Type, a.Domain, a.URL))
}

// TaskScopeAudit is one recorded mutation of task_scope: who changed the scope,
// through what source, and (for removals) what was removed. Rows are written by
// the trg_task_scope_audit trigger, so every path (tool, UI, ingest, restore,
// maintenance SQL) is covered, not just the Go helpers.
type TaskScopeAudit struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	ScopeID   int64  `json:"scope_id,omitempty"`
	Action    string `json:"action"`
	Kind      string `json:"kind,omitempty"`
	Domain    string `json:"domain,omitempty"`
	Net       string `json:"net,omitempty"`
	Value     string `json:"value,omitempty"`
	Source    string `json:"source,omitempty"`
	Reason    string `json:"reason,omitempty"`
	Actor     string `json:"actor"`
	CreatedAt string `json:"created_at"`
}

// ListTaskScopeAudit returns the most recent scope mutations for a task, newest
// first. limit<=0 or >500 is clamped to 200.
func (s *AssetStore) ListTaskScopeAudit(taskID int64, limit int) ([]TaskScopeAudit, error) {
	if limit <= 0 || limit > 500 {
		limit = 200
	}
	rows, err := s.db.Query(`
SELECT id, task_id, COALESCE(scope_id,0), action, COALESCE(kind,''), COALESCE(domain,''),
       COALESCE(net::text,''), COALESCE(value,''), COALESCE(source,''), COALESCE(reason,''),
       actor, to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
FROM task_scope_audit WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScopeAudit{}
	for rows.Next() {
		var a TaskScopeAudit
		if err := rows.Scan(&a.ID, &a.TaskID, &a.ScopeID, &a.Action, &a.Kind, &a.Domain, &a.Net,
			&a.Value, &a.Source, &a.Reason, &a.Actor, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
