package db

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"log"
	"strings"
	"sync"
	"testing"
)

func TestDeriveCanonicalInputsFromEndpoint(t *testing.T) {
	rawURL := "https://api.example.com/v2/orgs/{uuid}/invoices/{id}"
	params := []map[string]any{
		{"name": "include_items", "location": "query"},
		{"name": "amount", "location": "json"},
		{"name": "recipient.account_id", "location": "json"},
		{"name": "csrf_token", "location": "form"},
	}
	authority, pathTpl, inputs := DeriveCanonicalRouteAndInputs(rawURL, "POST", params)
	if authority != "api.example.com" {
		t.Fatalf("authority = %q, want api.example.com", authority)
	}
	if pathTpl != "/v2/orgs/{uuid}/invoices/{id}" {
		t.Fatalf("pathTpl = %q, want /v2/orgs/{uuid}/invoices/{id}", pathTpl)
	}
	byKey := map[string]CanonicalInput{}
	for _, in := range inputs {
		byKey[in.Location+":"+in.ParamName] = in
	}
	if p0, ok := byKey["path:orgs.{uuid}"]; !ok || !p0.IsObjectID || p0.InferredType != "uuid" {
		t.Fatalf("missing or wrong orgs.{uuid} path input: %+v (all=%+v)", p0, inputs)
	}
	if p1, ok := byKey["path:invoices.{id}"]; !ok || !p1.IsObjectID || p1.InferredType != "int" {
		t.Fatalf("missing or wrong invoices.{id} path input: %+v (all=%+v)", p1, inputs)
	}
	if j1, ok := byKey["json_path:recipient.account_id"]; !ok || !j1.IsObjectID {
		t.Fatalf("missing or non-object-id json_path:recipient.account_id: %+v", j1)
	}
	if f1, ok := byKey["form:csrf_token"]; !ok || !f1.IsStateToken {
		t.Fatalf("missing or non-state-token form:csrf_token: %+v", f1)
	}
}

func TestPlanAuthMatrixCellsForRoute(t *testing.T) {
	route := CanonicalRoute{ID: 10, TaskID: 1, Authority: "api.example.com", Method: "GET", PathTemplate: "/v2/invoices/{id}"}
	ownerID := int64(101)
	obj := &ObservedObject{
		ID:               55,
		TaskID:           1,
		ObjectType:       "invoices",
		ObjectIdentifier: "9001",
		OwnerPrincipalID: &ownerID,
		TenantLabel:      "tenant_alpha",
	}
	principals := []TestPrincipal{
		{ID: 101, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 102, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 103, TaskID: 1, TenantLabel: "tenant_beta", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 104, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "guest", PrivilegeRank: 5, SessionStatus: "active"},
		{ID: 105, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "admin", PrivilegeRank: 50, SessionStatus: "active"},
	}

	cells := PlanAuthMatrixCells(route, obj, principals)
	relations := map[string]bool{}
	for _, c := range cells {
		relations[c.Relation] = true
	}
	for _, want := range []string{"owner", "same_tenant_peer", "cross_tenant", "lower_role", "higher_role", "unauthenticated"} {
		if !relations[want] {
			t.Fatalf("planned matrix cells missing relation %q: got %+v", want, cells)
		}
	}
}

func TestPlanAuthMatrixCellsForRouteWithoutObjectUsesRoles(t *testing.T) {
	route := CanonicalRoute{ID: 11, TaskID: 1, Authority: "api.example.com", Method: "POST", PathTemplate: "/v2/admin/users"}
	principals := []TestPrincipal{
		{ID: 201, TaskID: 1, TenantLabel: "member@example.test", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 202, TaskID: 1, TenantLabel: "guest@example.test", RoleLabel: "guest", PrivilegeRank: 5, SessionStatus: "active"},
		{ID: 203, TaskID: 1, TenantLabel: "admin@example.test", RoleLabel: "admin", PrivilegeRank: 90, SessionStatus: "active"},
	}
	cells := PlanAuthMatrixCells(route, nil, principals)
	relations := map[string]bool{}
	for _, c := range cells {
		relations[c.Relation] = true
	}
	for _, want := range []string{"same_tenant_peer", "lower_role", "higher_role", "unauthenticated"} {
		if !relations[want] {
			t.Fatalf("route-only matrix cells missing relation %q: %+v", want, cells)
		}
	}
	if relations["cross_tenant"] {
		t.Fatalf("route-only cells must not infer cross-tenant from principal labels: %+v", cells)
	}
}

func TestEvaluateDifferentialVerdictDistinguishesBypassFromSoft404AndEnforced(t *testing.T) {
	baselineBody := []byte(`{"id":9001,"owner_email":"victim@alpha.example","ssn_last4":"4829","total_usd":1450.00}`)
	negControlBody := []byte(`{"error":"not_found","message":"invoice does not exist"}`)

	// Case 1: Hard 403 -> enforced
	if res := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 403, []byte(`{"error":"forbidden"}`)); res.Verdict != "enforced" {
		t.Fatalf("403 probe verdict = %+v, want enforced", res)
	}

	// Case 2: Soft-404 (HTTP 200 returning the negative-control error body) -> enforced, NOT a false-positive bypass
	if res := EvaluateDifferentialVerdict(200, baselineBody, 200, negControlBody, 200, negControlBody); res.Verdict != "enforced" {
		t.Fatalf("soft-404 probe verdict = %+v, want enforced", res)
	}

	// Case 3: True cross-tenant/peer leak (HTTP 200 returning victim's private fields absent from negative control) -> anomaly_candidate
	leakRes := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 200, baselineBody)
	if leakRes.Verdict != "anomaly_candidate" || leakRes.SimilarityScore < 0.8 || len(leakRes.MatchedCanaryKeys) == 0 {
		t.Fatalf("true leak probe verdict = %+v, want anomaly_candidate with high similarity and matched canary keys", leakRes)
	}

	// Case 4: Rate-limit / WAF 429 -> blocked_env
	if res := EvaluateDifferentialVerdict(200, baselineBody, 404, negControlBody, 429, []byte(`rate limited`)); res.Verdict != "blocked_env" {
		t.Fatalf("429 probe verdict = %+v, want blocked_env", res)
	}
}

func TestBuildFindingStatusChangeSnapshotEmitsOnlyOnActualStatusTransition(t *testing.T) {
	if _, ok := buildFindingStatusChangeSnapshot(42, 1955, "idor", "Cross-tenant invoice", "high", "summary", []int64{10}, "pending", "pending"); ok {
		t.Fatal("same status transition (pending -> pending) must not emit a status-change notification snapshot")
	}
	snap, ok := buildFindingStatusChangeSnapshot(42, 1955, "idor", "Cross-tenant invoice", "high", "summary", []int64{10}, "pending", "confirmed")
	if !ok {
		t.Fatal("pending -> confirmed triage transition must emit a status-change notification snapshot")
	}
	if snap.FindingID != 42 || snap.TaskID != 1955 || snap.FromStatus != "pending" || snap.ToStatus != "confirmed" {
		t.Fatalf("unexpected notification snapshot: %+v", snap)
	}
}

func TestDeriveCanonicalInputsCleansInvalidUTF8AndNullByteFuzzPaths(t *testing.T) {
	_, pathTpl, inputs := DeriveCanonicalRouteAndInputs(
		"https://api.example.com/wp-config.php%00.txt?file=..%c0%afetc%00",
		"GET",
		[]map[string]any{{"name": "bad\x00key\xc0\xaf", "location": "json"}},
	)
	if strings.Contains(pathTpl, "\x00") {
		t.Fatalf("pathTpl still contains NUL byte: %q", pathTpl)
	}
	for _, in := range inputs {
		if strings.Contains(in.ParamName, "\x00") {
			t.Fatalf("input ParamName still contains NUL byte: %+v", in)
		}
	}
}

func TestPlanAuthMatrixCellsDeduplicatesByActorIDValue(t *testing.T) {
	route := CanonicalRoute{ID: 10, TaskID: 1, Authority: "api.example.com", Method: "GET", PathTemplate: "/v2/invoices/{id}"}
	ownerID := int64(101)
	obj := &ObservedObject{
		ID:               55,
		TaskID:           1,
		ObjectType:       "invoices",
		ObjectIdentifier: "9001",
		OwnerPrincipalID: &ownerID,
		TenantLabel:      "tenant_alpha",
	}
	// Duplicate principal entries with identical IDs (distinct slice elements / pointer addresses).
	principals := []TestPrincipal{
		{ID: 101, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 101, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 102, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 102, TaskID: 1, TenantLabel: "tenant_alpha", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
		{ID: 103, TaskID: 1, TenantLabel: "tenant_beta", RoleLabel: "member", PrivilegeRank: 10, SessionStatus: "active"},
	}

	cells := PlanAuthMatrixCells(route, obj, principals)
	// Expect exactly 4 unique cells: 101|owner, 102|same_tenant_peer, 103|cross_tenant, nil|unauthenticated.
	if len(cells) != 4 {
		t.Fatalf("PlanAuthMatrixCells returned %d cells, want 4 (duplicates were not deduplicated): %+v", len(cells), cells)
	}
	nilCount := 0
	for _, c := range cells {
		if c.ActorPrincipalID == nil {
			nilCount++
		}
	}
	if nilCount != 1 {
		t.Fatalf("unauthenticated nil-actor cell count = %d, want 1", nilCount)
	}
}

type fakeCanonicalDriver struct {
	mu             sync.Mutex
	routeSQL       string
	inputExecCount int
	failInputs     bool
}

func (d *fakeCanonicalDriver) Open(string) (driver.Conn, error) {
	return &fakeCanonicalConn{drv: d}, nil
}

type fakeCanonicalConn struct{ drv *fakeCanonicalDriver }

func (c *fakeCanonicalConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("unused") }
func (c *fakeCanonicalConn) Close() error                        { return nil }
func (c *fakeCanonicalConn) Begin() (driver.Tx, error)           { return nil, errors.New("unused") }

func (c *fakeCanonicalConn) QueryContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	c.drv.mu.Lock()
	if strings.Contains(query, "INSERT INTO canonical_routes") {
		c.drv.routeSQL = query
	}
	c.drv.mu.Unlock()
	switch {
	case strings.Contains(query, "FROM task_scope_exclusion"):
		// DB-1: the exclusion probe scans exactly one column; the generic
		// task_scope branch below also matches this substring and used to
		// return 5-column rows, which database/sql rejects on Scan. The
		// fail-closed ingest gate then (correctly) denied the insert.
		return &fakeCanonicalRows{cols: []string{"domain"}}, nil
	case strings.Contains(query, "FROM task_scope"):
		return &fakeCanonicalRows{
			cols: []string{"kind", "domain", "value", "net", "company_id"},
			data: [][]driver.Value{{"root_domain", "example.com", "", "", int64(0)}},
		}, nil
	case strings.Contains(query, "INSERT INTO canonical_routes"):
		return &fakeCanonicalRows{cols: []string{"id"}, data: [][]driver.Value{{int64(77)}}}, nil
	default:
		return &fakeCanonicalRows{}, nil
	}
}

func (c *fakeCanonicalConn) ExecContext(_ context.Context, query string, _ []driver.NamedValue) (driver.Result, error) {
	c.drv.mu.Lock()
	if strings.Contains(query, "INSERT INTO canonical_inputs") {
		c.drv.inputExecCount++
	}
	failInputs := c.drv.failInputs
	c.drv.mu.Unlock()
	if failInputs && strings.Contains(query, "INSERT INTO canonical_inputs") {
		return nil, errors.New("simulated canonical_inputs constraint error")
	}
	return driver.RowsAffected(1), nil
}

type fakeCanonicalRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeCanonicalRows) Columns() []string { return r.cols }
func (r *fakeCanonicalRows) Close() error      { return nil }
func (r *fakeCanonicalRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	fakeCanonicalDriverOnce sync.Once
	fakeCanonicalDriverInst = &fakeCanonicalDriver{}
)

func TestIngestCanonicalEndpointWithAuthMergesProvenanceAndLogsInputErrors(t *testing.T) {
	fakeCanonicalDriverOnce.Do(func() {
		sql.Register("db_fake_canonical_driver", fakeCanonicalDriverInst)
	})
	fakeCanonicalDriverInst.mu.Lock()
	fakeCanonicalDriverInst.routeSQL = ""
	fakeCanonicalDriverInst.inputExecCount = 0
	fakeCanonicalDriverInst.failInputs = true
	fakeCanonicalDriverInst.mu.Unlock()

	sqlDB, err := sql.Open("db_fake_canonical_driver", "")
	if err != nil {
		t.Fatal(err)
	}
	defer sqlDB.Close()

	var logBuf bytes.Buffer
	origOut := log.Writer()
	log.SetOutput(&logBuf)
	defer log.SetOutput(origOut)

	d := &DB{DB: sqlDB}
	routeID, err := d.IngestCanonicalEndpointWithAuth(
		context.Background(), 5, nil,
		"https://api.example.com/v1/orders/123", "POST", "traffic",
		[]map[string]any{{"name": "order_id", "location": "json"}},
		"bearer",
	)
	if err != nil || routeID != 77 {
		t.Fatalf("IngestCanonicalEndpointWithAuth = (%d, %v), want (77, nil)", routeID, err)
	}

	fakeCanonicalDriverInst.mu.Lock()
	routeSQL := fakeCanonicalDriverInst.routeSQL
	inputExecs := fakeCanonicalDriverInst.inputExecCount
	fakeCanonicalDriverInst.mu.Unlock()

	if !strings.Contains(routeSQL, "provenance_sources = CASE") || !strings.Contains(routeSQL, "canonical_routes.provenance_sources || EXCLUDED.provenance_sources") {
		t.Fatalf("ON CONFLICT clause does not merge provenance_sources:\n%s", routeSQL)
	}
	if inputExecs == 0 {
		t.Fatal("expected canonical_inputs upsert attempts")
	}
	if !strings.Contains(logBuf.String(), "canonical_inputs upsert failed") || !strings.Contains(logBuf.String(), "simulated canonical_inputs constraint error") {
		t.Fatalf("expected canonical_inputs upsert error to be logged, got log output: %q", logBuf.String())
	}
}
