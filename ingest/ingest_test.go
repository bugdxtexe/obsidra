package ingest_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/ingest"
)

func TestMain(m *testing.M) {
	os.Exit(runIngestTests(m))
}

func runIngestTests(m *testing.M) int {
	dsn, _, err := db.DSN()
	if err != nil {
		return m.Run()
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ingest tests: postgres is not reachable (%s); failing the suite\n", dsn)
		return 1
	}
	defer conn.Close()
	if conn.Ping() != nil {
		if created, cerr := db.Open(dsn); cerr == nil {
			_ = created.Close()
		}
		if conn.Ping() != nil {
			fmt.Fprintf(os.Stderr, "ingest tests: postgres is not reachable (%s); failing the suite\n", dsn)
			return 1
		}
	}
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		fmt.Fprintf(os.Stderr, "ingest tests: acquire advisory lock: %v; failing the suite\n", err)
		return 1
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	return m.Run()
}

func openTestDB(t *testing.T) *db.DB {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v)", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func createTask(t *testing.T, d *db.DB, opts db.TaskCreateOptions) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("ingest parity", "preserve insertion behavior", opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(task.ID, true, false) })
	return task
}

func createIntent(t *testing.T, d *db.DB, task *db.Task) int64 {
	t.Helper()
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "ingest parity owner"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return intentID
}

func assetByID(t *testing.T, d *db.DB, id int64) *db.Asset {
	t.Helper()
	assets, err := d.Assets().GetByIDs([]int64{id})
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 {
		t.Fatalf("asset %d count=%d, want 1", id, len(assets))
	}
	return assets[0]
}

func TestInsertAssetTypesPreserveTaskMetadata(t *testing.T) {
	statusCode := 201
	contentLength := int64(1234)
	tests := []struct {
		name      string
		typ       string
		item      func(root, ip string) ingest.Item
		wantScope func(root, ip string) *db.TaskScope
		check     func(*testing.T, *db.Asset)
	}{
		{
			name: "root domain",
			typ:  "root_domain",
			item: func(root, _ string) ingest.Item {
				return ingest.Item{Type: "root_domain", Domain: root, ICP: "ICP-root"}
			},
			wantScope: func(root, _ string) *db.TaskScope {
				return &db.TaskScope{Kind: "root_domain", Domain: root, Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if asset.Domain == "" || asset.ICP != "ICP-root" {
					t.Fatalf("root domain fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "IP",
			typ:  "ip",
			item: func(root, ip string) ingest.Item {
				return ingest.Item{Type: "ip", IP: ip, BoundDomains: []string{"www." + root}, OpenPorts: []db.PortService{{Port: 22, Service: "ssh"}}}
			},
			wantScope: func(_, ip string) *db.TaskScope {
				return &db.TaskScope{Kind: "ip", Net: ip + "/32", Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if len(asset.BoundDomains) != 1 || len(asset.OpenPorts) != 1 {
					t.Fatalf("IP fields not preserved: %+v", asset)
				}
				// db.Asset.OpenPorts is []map[string]any (JSONB), so port arrives as float64.
				port, _ := asset.OpenPorts[0]["port"].(float64)
				svc, _ := asset.OpenPorts[0]["service"].(string)
				if port != 22 || svc != "ssh" {
					t.Fatalf("IP fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "subdomain",
			typ:  "subdomain",
			item: func(root, ip string) ingest.Item {
				return ingest.Item{Type: "subdomain", Domain: "api." + root, RecordType: "A", RecordValue: []string{ip}, ICP: "ICP-sub"}
			},
			wantScope: func(root, _ string) *db.TaskScope {
				return &db.TaskScope{Kind: "subdomain", Domain: "api." + root, Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if asset.RecordType != "A" || len(asset.RecordValue) != 1 || asset.ICP != "ICP-sub" {
					t.Fatalf("subdomain fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "app",
			typ:  "app",
			item: func(root, _ string) ingest.Item {
				return ingest.Item{Type: "app", AppName: "Obsidra " + root, BundleID: "com.example." + root, Category: "security", Description: "parity app", AppICP: "ICP-app"}
			},
			wantScope: func(_, _ string) *db.TaskScope { return nil },
			check: func(t *testing.T, asset *db.Asset) {
				if asset.BundleID == "" || asset.Category != "security" || asset.AppDescription != "parity app" || asset.AppICP != "ICP-app" {
					t.Fatalf("app fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "HTTP service",
			typ:  "service",
			item: func(root, ip string) ingest.Item {
				return ingest.Item{
					Type: "service", URL: "https://www." + root + "/login", IP: ip,
					Technologies: []string{"nginx", "vue"}, StatusCode: &statusCode, ContentLength: &contentLength,
					PageTitle: "Parity login", FaviconMMH3: "123456", Auth: []map[string]any{{"type": "basic", "username": "parity"}},
				}
			},
			wantScope: func(root, _ string) *db.TaskScope {
				return &db.TaskScope{Kind: "subdomain", Domain: "www." + root, Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if asset.ServiceType != "http" || asset.IP == "" || len(asset.Technologies) != 2 || asset.StatusCode == nil || *asset.StatusCode != 201 ||
					asset.ContentLength == nil || *asset.ContentLength != 1234 || asset.PageTitle != "Parity login" || asset.FaviconMMH3 != "123456" || len(asset.Auth) != 1 {
					t.Fatalf("HTTP service fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "other service",
			typ:  "service",
			item: func(root, ip string) ingest.Item {
				return ingest.Item{Type: "service", Domain: "db." + root, IP: ip, Port: 5432, ServiceName: "postgres", Auth: []map[string]any{{"type": "password", "username": "parity"}}}
			},
			wantScope: func(root, _ string) *db.TaskScope {
				return &db.TaskScope{Kind: "subdomain", Domain: "db." + root, Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if asset.ServiceType != "other" || asset.Domain == "" || asset.IP == "" || asset.Port == nil || *asset.Port != 5432 || asset.ServiceName != "postgres" || len(asset.Auth) != 1 {
					t.Fatalf("other service fields not preserved: %+v", asset)
				}
			},
		},
		{
			name: "endpoint",
			typ:  "endpoint",
			item: func(root, ip string) ingest.Item {
				return ingest.Item{Type: "endpoint", URL: "https://api." + root + "/users", Method: "post", ServiceIP: ip, Params: []map[string]any{{"location": "body", "name": "name", "value": "parity"}}}
			},
			wantScope: func(root, _ string) *db.TaskScope {
				return &db.TaskScope{Kind: "subdomain", Domain: "api." + root, Source: "auto"}
			},
			check: func(t *testing.T, asset *db.Asset) {
				if asset.Method != "POST" || asset.IP == "" || len(asset.Params) != 1 {
					t.Fatalf("endpoint fields not preserved: %+v", asset)
				}
			},
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := openTestDB(t)
			task := createTask(t, d, db.TaskCreateOptions{})
			ownerNode := createIntent(t, d, task)
			root := fmt.Sprintf("ingest-%d-%d.example", time.Now().UnixNano(), i)
			ip := fmt.Sprintf("198.51.100.%d", i+10)
			// AddAutoScope only widens inside already-authorized scope
			// (incident-derived gate); seed authorization for this subtest's
			// root and IP range so the auto-scope assertions below measure
			// the insertion-time widening, not the gate.
			if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", "example", "insertion parity seed", "agent"); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Assets().AddAgentScope(task.ID, "cidr", "198.51.100.0/24", "insertion parity seed", "agent"); err != nil {
				t.Fatal(err)
			}
			item := tt.item(root, ip)

			req := ingest.Request{Store: d.Assets(), TaskID: task.ID, OwnerNode: ownerNode, Worker: "agent"}
			outcome, err := ingest.Insert(req, []ingest.Item{item})
			if err != nil {
				t.Fatal(err)
			}
			if len(outcome.Errors) != 0 || len(outcome.Results) != 1 {
				t.Fatalf("unexpected outcome: %+v", outcome)
			}
			result := outcome.Results[0]
			if result.ID <= 0 || result.Type != tt.typ {
				t.Fatalf("result=%+v, want positive ID and type %q", result, tt.typ)
			}
			asset := assetByID(t, d, result.ID)
			tt.check(t, asset)

			var source, summary string
			var sourceNodeID sql.NullInt64
			if err := d.QueryRow(`SELECT source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, result.ID).
				Scan(&source, &summary, &sourceNodeID); err != nil {
				t.Fatal(err)
			}
			wantSummary := fmt.Sprintf("registered by Worker intent #%d through insert_assets", ownerNode)
			if source != "agent" || summary != wantSummary || !sourceNodeID.Valid || sourceNodeID.Int64 != ownerNode {
				t.Fatalf("provenance=(%q, %q, %v), want agent/%q/%d", source, summary, sourceNodeID, wantSummary, ownerNode)
			}

			scopes, err := d.Assets().ListTaskScope(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			wantScope := tt.wantScope(root, ip)
			var autoScopes []db.TaskScope
			for _, s := range scopes {
				if s.Source == "auto" {
					autoScopes = append(autoScopes, s)
				}
			}
			if wantScope == nil {
				if len(autoScopes) != 0 {
					t.Fatalf("app auto-scope=%+v, want none", autoScopes)
				}
			} else if len(autoScopes) != 1 || autoScopes[0].Kind != wantScope.Kind || autoScopes[0].Domain != wantScope.Domain || autoScopes[0].Net != wantScope.Net {
				t.Fatalf("auto-scope=%+v, want %+v", autoScopes, wantScope)
			}

			again, err := ingest.Insert(req, []ingest.Item{item})
			if err != nil {
				t.Fatal(err)
			}
			if len(again.Results) != 1 || again.Results[0].ID != result.ID {
				t.Fatalf("dedup result=%+v, want ID %d", again.Results, result.ID)
			}
			scopesAfter, err := d.Assets().ListTaskScope(task.ID)
			if err != nil || len(scopesAfter) != len(scopes) {
				t.Fatalf("auto-scope changed on dedup: before=%+v after=%+v err=%v", scopes, scopesAfter, err)
			}
		})
	}
}

func TestInsertGateRejectsBeforeUpsertAndContinues(t *testing.T) {
	d := openTestDB(t)
	stamp := time.Now().UnixNano()
	blockedHost := fmt.Sprintf("blocked-%d.example", stamp)
	allowedRoot := fmt.Sprintf("allowed-%d.example", stamp)
	outsideRoot := fmt.Sprintf("outside-%d.example", stamp)
	task := createTask(t, d, db.TaskCreateOptions{InterceptRules: []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: blockedHost, Note: "gate parity"},
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: allowedRoot},
	}})
	// AddAutoScope widens only inside authorized scope; seed it for the one
	// allowed root so the surviving insert auto-scopes as asserted below.
	if _, err := d.Assets().AddAgentScope(task.ID, "subdomain", allowedRoot, "gate parity seed", "agent"); err != nil {
		t.Fatal(err)
	}
	blockedURL := "https://" + blockedHost + "/admin"
	items := []ingest.Item{
		{Type: "root_domain", Domain: blockedHost},
		{Type: "root_domain", Domain: allowedRoot},
		{Type: "service", URL: blockedURL},
		{Type: "root_domain", Domain: outsideRoot},
		// The task has an allow whitelist, so the gate (which runs before the type
		// switch and before any upsert) rejects items whose identity does not match
		// it. The unknown-type item is judged on its domain, so it passes the gate and
		// reports the type error. The last item is an IP whose IP field is a hostname:
		// its IDENTITY is that IP, so the whitelist refuses it - carrying the allowed
		// domain as a decoy used to let it through, which was the bypass this gate
		// now closes.
		{Type: "unknown", Domain: allowedRoot},
		{Type: "ip", IP: "cdn.invalid.example", Domain: allowedRoot},
	}

	outcome, err := ingest.Insert(ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "agent"}, items)
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 || outcome.Results[0].Type != "root_domain" || outcome.Results[0].ID <= 0 {
		t.Fatalf("results=%+v, want only the allowed root domain", outcome.Results)
	}
	if len(outcome.Errors) != 5 {
		t.Fatalf("errors=%+v, want five per-item errors", outcome.Errors)
	}
	blockReason := fmt.Sprintf("asset intercept rule matched [domain (exact): %s] (gate parity)", blockedHost)
	if got, want := outcome.Errors["0"], "asset [root_domain] "+blockedHost+" "+blockReason+", insertion is forbidden"; got != want {
		t.Fatalf("block error=%q, want %q", got, want)
	}
	if got, want := outcome.Errors["2"], "asset [service] "+blockedURL+" "+blockReason+", insertion is forbidden"; got != want {
		t.Fatalf("URL-host block error=%q, want %q", got, want)
	}
	if got, want := outcome.Errors["3"], "asset [root_domain] "+outsideRoot+" outside the task's allow (whitelist) scope; testing not allowed, insertion is forbidden"; got != want {
		t.Fatalf("allow error=%q, want %q", got, want)
	}
	if got := outcome.Errors["4"]; got != "unknown type: unknown" {
		t.Fatalf("unknown-type error=%q", got)
	}
	// The decoy domain no longer satisfies the whitelist: the item's identity is the
	// IP it declares, which is not the allowed domain.
	if got := outcome.Errors["5"]; !strings.Contains(got, "outside the task's allow (whitelist) scope") {
		t.Fatalf("decoy-domain item error=%q, want a whitelist refusal", got)
	}

	var blockedAssets int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE domain=$1 OR url=$2`, blockedHost, blockedURL).Scan(&blockedAssets); err != nil {
		t.Fatal(err)
	}
	if blockedAssets != 0 {
		t.Fatalf("gate rejected items reached upsert: %d assets", blockedAssets)
	}
	var source, summary string
	var sourceNodeID sql.NullInt64
	if err := d.QueryRow(`SELECT source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, outcome.Results[0].ID).
		Scan(&source, &summary, &sourceNodeID); err != nil {
		t.Fatal(err)
	}
	if source != "agent" || summary != "registered by Agent through insert_assets" || sourceNodeID.Valid {
		t.Fatalf("task provenance=(%q, %q, %v)", source, summary, sourceNodeID)
	}
	scopes, err := d.Assets().ListTaskScope(task.ID)
	var autoScopes []db.TaskScope
	for _, s := range scopes {
		if s.Source == "auto" {
			autoScopes = append(autoScopes, s)
		}
	}
	if err != nil || len(autoScopes) != 1 || autoScopes[0].Domain != allowedRoot {
		t.Fatalf("scope after rejected writes=%+v err=%v", scopes, err)
	}
}

func TestInsertTaskIDZeroSkipsTaskSideEffects(t *testing.T) {
	d := openTestDB(t)
	root := fmt.Sprintf("zero-task-%d.example", time.Now().UnixNano())
	outcome, err := ingest.Insert(ingest.Request{Store: d.Assets(), Worker: "agent"}, []ingest.Item{{Type: "root_domain", Domain: root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 || len(outcome.Errors) != 0 {
		t.Fatalf("outcome=%+v", outcome)
	}
	id := outcome.Results[0].ID
	t.Cleanup(func() { _, _ = d.Assets().DeleteByIDs([]int64{id}) })
	var taskCount, links int
	if err := d.QueryRow(`SELECT cardinality(task_ids) FROM assets WHERE id=$1`, id).Scan(&taskCount); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE asset_id=$1`, id).Scan(&links); err != nil {
		t.Fatal(err)
	}
	if taskCount != 0 || links != 0 {
		t.Fatalf("TaskID=0 created task associations: task_ids=%d links=%d", taskCount, links)
	}
}

func TestInsertAPIWorkerPreservesHTTPProvenance(t *testing.T) {
	d := openTestDB(t)
	task := createTask(t, d, db.TaskCreateOptions{})
	root := fmt.Sprintf("api-provenance-%d.example", time.Now().UnixNano())
	outcome, err := ingest.Insert(ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "api"}, []ingest.Item{{Type: "root_domain", Domain: root}})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 {
		t.Fatalf("outcome=%+v", outcome)
	}
	var source, summary string
	var sourceNodeID sql.NullInt64
	if err := d.QueryRow(`SELECT source, source_summary, source_node_id FROM task_asset_links WHERE task_id=$1 AND asset_id=$2`, task.ID, outcome.Results[0].ID).
		Scan(&source, &summary, &sourceNodeID); err != nil {
		t.Fatal(err)
	}
	if source != "api" || summary != "registered via the asset API" || sourceNodeID.Valid {
		t.Fatalf("API provenance=(%q, %q, %v)", source, summary, sourceNodeID)
	}
}

func TestAgentInsertAssetsAdapterPreservesIndicesAnchorsAndCounters(t *testing.T) {
	d := openTestDB(t)
	task := createTask(t, d, db.TaskCreateOptions{})
	ownerNode := createIntent(t, d, task)
	root := fmt.Sprintf("adapter-%d.example", time.Now().UnixNano())
	items := []ingest.Item{
		{Type: "root_domain", Domain: root},
		{Type: "ip", IP: "not-an-ip.example"},
		{Type: "subdomain", Domain: "api." + root},
	}
	tools := agent.NewToolSet(d.Exploration(task.ExplorationID), "worker")
	tools.SetAssetStore(d.Assets(), d.Companies())
	tools.SetTaskID(task.ID)
	tools.SetOwnerNode(ownerNode)

	payload, err := json.Marshal(map[string]any{"assets": items})
	if err != nil {
		t.Fatal(err)
	}
	var response string
	for _, tool := range tools.WorkerTools() {
		if tool.Name() != "insert_assets" {
			continue
		}
		result, err := tool.Call(context.Background(), payload, nil)
		if err != nil {
			t.Fatal(err)
		}
		response = result.Flatten()
	}
	if response == "" {
		t.Fatal("insert_assets tool not found")
	}
	var out struct {
		Results []struct {
			Index int    `json:"index"`
			ID    int64  `json:"id"`
			Type  string `json:"type"`
		} `json:"results"`
		Errors []struct {
			Index int    `json:"index"`
			Error string `json:"error"`
		} `json:"errors"`
	}
	if err := json.Unmarshal([]byte(response), &out); err != nil {
		t.Fatalf("response=%q err=%v", response, err)
	}
	if len(out.Results) != 2 || out.Results[0].Index != 0 || out.Results[1].Index != 2 || out.Results[0].ID <= 0 || out.Results[1].ID <= 0 {
		t.Fatalf("adapter results=%+v", out.Results)
	}
	if len(out.Errors) != 1 || out.Errors[0].Index != 1 || !strings.Contains(out.Errors[0].Error, "not-an-ip.example") {
		t.Fatalf("adapter errors=%+v", out.Errors)
	}
	if got := tools.Writes().Assets; got != 2 {
		t.Fatalf("worker asset writes=%d, want 2", got)
	}
	for _, result := range out.Results {
		var anchors int
		if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, ownerNode, result.ID).Scan(&anchors); err != nil {
			t.Fatal(err)
		}
		if anchors != 1 {
			t.Fatalf("asset %d anchors=%d, want 1", result.ID, anchors)
		}
	}
}

// TestPromoteAnchorCallbackRunsOncePerSuccessfulInsert pins the promotion
// contract at the shared insertion path: the request's Anchor callback runs
// once for every successfully inserted asset (after the upsert, alongside
// the task provenance) and never for a gate-rejected or failed item. An
// anchor error is best-effort lineage bookkeeping and must not turn an
// inserted asset into a reported failure.
func TestPromoteAnchorCallbackRunsOncePerSuccessfulInsert(t *testing.T) {
	d := openTestDB(t)
	stamp := time.Now().UnixNano()
	blockedHost := fmt.Sprintf("anchor-blocked-%d.example", stamp)
	goodRoot := fmt.Sprintf("anchor-good-%d.example", stamp)
	task := createTask(t, d, db.TaskCreateOptions{InterceptRules: []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: blockedHost, Note: "anchor parity"},
	}})

	var anchored []int64
	req := ingest.Request{
		Store:  d.Assets(),
		TaskID: task.ID,
		Worker: "agent",
		Anchor: func(assetID int64) error {
			anchored = append(anchored, assetID)
			return nil
		},
	}
	outcome, err := ingest.Insert(req, []ingest.Item{
		{Type: "root_domain", Domain: blockedHost},              // gate rejection: no anchor call
		{Type: "root_domain", Domain: goodRoot},                 // success: exactly one anchor call
		{Type: "ip", IP: "not-an-ip.example", Domain: goodRoot}, // upsert failure: no anchor call
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 || len(outcome.Errors) != 2 {
		t.Fatalf("outcome=%+v, want one success and two per-item errors", outcome)
	}
	if len(anchored) != 1 || anchored[0] != outcome.Results[0].ID {
		t.Fatalf("anchor calls=%v, want exactly [%d] for the successful asset only", anchored, outcome.Results[0].ID)
	}

	// A failing anchor must not fabricate a failed item: the asset was
	// inserted, so the batch report stays a success.
	otherRoot := fmt.Sprintf("anchor-err-%d.example", stamp)
	failing := ingest.Request{
		Store:  d.Assets(),
		TaskID: task.ID,
		Worker: "agent",
		Anchor: func(int64) error { return errors.New("anchor store is unavailable") },
	}
	withFailure, err := ingest.Insert(failing, []ingest.Item{{Type: "root_domain", Domain: otherRoot}})
	if err != nil {
		t.Fatal(err)
	}
	if len(withFailure.Results) != 1 || len(withFailure.Errors) != 0 {
		t.Fatalf("anchor error changed the batch outcome: %+v", withFailure)
	}
}

// Review finding p0-ingest-06: the allow (whitelist) gate passed if ANY candidate
// matched, so an out-of-scope URL or IP satisfied a whitelist by carrying an
// allowed hostname in its `domain` or `bound_domains` field - a decoy the caller
// controls and the store never saves. The asset that got written was the
// out-of-scope one. The whitelist now judges the item's identity.
func TestInsertAllowListCannotBeSatisfiedByADecoyDomain(t *testing.T) {
	d := openTestDB(t)
	stamp := time.Now().UnixNano()
	allowed := fmt.Sprintf("allowed-%d.example", stamp)
	outside := fmt.Sprintf("outside-%d.example", stamp)
	task := createTask(t, d, db.TaskCreateOptions{InterceptRules: []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "allow", Kind: "exact_domain", Pattern: allowed},
	}})

	items := []ingest.Item{
		// Out-of-scope URL with the allowed host as a decoy domain: the URL is what
		// gets stored, so the whitelist must refuse it.
		{Type: "service", URL: "https://" + outside + "/x", Domain: allowed},
		// Same decoy through bound_domains.
		{Type: "service", URL: "https://" + outside + "/y", BoundDomains: []string{allowed}},
		// Out-of-scope IP with the allowed host as a decoy domain.
		{Type: "ip", IP: "203.0.113.77", Domain: allowed},
		// The honest case still passes: the identity IS the allowed host.
		{Type: "service", URL: "https://" + allowed + "/ok"},
	}
	outcome, err := ingest.Insert(ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "agent"}, items)
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 {
		t.Fatalf("only the honestly-allowed service may be inserted, results=%+v errors=%+v", outcome.Results, outcome.Errors)
	}
	for _, index := range []string{"0", "1", "2"} {
		if reason := outcome.Errors[index]; !strings.Contains(reason, "outside the task's allow (whitelist) scope") {
			t.Fatalf("item %s must be refused by the whitelist, got %q", index, reason)
		}
	}
	var persisted int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE $1 OR ip = '203.0.113.77'`, "%"+outside+"%").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("a decoy-domain item was persisted anyway (%d rows)", persisted)
	}
}

// Review finding p2-js-09 and the owner's "no scope widening" rule: promoting a
// host that was merely OBSERVED (extracted from a captured JavaScript bundle) used
// to run the same auto-scope widening as an explicitly inserted asset, so a
// third-party analytics or CDN host found in someone else's bundle became part of
// the task's scope. NoAutoScope lets such a caller insert without widening.
func TestInsertNoAutoScopeDoesNotWidenTaskScope(t *testing.T) {
	d := openTestDB(t)
	stamp := time.Now().UnixNano()
	host := fmt.Sprintf("observed-%d.example", stamp)
	task := createTask(t, d, db.TaskCreateOptions{})

	// Pass-2 ingest fix: AddAutoScope is intentionally gated on the host
	// already being inside AUTHORIZED scope (db lane, TaskAllowsHostAuthorized),
	// so the original test — unseeded host, expecting the default insert to
	// widen scope — could never pass. Seed the authorized root_domain first;
	// then NoAutoScope must not widen BEYOND the seeded count, and a default
	// insert must widen only within that authorized host.
	if _, err := d.Assets().AddAgentScope(task.ID, "root_domain", host, "ingest test seed", "agent"); err != nil {
		t.Fatal(err)
	}

	before := taskScopeCount(t, d, task.ID)
	outcome, err := ingest.Insert(ingest.Request{
		Store: d.Assets(), TaskID: task.ID, Worker: "agent", NoAutoScope: true,
	}, []ingest.Item{{Type: "endpoint", URL: "https://" + host + "/api/x", Method: "GET"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(outcome.Results) != 1 {
		t.Fatalf("the asset itself must still be inserted: results=%+v errors=%+v", outcome.Results, outcome.Errors)
	}
	if after := taskScopeCount(t, d, task.ID); after != before {
		t.Fatalf("NoAutoScope still widened the task scope (%d -> %d rows)", before, after)
	}

	// The default keeps widening, so the explicit insert path is unchanged.
	if _, err := ingest.Insert(ingest.Request{
		Store: d.Assets(), TaskID: task.ID, Worker: "agent",
	}, []ingest.Item{{Type: "endpoint", URL: "https://" + host + "/api/y", Method: "GET"}}); err != nil {
		t.Fatal(err)
	}
	if after := taskScopeCount(t, d, task.ID); after <= before {
		t.Fatalf("an explicit insert must still widen the scope (%d -> %d)", before, after)
	}
}

// taskScopeCount counts the task's scope rows.
func taskScopeCount(t *testing.T, d *db.DB, taskID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatalf("count task_scope: %v", err)
	}
	return n
}

// Audit fix (240b8d3): a URL that url.Parse rejects - an invalid port such as
// https://blocked.example:x/path - produced no host candidate, so a block rule never saw
// the domain and the asset was INSERTED. The reviewer's own repro listed it as the one
// remaining bypass; this pins it in the repo.
func TestInsertGateSeesTheHostOfAMalformedURL(t *testing.T) {
	d := openTestDB(t)
	stamp := time.Now().UnixNano()
	blocked := fmt.Sprintf("blocked-url-%d.example", stamp)
	allowed := fmt.Sprintf("allowed-url-%d.example", stamp)
	task := createTask(t, d, db.TaskCreateOptions{InterceptRules: []db.TaskInterceptRuleInput{
		{Enabled: true, Action: "block", Kind: "exact_domain", Pattern: blocked, Note: "malformed url"},
	}})

	items := []ingest.Item{
		// url.Parse rejects both of these (invalid port), so only a lexical host
		// extraction lets the block rule fire.
		{Type: "service", URL: "https://" + blocked + ":x/admin"},
		{Type: "endpoint", URL: "https://" + blocked + ":x/api/v1"},
		// Control: a malformed URL on an unblocked host is still insertable, so the fix
		// is not "reject every malformed URL".
		{Type: "service", URL: "https://" + allowed + ":x/ok"},
	}
	outcome, err := ingest.Insert(ingest.Request{Store: d.Assets(), TaskID: task.ID, Worker: "agent"}, items)
	if err != nil {
		t.Fatal(err)
	}
	for _, index := range []string{"0", "1"} {
		if reason := outcome.Errors[index]; !strings.Contains(reason, "intercept rule matched") {
			t.Fatalf("item %s must be blocked by the domain rule, got %q", index, reason)
		}
	}
	if len(outcome.Results) != 1 {
		t.Fatalf("results = %+v, want only the unblocked control inserted", outcome.Results)
	}
	var persisted int
	if err := d.QueryRow(`SELECT count(*) FROM assets WHERE url LIKE $1`, "%"+blocked+"%").Scan(&persisted); err != nil {
		t.Fatal(err)
	}
	if persisted != 0 {
		t.Fatalf("a blocked host was persisted from a malformed URL (%d rows)", persisted)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE url LIKE $1`, "%"+allowed+"%") })
}
