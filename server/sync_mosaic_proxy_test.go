package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// fakeMosaicMCP serves the subset of MCP the proxy handlers use:
// initialize, tools/list, tools/call (list_verified_hosts, host_detail,
// source_health) with JSON text results, mirroring mosaic's Python server.
func itoa(v int) string { return strconv.Itoa(v) }

func fakeMosaicMCP(t *testing.T) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     *int   `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name      string         `json:"name"`
				Arguments map[string]any `json:"arguments"`
			} `json:"params"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		if req.ID == nil { // notification
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":null,"result":{}}`))
			return
		}
		reply := func(result any) {
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "result": result})
		}
		switch req.Method {
		case "initialize":
			reply(map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "mosaic", "version": "test"}})
		case "tools/list":
			reply(map[string]any{"tools": []map[string]any{{"name": "list_verified_hosts", "description": "x", "inputSchema": map[string]any{"type": "object"}}}})
		case "tools/call":
			var text string
			switch req.Params.Name {
			case "list_verified_hosts":
				offset := int(req.Params.Arguments["offset"].(float64))
				limit := int(req.Params.Arguments["limit"].(float64))
				all := []string{
					`{"host":"shop.epicgames.com","ips":["1.2.3.4"],"ports":[22,443],"sources":["bbot"],"attrs":{"title":"Shop","url":"https://shop.epicgames.com/"}}`,
					`{"host":"other.epicgames.com","ips":["5.6.7.8"],"ports":[],"sources":["crtsh"],"attrs":{}}`,
				}
				if offset > len(all) {
					offset = len(all)
				}
				end := offset + limit
				if end > len(all) {
					end = len(all)
				}
				text = `{"hosts":[` + strings.Join(all[offset:end], ",") + `],"total":2,"offset":` + itoa(offset) + `,"limit":` + itoa(limit) + `}`
			case "target_detail":
				text = `{"root":"epicgames.com","program":"epicgames","rules":[{"kind":"allow_wildcard","pattern":"*.epicgames.com","rule_id":"r1"}],"identify_header":{"X-Bug-Bounty":"Hackerone-x"}}`
			case "list_findings":
				if req.Params.Arguments["finding_type"] == "params" {
					text = `{"findings":[{"value":"shop.epicgames.com","host":"shop.epicgames.com","finding_type":"params","params":["id","q"]}],"total":1,"offset":0,"limit":100}`
				} else {
					text = `{"findings":[{"value":"/api/v1/users","host":"shop.epicgames.com","finding_type":"endpoint"}],"total":1,"offset":0,"limit":100}`
				}
			case "scan_diff":
				text = `{"target_root":"epicgames.com","scan_id":"scan42","new_hosts":["shop.epicgames.com","admin-dev.epicgames.com"],"dead_hosts":["old.epicgames.com"],"flapping":["flap.epicgames.com"],"persistent_count":10,"new_count":2,"dead_count":1}`
			case "host_screenshot":
				if req.Params.Arguments["host"] == "shop.epicgames.com" {
					text = `{"host":"shop.epicgames.com","exists":true,"png_base64":"iVBORw=="}`
				} else {
					text = `{"host":"other.epicgames.com","exists":false}`
				}
			case "host_detail":
				text = `{"value":"shop.epicgames.com","kind":"hostname","verified":true,"sources":["bbot"],"attrs":{},"edges_out":[],"edges_in":[],"events":[]}`
			case "cancel_scan":
				text = `{"id":"job1","status":"done","returncode":-15}`
			case "service_status":
				text = `{"console":{"service":"console","unit":"mosaic-console.service","active":true,"state":"active","pid":4242},"mcp":{"service":"mcp","unit":"mosaic-mcp.service","active":true,"state":"active","pid":4343}}`
			case "service_control":
				text = `{"service":"console","unit":"mosaic-console.service","action":"restart","scheduled":false}`
			case "add_target":
				text = `{"root":"example.com","rules":2}`
			case "delete_target":
				text = `{"deleted":true}`
			case "source_health":
				text = `{"bbot":{"events":3,"accepted":2,"deduped":1,"errors":0}}`
			default:
				text = `{"error":"unknown tool"}`
			}
			reply(map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": false})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": *req.ID, "error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func installMosaicDatasource(t *testing.T, s *Server, url string) {
	t.Helper()
	// Tests in this package share one database; clear any row a previous
	// mosaic test installed so SaveMCP's unique name constraint stays happy.
	if _, err := s.m.pg.Exec(`DELETE FROM mcp_servers WHERE name = $1`, mosaicMCPName); err != nil {
		t.Fatalf("clear mosaic datasource: %v", err)
	}
	m := &db.MCPServer{Name: mosaicMCPName, Transport: "http", URL: url, Enabled: true, Env: json.RawMessage(`{"X-API-Key":""}`)}
	if _, err := s.m.pg.SaveMCP(m); err != nil {
		t.Fatalf("save mosaic datasource: %v", err)
	}
}

func TestMosaicProxyHostsAndDetail(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/hosts?target_root=epicgames.com&limit=100", nil)
	s.syncMSHosts(rec, req)
	if rec.Code != 200 {
		t.Fatalf("hosts proxy status = %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "shop.epicgames.com") {
		t.Fatalf("hosts proxy body missing host: %s", rec.Body.String())
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/hosts/shop.epicgames.com", nil)
	req2.SetPathValue("host", "shop.epicgames.com")
	s.syncMSHostDetail(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), `"verified":true`) {
		t.Fatalf("detail proxy status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/health", nil)
	s.syncMSHealth(rec3, req3)
	if rec3.Code != 200 || !strings.Contains(rec3.Body.String(), `"bbot"`) {
		t.Fatalf("health proxy status=%d body=%s", rec3.Code, rec3.Body.String())
	}
}

func TestMosaicProxyCancelScan(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/scan/job1/cancel", nil)
	req.SetPathValue("job_id", "job1")
	s.syncMSCancelScan(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"returncode":-15`) {
		t.Fatalf("cancel proxy status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestMosaicProxyServiceAndTargets(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/service", nil)
	s.syncMSServiceStatus(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"pid":4242`) {
		t.Fatalf("service status proxy status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/service", strings.NewReader(`{"service":"console","action":"restart"}`))
	s.syncMSServiceControl(rec2, req2)
	if rec2.Code != 200 || !strings.Contains(rec2.Body.String(), `"action":"restart"`) {
		t.Fatalf("service control proxy status=%d body=%s", rec2.Code, rec2.Body.String())
	}

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/targets", strings.NewReader(`{"root":"example.com","rules":[{"kind":"allow_wildcard","pattern":"*.example.com"}]}`))
	s.syncMSAddTarget(rec3, req3)
	if rec3.Code != 200 || !strings.Contains(rec3.Body.String(), `"root":"example.com"`) {
		t.Fatalf("add target proxy status=%d body=%s", rec3.Code, rec3.Body.String())
	}

	rec4 := httptest.NewRecorder()
	req4 := httptest.NewRequest(http.MethodDelete, "/api/sync/mosaic/targets/example.com", nil)
	req4.SetPathValue("root", "example.com")
	s.syncMSDeleteTarget(rec4, req4)
	if rec4.Code != 200 || !strings.Contains(rec4.Body.String(), `"deleted":true`) {
		t.Fatalf("delete target proxy status=%d body=%s", rec4.Code, rec4.Body.String())
	}
}

func TestMosaicSyncLinksProgramPortsAndEndpoints(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	rec := httptest.NewRecorder()
	body := `{"targets":["epicgames.com"],"create_company":true,"page_size":2}`
	req := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/sync", strings.NewReader(body))
	s.syncMSRun(rec, req)
	if rec.Code != 200 {
		t.Fatalf("sync status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"programs":["epicgames"]`) {
		t.Fatalf("sync response missing program link: %s", rec.Body.String())
	}

	var programs, endpoints, portServices int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM bounty_programs WHERE platform='hackerone' AND handle='epicgames' AND company_id IS NOT NULL`).Scan(&programs); err != nil {
		t.Fatal(err)
	}
	if programs != 1 {
		t.Fatalf("expected 1 linked program, got %d", programs)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE type='endpoint'`).Scan(&endpoints); err != nil {
		t.Fatal(err)
	}
	if endpoints < 1 {
		t.Fatalf("expected endpoint assets from findings, got %d", endpoints)
	}
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM assets WHERE type='service' AND port=22`).Scan(&portServices); err != nil {
		t.Fatal(err)
	}
	if portServices < 1 {
		t.Fatalf("expected ssh service asset from open ports, got %d", portServices)
	}
}

func TestMosaicDiffIngestCreatesProgramEvents(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	if _, _, err := s.m.pg.UpsertBountyProgram(&db.BountyProgram{Platform: "hackerone", Handle: "epicgames", Name: "epicgames.com"}); err != nil {
		t.Fatal(err)
	}
	// Shared test DB: clear prior runs' mosaic events so dedupe keys are fresh.
	if _, err := s.m.pg.Exec(`DELETE FROM program_events WHERE kind LIKE 'mosaic%' AND program_id = (SELECT id FROM bounty_programs WHERE handle='epicgames')`); err != nil {
		t.Fatal(err)
	}

	run := func() (int, string) {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/diff/ingest", strings.NewReader(`{"target_root":"epicgames.com"}`))
		s.syncMSDiffIngest(rec, req)
		return rec.Code, rec.Body.String()
	}
	code, body := run()
	if code != 200 || !strings.Contains(body, `"events_created":4`) {
		t.Fatalf("diff ingest status=%d body=%s (want 2 new + 1 juicy + 1 dead = 4 events)", code, body)
	}
	// idempotent re-ingest of the same diff creates nothing new
	code2, body2 := run()
	if code2 != 200 || !strings.Contains(body2, `"events_created":0`) {
		t.Fatalf("re-ingest status=%d body=%s (want 0 new events)", code2, body2)
	}

	var juicy int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM program_events WHERE kind='mosaic_juicy_host'`).Scan(&juicy); err != nil {
		t.Fatal(err)
	}
	if juicy != 1 {
		t.Fatalf("expected 1 juicy event, got %d", juicy)
	}
}

func TestMosaicProxyFindingsAndScreenshot(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/findings?target_root=epicgames.com&finding_type=endpoint", nil)
	s.syncMSFindings(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "/api/v1/users") {
		t.Fatalf("findings proxy status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/shot/shop.epicgames.com", nil)
	req2.SetPathValue("host", "shop.epicgames.com")
	s.syncMSHostScreenshot(rec2, req2)
	if rec2.Code != 200 || rec2.Header().Get("Content-Type") != "image/png" || !bytes.Equal(rec2.Body.Bytes(), []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("screenshot proxy status=%d ct=%q body=%v", rec2.Code, rec2.Header().Get("Content-Type"), rec2.Body.Bytes())
	}

	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "/api/sync/mosaic/shot/other.epicgames.com", nil)
	req3.SetPathValue("host", "other.epicgames.com")
	s.syncMSHostScreenshot(rec3, req3)
	if rec3.Code != 404 {
		t.Fatalf("missing screenshot should 404, got %d body=%s", rec3.Code, rec3.Body.String())
	}
}

func TestMosaicSyncAssetTypeAndChangedOnlyFilters(t *testing.T) {
	s := ssTestServer(t)
	fake := fakeMosaicMCP(t)
	installMosaicDatasource(t, s, fake.URL+"/mcp")

	run := func(body string) map[string]any {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/sync/mosaic/sync", strings.NewReader(body))
		s.syncMSRun(rec, req)
		if rec.Code != 200 {
			t.Fatalf("sync status=%d body=%s", rec.Code, rec.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// asset-type filter: subdomain only -> no services/endpoints/other-host services counted for types filtered out
	out := run(`{"targets":["epicgames.com"],"create_company":true,"page_size":2,"asset_types":["subdomain"]}`)
	synced := out["synced"].(map[string]any)
	if synced["subdomain"].(float64) != 2 || synced["service"].(float64) != 0 || synced["endpoint"].(float64) != 0 {
		t.Fatalf("asset-type filter wrong: %v", synced)
	}

	// changed-only: fake scan_diff lists shop+admin-dev as new; only shop.epicgames.com is in hosts
	out2 := run(`{"targets":["epicgames.com"],"create_company":true,"page_size":2,"only_new":true}`)
	synced2 := out2["synced"].(map[string]any)
	if synced2["subdomain"].(float64) != 1 {
		t.Fatalf("only_new filter wrong: %v (want exactly shop)", synced2)
	}
}
