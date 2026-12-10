package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"obsidra/db"
)

// fakeMosaicMCP serves the subset of MCP the proxy handlers use:
// initialize, tools/list, tools/call (list_verified_hosts, host_detail,
// source_health) with JSON text results, mirroring mosaic's Python server.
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
				text = `{"hosts":[{"host":"shop.epicgames.com","ips":["1.2.3.4"],"sources":["bbot"],"attrs":{"title":"Shop"}}],"total":1,"offset":0,"limit":100}`
			case "host_detail":
				text = `{"value":"shop.epicgames.com","kind":"hostname","verified":true,"sources":["bbot"],"attrs":{},"edges_out":[],"edges_in":[],"events":[]}`
			case "cancel_scan":
				text = `{"id":"job1","status":"done","returncode":-15}`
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
