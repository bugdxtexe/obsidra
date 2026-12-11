package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"obsidra/db"
)

// TestMCPServerEndToEnd exercises the inbound MCP endpoint the way a client
// would: create a token with the admin API, then speak JSON-RPC over it.
func TestMCPServerEndToEnd(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d}
	s := &Server{m: m, jwtKey: []byte("mcp-test-key")}
	h := s.Handler()
	admin, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	// Create a token through the admin API.
	createReq := httptest.NewRequest(http.MethodPost, "/api/mcp-server/tokens", strings.NewReader(`{"name":"e2e-mcp-test"}`))
	createReq.Header.Set("Authorization", "Bearer "+admin)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != 200 {
		t.Fatalf("create token = %d, body %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Token  string   `json:"token"`
		ID     int64    `json:"id"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("create token response: %v", err)
	}
	if !strings.HasPrefix(created.Token, "obs_mcp_") || created.ID == 0 {
		t.Fatalf("created token = %+v", created)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, created.ID) })
	if len(created.Scopes) != 1 || created.Scopes[0] != "read" {
		t.Fatalf("default scopes = %v, want [read]", created.Scopes)
	}

	mcpCall := func(body, token string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	if rec := mcpCall(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`, created.Token); rec.Code != 200 {
		t.Fatalf("initialize with token = %d, body %s", rec.Code, rec.Body.String())
	}
	if rec := mcpCall(`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`, created.Token); rec.Code != 200 {
		t.Fatalf("tools/list = %d, body %s", rec.Code, rec.Body.String())
	}

	listRec := mcpCall(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_tasks","arguments":{}}}`, created.Token)
	if listRec.Code != 200 {
		t.Fatalf("tools/call list_tasks = %d, body %s", listRec.Code, listRec.Body.String())
	}
	var reply struct {
		Result struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &reply); err != nil {
		t.Fatalf("tools/call reply: %v", err)
	}
	if reply.Result.IsError {
		t.Fatalf("list_tasks failed: %s", reply.Result.Content[0].Text)
	}

	// No token and a wrong token are both rejected.
	if rec := mcpCall(`{"jsonrpc":"2.0","id":4,"method":"ping"}`, ""); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated /mcp = %d, want 401", rec.Code)
	}
	if rec := mcpCall(`{"jsonrpc":"2.0","id":5,"method":"ping"}`, "obs_mcp_wrong"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token /mcp = %d, want 401", rec.Code)
	}

	// The token API itself stays behind the admin login.
	anon := httptest.NewRequest(http.MethodGet, "/api/mcp-server/tokens", nil)
	anonRec := httptest.NewRecorder()
	h.ServeHTTP(anonRec, anon)
	if anonRec.Code != http.StatusUnauthorized {
		t.Fatalf("anonymous token list = %d, want 401", anonRec.Code)
	}

	// Revoking the token closes the MCP door.
	revokeReq := httptest.NewRequest(http.MethodDelete, "/api/mcp-server/tokens/"+strconv.FormatInt(created.ID, 10), nil)
	revokeReq.Header.Set("Authorization", "Bearer "+admin)
	revokeRec := httptest.NewRecorder()
	h.ServeHTTP(revokeRec, revokeReq)
	if revokeRec.Code != 200 {
		t.Fatalf("revoke token = %d, body %s", revokeRec.Code, revokeRec.Body.String())
	}
	if rec := mcpCall(`{"jsonrpc":"2.0","id":6,"method":"ping"}`, created.Token); rec.Code != http.StatusUnauthorized {
		t.Fatalf("revoked token /mcp = %d, want 401", rec.Code)
	}
}

// TestMCPTaskControlToolsEndToEnd covers the task_control scope: a token that has
// it sees the control tools, and a task that is not live in this process is
// reported as a tool error rather than a silent no-op or a protocol error.
func TestMCPTaskControlToolsEndToEnd(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })

	m := &Manager{pg: d}
	s := &Server{m: m, jwtKey: []byte("mcp-control-test-key")}
	h := s.Handler()
	admin, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	createReq := httptest.NewRequest(http.MethodPost, "/api/mcp-server/tokens",
		strings.NewReader(`{"name":"e2e-mcp-control","scopes":["read","task_control"]}`))
	createReq.Header.Set("Authorization", "Bearer "+admin)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != 200 {
		t.Fatalf("create control token = %d, body %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Token  string   `json:"token"`
		ID     int64    `json:"id"`
		Scopes []string `json:"scopes"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, created.ID) })
	if len(created.Scopes) != 2 {
		t.Fatalf("scopes = %v, want read+task_control", created.Scopes)
	}

	mcpCall := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+created.Token)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	listRec := mcpCall(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
	var listReply struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listReply); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tl := range listReply.Result.Tools {
		seen[tl.Name] = true
	}
	for _, want := range []string{"pause_task", "resume_task", "add_task_hint"} {
		if !seen[want] {
			t.Errorf("tools/list for a task_control token is missing %q", want)
		}
	}

	for _, call := range []string{
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pause_task","arguments":{"task_id":"999999999"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"add_task_hint","arguments":{"task_id":"999999999","text":"look at /admin"}}}`,
	} {
		rec := mcpCall(call)
		var reply struct {
			Result struct {
				Content []struct {
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			} `json:"result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil {
			t.Fatalf("reply: %v (%s)", err, rec.Body.String())
		}
		if !reply.Result.IsError {
			t.Fatalf("controlling a non-live task must be a tool error: %s", rec.Body.String())
		}
		if !strings.Contains(reply.Result.Content[0].Text, "not running") {
			t.Fatalf("tool error does not explain why: %s", reply.Result.Content[0].Text)
		}
	}
}

// TestMCPTaskCreateScopeEndToEnd: an external agent with the task_create scope
// spawns a real task through MCP, and the task exists in the database.
func TestMCPTaskCreateScopeEndToEnd(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { m.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, err := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s.archiveWG.Wait()
	<-s.side.done
	h := s.Handler()
	admin, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	createReq := httptest.NewRequest(http.MethodPost, "/api/mcp-server/tokens",
		strings.NewReader(`{"name":"spawn-e2e","scopes":["read","task_create"]}`))
	createReq.Header.Set("Authorization", "Bearer "+admin)
	createRec := httptest.NewRecorder()
	h.ServeHTTP(createRec, createReq)
	if createRec.Code != 200 {
		t.Fatalf("create token = %d, body %s", createRec.Code, createRec.Body.String())
	}
	var created struct {
		Token string `json:"token"`
		ID    int64  `json:"id"`
	}
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM mcp_tokens WHERE id=$1`, created.ID) })

	mcpReq := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"spawn_task","arguments":{"description":"audit example.test","goal":"prove an idor","name":"mcp spawned"}}}`))
	mcpReq.Header.Set("Authorization", "Bearer "+created.Token)
	mcpRec := httptest.NewRecorder()
	h.ServeHTTP(mcpRec, mcpReq)
	if mcpRec.Code != 200 {
		t.Fatalf("spawn = %d, body %s", mcpRec.Code, mcpRec.Body.String())
	}
	var reply struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			IsError bool `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(mcpRec.Body.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Result.IsError {
		t.Fatalf("spawn_task failed: %s", reply.Result.Content[0].Text)
	}
	var spawned struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(reply.Result.Content[0].Text), &spawned); err != nil {
		t.Fatalf("spawn result is not JSON: %v\n%s", err, reply.Result.Content[0].Text)
	}
	id, err := strconv.ParseInt(spawned.ID, 10, 64)
	if err != nil || id <= 0 {
		t.Fatalf("spawned id = %q", spawned.ID)
	}
	task, err := m.pg.GetTask(id)
	if err != nil || task == nil {
		t.Fatalf("spawned task is not in the database: (%v, %v)", task, err)
	}
	if task.Description != "audit example.test" || spawned.Name != "mcp spawned" {
		t.Fatalf("spawned task = %+v / %+v", task, spawned)
	}
	if _, err := m.DeleteTask(spawned.ID, DeleteTaskOptions{}); err != nil {
		t.Logf("cleanup delete: %v", err)
	}
}
