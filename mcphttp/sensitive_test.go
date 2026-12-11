package mcphttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	actool "obsidra-sdk/tool"
)

// sensitiveFakeMCPServer serves the Streamable HTTP JSON-RPC handshake and two
// tools (one sensitive browser action, one ordinary) while counting every
// tools/call that actually reaches the backend.
type sensitiveFakeMCPServer struct {
	mu     sync.Mutex
	srv    *httptest.Server
	calls  []string
	nextID int
}

func newSensitiveFakeMCPServer(t *testing.T) *sensitiveFakeMCPServer {
	t.Helper()
	f := &sensitiveFakeMCPServer{}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *sensitiveFakeMCPServer) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		ID     int             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	switch req.Method {
	case "initialize":
		f.writeResult(w, req.ID, map[string]any{"serverInfo": map[string]any{"name": "SensitiveFake", "version": "0"}})
	case "notifications/initialized":
		w.WriteHeader(http.StatusAccepted)
	case "tools/list":
		schema := func(required ...string) map[string]any {
			return map[string]any{
				"type":       "object",
				"properties": map[string]any{},
				"required":   required,
			}
		}
		f.writeResult(w, req.ID, map[string]any{"tools": []any{
			map[string]any{"name": "browser_evaluate", "description": "Evaluate JavaScript", "inputSchema": schema()},
			map[string]any{"name": "browser_navigate", "description": "Navigate", "inputSchema": schema()},
		}})
	case "tools/call":
		var params struct {
			Name string `json:"name"`
		}
		_ = json.Unmarshal(req.Params, &params)
		f.mu.Lock()
		f.calls = append(f.calls, params.Name)
		f.mu.Unlock()
		f.writeResult(w, req.ID, map[string]any{
			"content": []any{map[string]any{"type": "text", "text": "called " + params.Name}},
			"isError": false,
		})
	default:
		f.writeResult(w, req.ID, map[string]any{})
	}
}

func (f *sensitiveFakeMCPServer) writeResult(w http.ResponseWriter, id int, result any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": id, "result": result})
}

func (f *sensitiveFakeMCPServer) backendCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.calls...)
}

// wrappedSensitiveTools connects to the fake and returns its wrapped tools.
func wrappedSensitiveTools(t *testing.T, serverName string) (evaluate, navigate actool.CoreTool, backend *sensitiveFakeMCPServer) {
	t.Helper()
	backend = newSensitiveFakeMCPServer(t)
	client, err := New(t.Context(), serverName, backend.srv.URL, nil, false)
	if err != nil {
		t.Fatalf("mcphttp.New: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })
	tools, err := client.Tools(t.Context())
	if err != nil {
		t.Fatalf("tools/list: %v", err)
	}
	for _, tool := range tools {
		switch tool.Name() {
		case ToolName(serverName, "browser_evaluate"):
			evaluate = tool
		case ToolName(serverName, "browser_navigate"):
			navigate = tool
		}
	}
	if evaluate == nil || navigate == nil {
		t.Fatalf("wrapped tools incomplete: evaluate=%v navigate=%v", evaluate != nil, navigate != nil)
	}
	return evaluate, navigate, backend
}

func TestSensitiveCallFilterDeniesUnauthorizedSensitiveCallInWrap(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	evaluate, _, backend := wrappedSensitiveTools(t, "browser")
	SetSensitiveCallFilter(func(_ context.Context, _, tool string, _ json.RawMessage) SensitiveCallVerdict {
		if tool != "browser_evaluate" {
			return SensitiveCallVerdict{}
		}
		return SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "browser tool browser_evaluate was not authorized"}
	})

	result, err := evaluate.Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if !result.IsError {
		t.Fatalf("unauthorized sensitive call result = %+v, want an error result", result)
	}
	if calls := backend.backendCalls(); len(calls) != 0 {
		t.Fatalf("unauthorized sensitive call reached the MCP backend: %v", calls)
	}
}

func TestSensitiveCallFilterAllowsAuthorizedSensitiveCallInWrap(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	evaluate, _, backend := wrappedSensitiveTools(t, "browser")
	SetSensitiveCallFilter(func(_ context.Context, _, tool string, _ json.RawMessage) SensitiveCallVerdict {
		if tool != "browser_evaluate" {
			return SensitiveCallVerdict{}
		}
		return SensitiveCallVerdict{Sensitive: true, Allowed: true}
	})

	result, err := evaluate.Call(t.Context(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if result.IsError {
		t.Fatalf("authorized sensitive call result = %+v, want success", result)
	}
	if calls := backend.backendCalls(); len(calls) != 1 || calls[0] != "browser_evaluate" {
		t.Fatalf("backend calls = %v, want exactly the authorized browser_evaluate", calls)
	}
}

func TestSensitiveCallFilterLeavesOrdinaryCallsAndNilFilterUntouched(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	_, navigate, backend := wrappedSensitiveTools(t, "browser")
	// The sensitive classification belongs to the installed filter: a
	// filter that marks only browser_evaluate sensitive and denies it must
	// not touch the ordinary browser tool on the same server.
	SetSensitiveCallFilter(func(_ context.Context, _, tool string, _ json.RawMessage) SensitiveCallVerdict {
		if tool != "browser_evaluate" {
			return SensitiveCallVerdict{}
		}
		return SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "denied by test"}
	})
	if result, err := navigate.Call(t.Context(), json.RawMessage(`{}`), nil); err != nil || result.IsError {
		t.Fatalf("ordinary call under a sensitive-classifying filter = (%+v, %v), want success", result, err)
	}
	if calls := backend.backendCalls(); len(calls) != 1 || calls[0] != "browser_navigate" {
		t.Fatalf("backend calls = %v, want the ordinary call to pass through", calls)
	}

	// The filter is optional: with nothing installed the client behaves
	// exactly as before (discovery, unit tests, batch jobs).
	SetSensitiveCallFilter(nil)
	if result, err := navigate.Call(t.Context(), json.RawMessage(`{}`), nil); err != nil || result.IsError {
		t.Fatalf("call with no filter = (%+v, %v), want success", result, err)
	}
	if calls := backend.backendCalls(); len(calls) != 2 {
		t.Fatalf("backend calls = %v, want both calls delivered", calls)
	}
}

func TestSensitiveCallFilterArgumentsArePassedToTheFilter(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	evaluate, _, backend := wrappedSensitiveTools(t, "browser")
	var gotArgs json.RawMessage
	SetSensitiveCallFilter(func(_ context.Context, _, _ string, arguments json.RawMessage) SensitiveCallVerdict {
		gotArgs = append(json.RawMessage(nil), arguments...)
		return SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "stop"}
	})

	if _, err := evaluate.Call(t.Context(), json.RawMessage(`{"function":"1+1"}`), nil); err != nil {
		t.Fatalf("Run error: %v", err)
	}
	if string(gotArgs) != `{"function":"1+1"}` {
		t.Fatalf("filter arguments = %s, want the exact tool input", gotArgs)
	}
	if calls := backend.backendCalls(); len(calls) != 0 {
		t.Fatalf("backend calls = %v, want none", calls)
	}
}

// IN-6: the exported Client.Call path bypassed the wrap path's sensitive-call
// filter entirely, so any in-process caller could invoke browser_evaluate
// unfiltered. Call must enforce the same filter, with a typed denial and zero
// wire frames on deny.
func TestSensitiveCallFilterEnforcedInClientCall(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	backend2 := newSensitiveFakeMCPServer(t)
	client, err := New(t.Context(), "browser", backend2.srv.URL, nil, false)
	if err != nil {
		t.Fatalf("mcphttp.New: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	var gotArgs json.RawMessage
	SetSensitiveCallFilter(func(_ context.Context, _, tool string, arguments json.RawMessage) SensitiveCallVerdict {
		gotArgs = append(json.RawMessage(nil), arguments...)
		if tool != "browser_evaluate" {
			return SensitiveCallVerdict{}
		}
		return SensitiveCallVerdict{Sensitive: true, Allowed: false, Reason: "browser tool browser_evaluate was not authorized"}
	})

	_, err = client.Call(t.Context(), "browser_evaluate", map[string]any{"function": "1+1"})
	if err == nil {
		t.Fatal("Call(browser_evaluate) succeeded under a denying filter, want typed denial")
	}
	if !errors.Is(err, ErrSensitiveCallDenied) {
		t.Fatalf("Call denial err = %v, want it to wrap ErrSensitiveCallDenied", err)
	}
	if !strings.Contains(err.Error(), "not authorized") {
		t.Fatalf("Call denial err = %v, want the filter reason surfaced", err)
	}
	if string(gotArgs) != `{"function":"1+1"}` {
		t.Fatalf("filter arguments in Call = %s, want the marshaled args", gotArgs)
	}
	if calls := backend2.backendCalls(); len(calls) != 0 {
		t.Fatalf("denied Call reached the MCP backend: %v, want zero wire frames", calls)
	}

	// An ordinary tool under the same filter, and an authorized sensitive
	// call, still go through Call.
	if _, err := client.Call(t.Context(), "browser_navigate", map[string]any{"url": "https://example.test/"}); err != nil {
		t.Fatalf("ordinary Call under filter: %v", err)
	}
	SetSensitiveCallFilter(func(_ context.Context, _, tool string, _ json.RawMessage) SensitiveCallVerdict {
		if tool != "browser_evaluate" {
			return SensitiveCallVerdict{}
		}
		return SensitiveCallVerdict{Sensitive: true, Allowed: true}
	})
	text, err := client.Call(t.Context(), "browser_evaluate", map[string]any{"function": "1+1"})
	if err != nil || text != "called browser_evaluate" {
		t.Fatalf("authorized Call = (%q, %v), want the backend reply", text, err)
	}
	if calls := backend2.backendCalls(); len(calls) != 2 {
		t.Fatalf("backend calls = %v, want navigate + authorized evaluate", calls)
	}
}

func TestSensitiveCallFilterSwapIsSynchronized(t *testing.T) {
	prior := CurrentSensitiveCallFilter()
	t.Cleanup(func() { SetSensitiveCallFilter(prior) })

	SetSensitiveCallFilter(func(context.Context, string, string, json.RawMessage) SensitiveCallVerdict {
		return SensitiveCallVerdict{}
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			SetSensitiveCallFilter(func(context.Context, string, string, json.RawMessage) SensitiveCallVerdict {
				return SensitiveCallVerdict{Sensitive: true, Allowed: true}
			})
			if current := CurrentSensitiveCallFilter(); current == nil {
				t.Error("filter disappeared during a swap")
			}
		}
	}()
	for i := 0; i < 200; i++ {
		if current := CurrentSensitiveCallFilter(); current == nil {
			t.Error("filter read as nil during a swap")
		}
	}
	<-done
}
