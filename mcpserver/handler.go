package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
)

const maxBodyBytes = 1 << 20

// Scope identifies what an access token is allowed to do. Only read is defined
// today; task-control and task-create scopes are the next step and the check is
// already per tool.
type Scope string

const (
	ScopeRead        Scope = "read"
	ScopeTaskControl Scope = "task_control"
	ScopeTaskCreate  Scope = "task_create"
	// ScopeEvidenceRead gates screenshot_evidence (IN-7): rendering any
	// finding/traffic pair as a PNG can carry Authorization/Cookie material,
	// so a plain read token must not reach it. It is deliberately NOT implied
	// by ScopeRead.
	ScopeEvidenceRead Scope = "evidence_read"
)

// scopesContextKey carries the authenticated caller's scopes to backend
// methods (IN-7): the scopes are no longer only a handler-local gate;
// Backend implementations can read them from ctx via ScopesFrom.
type scopesContextKey struct{}

// WithScopes returns a context carrying the caller's granted scopes.
func WithScopes(ctx context.Context, scopes map[Scope]bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	cp := make(map[Scope]bool, len(scopes))
	for s, granted := range scopes {
		cp[s] = granted
	}
	return context.WithValue(ctx, scopesContextKey{}, cp)
}

// ScopesFrom returns the scopes attached by WithScopes, or nil when the
// caller was not authenticated through this handler.
func ScopesFrom(ctx context.Context) map[Scope]bool {
	if ctx == nil {
		return nil
	}
	scopes, _ := ctx.Value(scopesContextKey{}).(map[Scope]bool)
	return scopes
}

// Authenticator validates the request credentials and returns the granted
// scopes. An error means the request is not authenticated.
type Authenticator func(r *http.Request) (map[Scope]bool, error)

// Handler serves the MCP endpoint.
type Handler struct {
	backend Backend
	auth    Authenticator
	name    string
	version string
	tools   []tool
}

// New builds the handler. name and version are reported in serverInfo.
func New(backend Backend, auth Authenticator, name, version string) *Handler {
	tools := readTools()
	if _, ok := backend.(EvidenceScreenshotter); ok {
		tools = append(tools, evidenceScreenshotTool())
	}
	return &Handler{backend: backend, auth: auth, name: name, version: version, tools: tools}
}

// ServeHTTP implements the Streamable HTTP transport without SSE: one POST, one
// JSON response. Notifications are acknowledged with 202 and no body.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	scopes, err := h.auth(r)
	if err != nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		http.Error(w, "cannot read request body", http.StatusBadRequest)
		return
	}
	if len(body) > maxBodyBytes {
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	var req request
	if err := json.Unmarshal(body, &req); err != nil {
		h.write(w, errorResponse(nil, codeParseError, "parse error"))
		return
	}
	if req.JSONRPC != "2.0" || req.Method == "" {
		h.write(w, errorResponse(req.ID, codeInvalidRequest, "invalid JSON-RPC request"))
		return
	}
	if req.isNotification() {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	h.write(w, h.dispatch(r.Context(), scopes, req))
}

func (h *Handler) dispatch(ctx context.Context, scopes map[Scope]bool, req request) response {
	switch req.Method {
	case "initialize":
		return resultResponse(req.ID, initializeResult{
			ProtocolVersion: protocolVersion,
			Capabilities:    map[string]any{"tools": map[string]any{}},
			ServerInfo:      serverInfo{Name: h.name, Version: h.version},
		})
	case "ping":
		return resultResponse(req.ID, map[string]any{})
	case "tools/list":
		// Only offer what this token can actually call; a read-only token has no
		// business seeing the task-control surface.
		defs := make([]toolDefinition, 0, len(h.tools))
		for _, t := range h.tools {
			if !scopes[t.scope] {
				continue
			}
			defs = append(defs, toolDefinition{Name: t.name, Description: t.description, InputSchema: t.schema})
		}
		return resultResponse(req.ID, map[string]any{"tools": defs})
	case "tools/call":
		return h.callTool(ctx, scopes, req)
	default:
		return errorResponse(req.ID, codeMethodNotFound, "method not found: "+req.Method)
	}
}

type callParams struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

func (h *Handler) callTool(ctx context.Context, scopes map[Scope]bool, req request) response {
	var p callParams
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return errorResponse(req.ID, codeInvalidParams, "invalid tools/call params")
		}
	}
	if p.Name == "" {
		return errorResponse(req.ID, codeInvalidParams, "tools/call requires a tool name")
	}
	t := h.tool(p.Name)
	if t == nil {
		return errorResponse(req.ID, codeInvalidParams, "unknown tool: "+p.Name)
	}
	if !scopes[t.scope] {
		// A tool the token may not use is an authorization failure for the call,
		// not a protocol error: the model can tell the user why.
		return resultResponse(req.ID, errorResult("tool %q requires scope %q, which this token does not have", t.name, t.scope))
	}
	// Propagate the caller's scopes to the backend via ctx (IN-7), so a
	// Backend method can enforce scope-sensitive behaviour itself instead of
	// trusting that the tool layer already gated the call.
	out, err := t.run(WithScopes(ctx, scopes), h.backend, p.Arguments)
	if err != nil {
		return resultResponse(req.ID, errorResult("tool %q failed: %v", t.name, err))
	}
	if cr, ok := out.(callResult); ok {
		return resultResponse(req.ID, cr)
	}
	res, err := textResult(out)
	if err != nil {
		return errorResponse(req.ID, codeInternalError, "cannot encode tool result")
	}
	return resultResponse(req.ID, res)
}

func (h *Handler) tool(name string) *tool {
	for i := range h.tools {
		if h.tools[i].name == name {
			return &h.tools[i]
		}
	}
	return nil
}

func (h *Handler) write(w http.ResponseWriter, res response) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(res)
}
