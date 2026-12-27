// Package browser owns the browser supervisor's backend layer: the session
// contract every engine speaks, the concrete backends for Obscura (CDP and
// MCP) and the Dockerfile-pinned Playwright MCP, the evidence Artifact
// record, and the internal-consistency identity audit.
//
// Backend selection follows the lease's engine. The bearers that authorize
// a session live in SessionConfig only for the lifetime of that session:
// they are never persisted, never logged and never serialized (see the
// SessionConfig documentation and the canary tests).
package browser

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/mcphttp"
)

// Tool names of the MCP-speaking browser surfaces. The names are the ones
// verified against the Dockerfile-pinned @playwright/mcp@0.0.83 (default and
// --caps storage tool lists captured from a live server); the Obscura MCP
// contract aligns with them so an agent sees one browser vocabulary across
// engines.
const (
	ToolNavigate        = "browser_navigate"
	ToolEvaluate        = "browser_evaluate"
	ToolRunCodeUnsafe   = "browser_run_code_unsafe"
	ToolScreenshot      = "browser_take_screenshot"
	ToolStorageState    = "browser_storage_state"
	ToolSetStorageState = "browser_set_storage_state"
)

// Typed backend errors. Every message is fixed text: bearer values and other
// session secrets never appear in an error, because errors are one of the
// surfaces the canary tests sweep.
var (
	ErrBackendConfig           = errors.New("browser backend: invalid session configuration")
	ErrBackendUnavailable      = errors.New("browser backend: endpoint is unavailable")
	ErrCDPUnauthorized         = errors.New("browser cdp: endpoint rejected the session bearer")
	ErrMCPUnauthorized         = errors.New("browser mcp: endpoint rejected the session bearer")
	ErrCDPDisconnected         = errors.New("browser cdp: connection closed")
	ErrNavigationFailed        = errors.New("browser session: navigation failed")
	ErrScreenshotFailed        = errors.New("browser session: screenshot failed")
	ErrStorageStateUnsupported = errors.New("browser session: backend does not support storage state")
	ErrStorageStateUnavailable = errors.New("browser session: storage state needs a navigated page")
	ErrStorageStateInvalid     = errors.New("browser session: storage state payload is not valid storage state JSON")
)

// Backend is one browser engine a lease can hold. Start connects to the
// engine's control endpoint using only what the session config carries; the
// process lifecycle around it belongs to the Task 3 supervisor.
type Backend interface {
	// Name is the engine identifier stored on the lease.
	Name() string
	// Start opens one session against the engine for this lease.
	Start(ctx context.Context, cfg SessionConfig) (Session, error)
}

// Session is one live browser session held by a lease. Every method is
// scoped to the page the backend opened at start.
type Session interface {
	// Capabilities reports what this session can actually do; backends
	// derive it from what their engine really serves, never from hope.
	Capabilities() Capabilities
	// Navigate sends the page to an http(s) URL.
	Navigate(ctx context.Context, url string) error
	// Evaluate runs one JavaScript expression and returns its JSON value.
	Evaluate(ctx context.Context, expr string) (json.RawMessage, error)
	// Screenshot captures the page as a PNG and records it as an Artifact.
	Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error)
	// StorageState exports cookies and local storage when the backend is
	// capable; otherwise it fails with ErrStorageStateUnsupported.
	StorageState(ctx context.Context) ([]byte, error)
	// SetStorageState restores a state previously exported by StorageState.
	SetStorageState(ctx context.Context, state []byte) error
	// Close releases the page and the control connection.
	Close(ctx context.Context) error
}

// Capabilities is the honest feature report for one session.
type Capabilities struct {
	// StorageState is true only when the engine actually serves storage
	// state export and restore. Playwright MCP at the pinned 0.0.83 serves
	// no storage-state tool with default capabilities, so it reports false
	// and checkpoints stay Obscura-only for v1 rather than silently
	// breaking.
	StorageState bool
	// LiveControl is true only when the engine serves the optional
	// LiveController surface (bounded frames + operator input). Takeover is
	// eligible only when both StorageState and LiveControl are true.
	LiveControl bool
}

// SessionConfig carries everything one Start call needs. The bearers are
// RAM-only session secrets: they are excluded from JSON by tag and from
// every text rendering by the String method, so no marshaling or logging of
// a config can leak them (proven by the canary tests).
type SessionConfig struct {
	// Lease is the persisted lease this session serves.
	Lease db.BrowserLease `json:"lease"`
	// ProfilePath overrides the lease's recorded profile path with the
	// working copy the supervisor prepared.
	ProfilePath string `json:"profile_path,omitempty"`
	// UA is the user-agent policy for the session. Empty means the
	// engine's default policy applies.
	UA string `json:"ua,omitempty"`
	// Proxy is the explicit egress proxy. Engines never inherit
	// HTTP_PROXY; if this is nil, the engine runs without a proxy.
	Proxy *url.URL `json:"proxy,omitempty"`
	// AllowPrivateNetwork authorizes private-network access for explicitly
	// approved lab targets. Default deny: false unless a human authorized
	// it for this lease.
	AllowPrivateNetwork bool `json:"allow_private_network,omitempty"`
	// HostOverride is the Host header to present while dialing Endpoint. A
	// container engine published on a loopback port validates Host against the
	// name it advertises, so dialing 127.0.0.1:<port> is refused unless the
	// handshake claims the engine's own name. Empty sends the dialed host.
	HostOverride string `json:"host_override,omitempty"`
	// Endpoint is the per-lease control endpoint the backend must dial
	// (http://host:port). The supervisor fills it after planning the launch,
	// so two leases of the same engine never share one endpoint; empty falls
	// back to the endpoint the backend was constructed with.
	Endpoint string `json:"endpoint,omitempty"`
	// BearerCDP authorizes the CDP control endpoint (Obscura only).
	BearerCDP string `json:"-"`
	// BearerMCP authorizes the MCP endpoint when the engine requires one.
	BearerMCP string `json:"-"`
}

// String renders a session config without the bearers. It exists so that
// accidental %v/%s formatting of a config can never leak a session secret.
func (c SessionConfig) String() string {
	proxy := ""
	if c.Proxy != nil {
		proxy = c.Proxy.String()
	}
	return fmt.Sprintf("SessionConfig(lease=%d engine=%s task=%d profile=%q ua=%q proxy=%q allow_private_network=%t)",
		c.Lease.ID, c.Lease.Engine, c.Lease.TaskID, c.ProfilePath, c.UA, proxy, c.AllowPrivateNetwork)
}

// ScreenshotOptions selects what a screenshot captures.
type ScreenshotOptions struct {
	// FullPage captures the whole scrollable page instead of the viewport.
	FullPage bool
}

// sessionConfigRequirements states which session secrets a backend demands
// up front, so Start fails closed before any network dial when one is
// missing.
type sessionConfigRequirements struct {
	cdpBearer bool
	mcpBearer bool
}

// validateSessionConfig rejects a config the backend cannot serve honestly.
// Error text is fixed wording only: the config itself (which carries
// bearers) is never interpolated into an error.
func validateSessionConfig(cfg SessionConfig, req sessionConfigRequirements) error {
	if cfg.Lease.ID <= 0 {
		return fmt.Errorf("%w: lease id is required", ErrBackendConfig)
	}
	if cfg.Lease.TaskID <= 0 {
		return fmt.Errorf("%w: lease task id is required", ErrBackendConfig)
	}
	if cfg.Lease.ArtifactRoot == "" {
		return fmt.Errorf("%w: lease artifact root is required", ErrBackendConfig)
	}
	if req.cdpBearer && cfg.BearerCDP == "" {
		return fmt.Errorf("%w: the obscura cdp endpoint requires a session bearer", ErrBackendConfig)
	}
	if req.mcpBearer && cfg.BearerMCP == "" {
		return fmt.Errorf("%w: the obscura mcp endpoint requires a session bearer", ErrBackendConfig)
	}
	return nil
}

// storageStateItem is one localStorage entry of one origin.
type storageStateItem struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// storageStateOrigin is one origin's localStorage bucket.
type storageStateOrigin struct {
	Origin       string             `json:"origin"`
	LocalStorage []storageStateItem `json:"localStorage"`
}

// storageState is the Playwright storage-state interchange shape used for
// checkpoints and for headed-to-headless reuse across backends: cookies plus
// per-origin localStorage entries. Keeping one shape makes a state captured
// from one engine restorable on another.
type storageState struct {
	Cookies []map[string]any     `json:"cookies"`
	Origins []storageStateOrigin `json:"origins"`
}

// storageStateCookie projects a cookie onto the storage-state fields,
// dropping engine-specific extras so every backend exchanges the same shape.
func storageStateCookie(cookie map[string]any) map[string]any {
	out := map[string]any{}
	for _, field := range []string{"name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite"} {
		if value, ok := cookie[field]; ok {
			out[field] = value
		}
	}
	return out
}

// parseStorageState decodes and validates a storage-state payload. Garbage
// fails with the typed invalid error instead of reaching the engine.
func parseStorageState(state []byte) (*storageState, error) {
	var parsed storageState
	if err := json.Unmarshal(state, &parsed); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStorageStateInvalid, err)
	}
	for _, cookie := range parsed.Cookies {
		if cookie["name"] == nil || cookie["value"] == nil {
			return nil, fmt.Errorf("%w: a cookie is missing its name or value", ErrStorageStateInvalid)
		}
	}
	return &parsed, nil
}

// StorageStateHTTPCookies projects a Playwright storage-state payload into
// net/http cookies so the server's preflight client can mirror the browser's
// authenticated cookie jar. Unsupported/missing fields are ignored; malformed
// state returns the same typed invalid error as parseStorageState.
func StorageStateHTTPCookies(state []byte) ([]*http.Cookie, error) {
	parsed, err := parseStorageState(state)
	if err != nil {
		return nil, err
	}
	out := make([]*http.Cookie, 0, len(parsed.Cookies))
	for _, raw := range parsed.Cookies {
		name, _ := raw["name"].(string)
		value, _ := raw["value"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		c := &http.Cookie{Name: name, Value: value}
		c.Domain, _ = raw["domain"].(string)
		c.Path, _ = raw["path"].(string)
		if c.Path == "" {
			c.Path = "/"
		}
		c.Secure, _ = raw["secure"].(bool)
		c.HttpOnly, _ = raw["httpOnly"].(bool)
		if exp, ok := raw["expires"].(float64); ok && exp > 0 {
			c.Expires = time.Unix(int64(exp), 0)
		}
		out = append(out, c)
	}
	return out, nil
}

// storageStateFromParts assembles the interchange shape from exported
// cookies and one origin's localStorage entries.
func storageStateFromParts(cookies []map[string]any, origin string, entries [][2]string) storageState {
	items := make([]storageStateItem, 0, len(entries))
	for _, entry := range entries {
		items = append(items, storageStateItem{Name: entry[0], Value: entry[1]})
	}
	return storageState{
		Cookies: cookies,
		Origins: []storageStateOrigin{{Origin: origin, LocalStorage: items}},
	}
}

// --- shared MCP transport plumbing ---------------------------------------
//
// Both MCP-speaking backends ride on mcphttp.Client, which owns the
// Streamable HTTP handshake — including the Obscura compat rule that a
// server identifying itself as Obscura must not be sent the
// notifications/initialized notification it rejects. Nothing here
// reimplements that behavior.

// mcpSessionHeaders builds the headers every MCP request carries: the
// session bearer when the engine requires one.
func mcpSessionHeaders(bearer string) map[string]string {
	if bearer == "" {
		return nil
	}
	return map[string]string{"Authorization": "Bearer " + bearer}
}

// mcpToolNames lists the raw tool names one MCP server serves. mcphttp wraps
// every tool under the mcp__<server>__ prefix, so the prefix built by the
// same helper that produced the wrapped name is stripped again.
func mcpToolNames(ctx context.Context, client *mcphttp.Client, server string) ([]string, error) {
	tools, err := client.Tools(ctx)
	if err != nil {
		return nil, err
	}
	prefix := mcphttp.ToolName(server, "")
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		if name := strings.TrimPrefix(tool.Name(), prefix); name != tool.Name() {
			names = append(names, name)
		}
	}
	return names, nil
}

// mcpStorageStateCapable reports whether a served tool list includes both
// storage-state tools. The names are the storage-capability tools verified
// on the pinned @playwright/mcp@0.0.83 (served only with --caps storage) and
// the aligned Obscura contract, so a backend honestly reports false whenever
// its server does not actually serve them.
func mcpStorageStateCapable(names []string) bool {
	var export, restore bool
	for _, name := range names {
		switch name {
		case ToolStorageState:
			export = true
		case ToolSetStorageState:
			restore = true
		}
	}
	return export && restore
}

// translateMCPError maps transport failures from mcphttp onto the typed
// backend errors. mcphttp's HTTP error type is unexported, so the
// unauthorized signal is matched on its stable message prefix
// ("mcp http 401: ..."); the snippet that follows is the server's own
// response body and never contains this side's bearer.
func translateMCPError(err error) error {
	if err == nil {
		return nil
	}
	message := err.Error()
	if strings.Contains(message, "mcp http 401") || strings.Contains(message, "mcp http 403") {
		return ErrMCPUnauthorized
	}
	return err
}

// endpointForLease resolves the control endpoint of one session: the lease's
// own endpoint when the supervisor allocated one, else the endpoint the
// backend was constructed with. It is shared by the MCP backends so a
// per-lease engine never has to share a fixed endpoint.
func endpointForLease(fallback *url.URL, cfg SessionConfig) *url.URL {
	if raw := strings.TrimSpace(cfg.Endpoint); raw != "" {
		if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
			return parsed
		}
	}
	return fallback
}
