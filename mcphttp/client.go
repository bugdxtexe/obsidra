// Package mcphttp contains remote Streamable HTTP and legacy SSE MCP clients.
//
// The core mcp package only speaks stdio; this adapts an HTTP/JSON-RPC MCP server
// to the same tool.CoreTool shape (mcp__server__tool) WITHOUT touching the SDK.
// It implements the MCP "Streamable HTTP" transport: JSON-RPC over HTTP POST, with
// the server free to answer either as application/json or a text/event-stream (SSE)
// carrying the response. Custom headers (e.g. Authorization) come from the MCP
// row's env map, so a bearer token is configured as {"Authorization":"Bearer …"}.
package mcphttp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"obsidra/requestpolicy"

	"obsidra-sdk/llm"
	sdk "obsidra-sdk/mcp"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
)

const (
	protocolVersion          = "2025-06-18"
	legacySSEProtocolVersion = "2024-11-05"
	maxSSELineBytes          = 4 << 20
	maxJSONResponseBytes     = 16 << 20
)

var legacyPOSTTimeout = 60 * time.Second

// ToolName mirrors mcp.ToolName so remote tools share the mcp__server__tool scheme.
func ToolName(server, name string) string { return "mcp__" + server + "__" + name }

// SensitiveCallVerdict is the enforcement verdict for one MCP tool call.
type SensitiveCallVerdict struct {
	// Sensitive reports whether this call is a sensitive action that needs
	// explicit authorization before it is sent.
	Sensitive bool
	// Allowed reports whether that sensitive call may proceed.
	Allowed bool
	// Reason is the fixed-text denial explanation shown to the caller; it
	// never carries secrets or session material.
	Reason string
}

// ErrSensitiveCallDenied marks a Call denied by the sensitive-call filter.
// It is returned before any wire frame is sent, so callers can distinguish a
// local policy denial from a backend/tool failure via errors.Is.
var ErrSensitiveCallDenied = errors.New("mcp sensitive call denied")

// SensitiveCallFilter decides one MCP tool call before it is sent. It is
// applied inside the wrap's run path — below the permission pipeline — so
// enforcement holds in every permission mode (including bypass) and for
// deferred/nested tool calls. The server installs one browser-keyed filter;
// nil (or a non-sensitive verdict) never blocks a call, so other clients
// (discovery, batch jobs) are unaffected.
type SensitiveCallFilter func(ctx context.Context, server, tool string, arguments json.RawMessage) SensitiveCallVerdict

// The filter is a host-installed global like the agent host hooks: the server
// wires it at startup, tests swap it per case, and wrapped tools call it from
// request goroutines. Reads snapshot and writes install under a lock so a
// swap can never interleave with a running call.
var (
	sensitiveMu         sync.RWMutex
	sensitiveCallFilter SensitiveCallFilter
)

// SetSensitiveCallFilter installs (or clears) the sensitive-call filter.
func SetSensitiveCallFilter(fn SensitiveCallFilter) {
	sensitiveMu.Lock()
	sensitiveCallFilter = fn
	sensitiveMu.Unlock()
	// Installing the policy also installs its enforcement for the transports this
	// package does NOT drive: a stdio server is called by the SDK's own client, so the
	// policy has to travel with the tool rather than with the wire. Without this, a
	// directly constructed stdio client reached the browser engine while the authorizer
	// denied everything (the review's repro, still reproducing after the assembly-time
	// wrapper was added).
	sdk.SetCallGuard(func(ctx context.Context, serverName, toolName string, input json.RawMessage) error {
		filter := CurrentSensitiveCallFilter()
		if filter == nil {
			return nil
		}
		verdict := filter(ctx, serverName, toolName, input)
		if verdict.Sensitive && !verdict.Allowed {
			if verdict.Reason != "" {
				return errors.New(verdict.Reason)
			}
			return errors.New("this browser action needs explicit authorization")
		}
		return nil
	})
}

// CurrentSensitiveCallFilter returns the installed filter (nil when absent).
func CurrentSensitiveCallFilter() SensitiveCallFilter {
	sensitiveMu.RLock()
	defer sensitiveMu.RUnlock()
	return sensitiveCallFilter
}

// enforceSensitiveCall consults the installed filter for one call. No filter
// installed means no enforcement at this layer.
func enforceSensitiveCall(ctx context.Context, server, tool string, arguments json.RawMessage) SensitiveCallVerdict {
	sensitiveMu.RLock()
	fn := sensitiveCallFilter
	sensitiveMu.RUnlock()
	if fn == nil {
		return SensitiveCallVerdict{}
	}
	return fn(ctx, server, tool, arguments)
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id,omitempty"`
	Method  string `json:"method"`
	Params  any    `json:"params,omitempty"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      int             `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

// mcpHTTPError marks a non-2xx HTTP answer: the server responded, so retrying
// the handshake cannot change the outcome.
type mcpHTTPError struct {
	status int
	body   string
}

func (e *mcpHTTPError) Error() string {
	return fmt.Sprintf("mcp http %d: %s", e.status, e.body)
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *rpcError) Error() string { return fmt.Sprintf("mcp rpc error %d: %s", e.Code, e.Message) }

// Client is a connection to one remote MCP server. New uses Streamable HTTP;
// NewSSE uses the legacy GET /sse + POST /message transport.
type Client struct {
	server  string
	url     string
	headers map[string]string
	http    *http.Client

	// breaker is shared process-wide with every client of the same server
	// identity. It fails calls to a server that keeps failing, and caps this
	// process's in-flight calls, so one dead server cannot burn a worker timeout
	// per call. nil means disabled.
	breaker *breaker

	mu        sync.Mutex
	nextID    int
	sessionID string

	// legacySSE is the pre-2025 MCP SSE transport used by servers such as GSL5.
	legacySSE    bool
	messageURL   string
	streamBody   io.ReadCloser
	streamCancel context.CancelFunc
	streamDone   chan struct{}
	legacyMu     sync.Mutex
	pendingMu    sync.Mutex
	pending      map[int]chan *rpcResponse
	streamErr    chan error
	protocol     string
}

func normalizeHeaders(headers map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(headers))
	for key, value := range headers {
		clean := strings.TrimSpace(key)
		if clean == "" || strings.ContainsAny(clean, "\r\n") {
			return nil, fmt.Errorf("invalid HTTP header name %q", key)
		}
		out[clean] = value
	}
	return out, nil
}

// New connects to a remote MCP endpoint and performs the initialize handshake.
// headers are sent on every request (Authorization, custom API keys, …).
// When insecure is true, TLS certificate verification is skipped so servers that
// present a self-signed certificate can still be reached (issue #108).
func New(ctx context.Context, server, url string, headers map[string]string, insecure bool) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	hc := &http.Client{Timeout: 120 * time.Second, Transport: preferIPv4Transport(insecure)}
	c := &Client{
		server:   server,
		url:      url,
		headers:  cleanHeaders,
		http:     hc,
		breaker:  breakerFor(server, url, cleanHeaders),
		protocol: protocolVersion,
	}
	if err := initializeWithRetry(ctx, c); err != nil {
		return nil, err
	}
	return c, nil
}

// initializeWithRetry retries the MCP handshake. Remote MCP endpoints sit behind
// CDNs that intermittently drop the TLS handshake (observed with both HackerOne
// and HackenProof); one dropped connection must not fail a whole poll round or a
// tool discovery. Only transport-level failures are retried: an HTTP error means
// the server answered.
func initializeWithRetry(ctx context.Context, c *Client) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		err := c.initialize(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		var httpErr *mcpHTTPError
		if errors.As(err, &httpErr) {
			return err // the server answered; retrying will not change the answer
		}
		// An open circuit is not a transport failure: the breaker already knows the
		// server is failing, so retrying only burns the backoff. Fail fast and let
		// the caller switch server or method.
		if errors.Is(err, ErrCircuitOpen) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Duration(attempt+1) * 2 * time.Second):
		}
	}
	return lastErr
}

// NewSSE connects to the legacy MCP SSE transport: a long-lived GET /sse
// announces a per-session POST /message endpoint, while JSON-RPC responses are
// delivered asynchronously as SSE message events.
func NewSSE(ctx context.Context, server, sseURL string, headers map[string]string, insecure bool) (*Client, error) {
	cleanHeaders, err := normalizeHeaders(headers)
	if err != nil {
		return nil, err
	}
	// The SSE stream is intentionally long-lived, and the transport prefers IPv4
	// because some MCP servers sit behind dual-stack names that answer only over
	// IPv4. The stream context derives from the caller's: Close() cancels it
	// explicitly, and a caller that gives up must not leave the connection (and
	// the remote handler) alive. The Accept header below declares JSON as well,
	// because strict gateways answer errors as JSON rather than an event stream.
	hc := &http.Client{Transport: preferIPv4Transport(insecure)}
	streamCtx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, sseURL, nil)
	if err != nil {
		cancel()
		return nil, err
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	req.Header.Set("Accept", "application/json, text/event-stream")
	for k, v := range cleanHeaders {
		req.Header.Set(k, v)
	}
	resp, err := hc.Do(req)
	if err != nil {
		cancel()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		defer resp.Body.Close()
		cancel()
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	reader := bufio.NewReader(resp.Body)
	endpoint, err := readSSEEndpoint(reader, sseURL)
	if err != nil {
		resp.Body.Close()
		cancel()
		return nil, err
	}
	c := &Client{
		server:       server,
		url:          sseURL,
		headers:      cleanHeaders,
		http:         hc,
		legacySSE:    true,
		messageURL:   endpoint,
		streamBody:   resp.Body,
		streamCancel: cancel,
		streamDone:   make(chan struct{}),
		pending:      make(map[int]chan *rpcResponse),
		streamErr:    make(chan error, 1),
		breaker:      breakerFor(server, sseURL, cleanHeaders),
		protocol:     legacySSEProtocolVersion,
	}
	go c.readLegacySSE(reader)
	if err := c.initialize(ctx); err != nil {
		_ = c.Close()
		return nil, err
	}
	return c, nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	switch strings.ToLower(u.Scheme) {
	case "http":
		return "80"
	case "https":
		return "443"
	default:
		return ""
	}
}

func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		effectivePort(a) == effectivePort(b)
}

func readBoundedLine(r *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := r.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return "", fmt.Errorf("mcp sse line exceeds %d bytes", maxBytes)
		}
		buf = append(buf, frag...)
		if err == nil {
			return string(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(buf) > 0 {
			return string(buf), nil
		}
		return "", err
	}
}

func readSSEEndpoint(r *bufio.Reader, base string) (string, error) {
	baseURL, err := url.Parse(base)
	if err != nil || baseURL.Scheme == "" || baseURL.Host == "" {
		return "", fmt.Errorf("mcp sse base URL invalid: %q", base)
	}
	for {
		line, err := readBoundedLine(r, maxSSELineBytes)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint: %w", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		candidate := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if candidate == "" {
			continue
		}
		u, err := url.Parse(candidate)
		if err != nil {
			return "", fmt.Errorf("mcp sse endpoint URL: %w", err)
		}
		resolved := baseURL.ResolveReference(u)
		if !sameOrigin(baseURL, resolved) {
			return "", fmt.Errorf("mcp sse endpoint %q is cross-origin relative to %q", resolved.String(), base)
		}
		return resolved.String(), nil
	}
}

func (c *Client) readLegacySSE(r *bufio.Reader) {
	defer close(c.streamDone)
	for {
		line, err := readBoundedLine(r, maxSSELineBytes)
		if err != nil {
			if !errors.Is(err, context.Canceled) {
				select {
				case c.streamErr <- err:
				default:
				}
			}
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		var response rpcResponse
		if err := json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &response); err != nil || response.ID == 0 {
			continue
		}
		c.pendingMu.Lock()
		ch := c.pending[response.ID]
		delete(c.pending, response.ID)
		c.pendingMu.Unlock()
		if ch != nil {
			ch <- &response
		}
	}
}

func (c *Client) initialize(ctx context.Context) error {
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	if _, err := c.call(ctx, "initialize", map[string]any{
		"protocolVersion": version,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "obsidra", "version": "0.2"},
	}); err != nil {
		return err
	}
	// The MCP lifecycle requires this notification after initialize, but the
	// spec also requires clients to support servers that do not implement it:
	// Obscura answers it with -32600 Invalid Request (HTTP 400 on the legacy
	// shape, HTTP 200 with an error frame on the current one) while the
	// session keeps working. A rejection is therefore logged, not fatal.
	if err := c.notify(ctx, "notifications/initialized", map[string]any{}); err != nil {
		log.Printf("[mcp] server %s rejected notifications/initialized: %v; continuing (the server does not implement the notification)", c.server, err)
	}
	return nil
}

// Tools lists the server's tools and adapts them to CoreTools.
func (c *Client) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	raw, err := c.call(ctx, "tools/list", map[string]any{})
	if err != nil {
		return nil, err
	}
	var res struct {
		Tools []remoteTool `json:"tools"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return nil, err
	}
	out := make([]actool.CoreTool, 0, len(res.Tools))
	for _, rt := range res.Tools {
		out = append(out, c.wrap(rt))
	}
	return out, nil
}

type remoteTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func (c *Client) wrap(rt remoteTool) actool.CoreTool {
	schema := rt.InputSchema
	if schema == nil {
		schema = map[string]any{"type": "object"}
	}
	full := ToolName(c.server, rt.Name)
	return actool.Build(actool.Spec{
		Name:        full,
		Description: rt.Description,
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.AskUser("call MCP tool " + full + "?")
		},
		Run: func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
			// Sensitive-call enforcement runs below the permission
			// pipeline: a mode that bypasses permissions (or a deferred
			// call that never consults them) still cannot send an
			// unauthorized sensitive tool call.
			if verdict := enforceSensitiveCall(ctx, c.server, rt.Name, in); verdict.Sensitive && !verdict.Allowed {
				return actool.Errorf("Error: " + verdict.Reason), nil
			}
			var args any
			if len(in) > 0 {
				_ = json.Unmarshal(in, &args)
			}
			raw, err := c.call(ctx, "tools/call", map[string]any{"name": rt.Name, "arguments": args})
			if err != nil {
				return actool.Errorf("Error: " + err.Error()), nil
			}
			var res struct {
				Content []struct {
					Type string `json:"type"`
					Text string `json:"text"`
				} `json:"content"`
				IsError bool `json:"isError"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				return actool.Errorf("Error: bad MCP response: " + err.Error()), nil
			}
			var text string
			for _, blk := range res.Content {
				text += blk.Text
			}
			// Same as built-in / custom tools: oversized output goes through Capture - truncated
			// per session MaxOutputChars (default 30000); with ToolOutputDir set, the full text
			// spills to disk leaving only head + pointer, so a large MCP result cannot flood the
			// context in one go.
			return actool.Result{Content: []llm.ContentBlock{llm.TextBlock(actool.Capture(tc, text))}, IsError: res.IsError}, nil
		},
	})
}

// Call invokes one tool and returns the concatenated text of its content blocks
// (mosaic answers with a single JSON text block). Unlike the CoreTool wrapper
// from Tools(), this bypasses the agent permission (AskUser) layer — it is meant
// for backend batch jobs (e.g. asset sync) that call MCP tools programmatically.
func (c *Client) Call(ctx context.Context, tool string, args any) (string, error) {
	// IN-6: enforce the same sensitive-call filter the wrap path applies,
	// below permissions. Marshal the arguments exactly as the filter in the
	// wrap path receives them (the raw tool input), and deny before any
	// wire frame is sent.
	arguments, err := json.Marshal(args)
	if err != nil {
		return "", fmt.Errorf("mcp sensitive-call check: marshal arguments: %w", err)
	}
	if verdict := enforceSensitiveCall(ctx, c.server, tool, arguments); verdict.Sensitive && !verdict.Allowed {
		reason := verdict.Reason
		if reason == "" {
			reason = "this browser action needs explicit authorization"
		}
		return "", fmt.Errorf("%w: %s", ErrSensitiveCallDenied, reason)
	}
	raw, err := c.call(ctx, "tools/call", map[string]any{"name": tool, "arguments": args})
	if err != nil {
		return "", err
	}
	var res struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return "", fmt.Errorf("bad MCP response: %w", err)
	}
	var text strings.Builder
	for _, blk := range res.Content {
		text.WriteString(blk.Text)
	}
	if res.IsError {
		return text.String(), fmt.Errorf("mcp tool %q error: %s", tool, text.String())
	}
	return text.String(), nil
}

// Close terminates the MCP session best-effort (DELETE with the session id, per the
// Streamable HTTP spec). Servers that don't track sessions simply ignore it.
func (c *Client) Close() error {
	if c.legacySSE {
		if c.streamCancel != nil {
			c.streamCancel()
		}
		if c.streamBody != nil {
			_ = c.streamBody.Close()
		}
		select {
		case <-c.streamDone:
		case <-time.After(time.Second):
		}
		return nil
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid == "" {
		return nil
	}
	req, err := http.NewRequest(http.MethodDelete, c.url, nil)
	if err != nil {
		return nil
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	req.Header.Set("Mcp-Session-Id", sid)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	if resp, err := c.http.Do(req); err == nil {
		resp.Body.Close()
	}
	return nil
}

// --- JSON-RPC over Streamable HTTP ---

func (c *Client) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	c.mu.Unlock()

	// Check the circuit and reserve a slot before any bytes go on the wire: an
	// open circuit must fail here, not after the HTTP client timeout.
	release, err := c.breaker.enter(ctx)
	if err != nil {
		if errors.Is(err, ErrCircuitOpen) {
			return nil, fmt.Errorf("%w (server %q)", ErrCircuitOpen, c.server)
		}
		return nil, err
	}
	resp, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", ID: id, Method: method, Params: params}, true)
	if err != nil {
		release(err)
		return nil, err
	}
	if resp == nil {
		err := fmt.Errorf("mcp: empty response for %s", method)
		release(err)
		return nil, err
	}
	if resp.Error != nil {
		// The server answered, so a JSON-RPC error is not a transport failure and
		// must not count towards opening the circuit.
		release(resp.Error)
		return nil, resp.Error
	}
	release(nil)
	return resp.Result, nil
}

func (c *Client) notify(ctx context.Context, method string, params any) error {
	_, err := c.roundTrip(ctx, rpcRequest{JSONRPC: "2.0", Method: method, Params: params}, false)
	return err
}

// roundTrip POSTs one JSON-RPC frame. When expectResp is false (a notification) the
// server replies 202 Accepted with no body. Otherwise the reply is parsed from JSON
// or from an SSE stream, whichever the server chose.
func (c *Client) roundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	if c.legacySSE {
		return c.legacyRoundTrip(ctx, body, expectResp)
	}
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	version := c.protocol
	if version == "" {
		version = protocolVersion
	}
	req.Header.Set("MCP-Protocol-Version", version)
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	c.mu.Lock()
	sid := c.sessionID
	c.mu.Unlock()
	if sid != "" {
		req.Header.Set("Mcp-Session-Id", sid)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	// Capture the session id the server assigns on initialize.
	if sid == "" {
		if got := resp.Header.Get("Mcp-Session-Id"); got != "" {
			c.mu.Lock()
			c.sessionID = got
			c.mu.Unlock()
		}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, &mcpHTTPError{status: resp.StatusCode, body: readSnippet(resp.Body)}
	}
	if !expectResp {
		// A compliant server answers a notification with 202 and no body, but
		// some (Obscura) answer 200 with a JSON-RPC error frame. Surface that
		// error so the caller can warn; the caller still tolerates it. Bodies
		// advertised as an event stream are skipped: reading them would wait
		// on a stream that never ends.
		if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
			var out rpcResponse
			if body := readSnippet(resp.Body); body != "" {
				if err := json.Unmarshal([]byte(body), &out); err == nil && out.Error != nil {
					return nil, out.Error
				}
			}
		}
		return nil, nil // notification — no JSON-RPC body to parse
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		return parseSSE(resp.Body, body.ID)
	}
	var out rpcResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJSONResponseBytes)).Decode(&out); err != nil {
		return nil, fmt.Errorf("mcp: decode json response: %w", err)
	}
	return &out, nil
}

// legacyRoundTrip posts to the endpoint announced by GET /sse. The HTTP POST
// only acknowledges receipt; the JSON-RPC response arrives on the SSE stream.
func (c *Client) legacyRoundTrip(ctx context.Context, body rpcRequest, expectResp bool) (*rpcResponse, error) {
	// Serializing calls keeps the first implementation deterministic while the
	// shared SSE reader still handles asynchronous delivery.
	c.legacyMu.Lock()
	defer c.legacyMu.Unlock()

	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	var responseCh chan *rpcResponse
	if expectResp {
		responseCh = make(chan *rpcResponse, 1)
		c.pendingMu.Lock()
		c.pending[body.ID] = responseCh
		c.pendingMu.Unlock()
		defer func() {
			c.pendingMu.Lock()
			delete(c.pending, body.ID)
			c.pendingMu.Unlock()
		}()
	}
	postCtx := ctx
	if c.http == nil || c.http.Timeout == 0 {
		var cancel context.CancelFunc
		postCtx, cancel = context.WithTimeout(ctx, legacyPOSTTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(postCtx, http.MethodPost, c.messageURL, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for k, v := range c.headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("mcp sse http %d: %s", resp.StatusCode, readSnippet(resp.Body))
	}
	if !expectResp {
		return nil, nil
	}
	select {
	case response := <-responseCh:
		return response, nil
	case err := <-c.streamErr:
		return nil, fmt.Errorf("mcp sse stream: %w", err)
	case <-c.streamDone:
		select {
		case err := <-c.streamErr:
			return nil, fmt.Errorf("mcp sse stream: %w", err)
		default:
			return nil, errors.New("mcp sse stream closed")
		}
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// parseSSE reads an SSE stream and returns the first data frame that is a JSON-RPC
// response matching wantID (server-to-client requests/notifications are skipped).
func parseSSE(r io.Reader, wantID int) (*rpcResponse, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)
	var dataBuf strings.Builder
	flush := func() (*rpcResponse, bool) {
		if dataBuf.Len() == 0 {
			return nil, false
		}
		payload := dataBuf.String()
		dataBuf.Reset()
		var out rpcResponse
		if err := json.Unmarshal([]byte(payload), &out); err != nil {
			return nil, false
		}
		if out.ID != wantID {
			return nil, false
		}
		return &out, true
	}
	for sc.Scan() {
		line := sc.Text()
		if line == "" { // event boundary
			if resp, ok := flush(); ok {
				return resp, nil
			}
			continue
		}
		if strings.HasPrefix(line, "data:") {
			chunk := strings.TrimSpace(line[len("data:"):])
			if dataBuf.Len()+len(chunk) > maxJSONResponseBytes {
				return nil, fmt.Errorf("mcp: event payload exceeds %d bytes", maxJSONResponseBytes)
			}
			dataBuf.WriteString(chunk)
		}
	}
	if resp, ok := flush(); ok {
		return resp, nil
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("mcp: no matching response in event stream")
}

func readSnippet(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 2048))
	return strings.TrimSpace(string(b))
}

// dialResolved tries each address in order and returns the first connection.
// The last error is returned when every address fails, so the caller still sees
// the concrete failure instead of a generic timeout.
func dialResolved(ctx context.Context, dialer *net.Dialer, network, port string, addrs []net.IPAddr) (net.Conn, error) {
	var last error
	for _, a := range addrs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(a.IP.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	if last == nil {
		last = errors.New("no resolved addresses")
	}
	return nil, last
}

// preferIPv4Transport dials IPv4 before IPv6 when a host has both. Container NAT
// setups (and some VPN paths) accept the IPv6 TCP SYN and then blackhole the
// stream, so the TLS handshake hangs until timeout while the IPv4 route works;
// preferring IPv4 sidesteps that without breaking IPv6-only networks (the
// fallback still dials IPv6 when no A record exists).
func preferIPv4Transport(insecure bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if host, port, err := net.SplitHostPort(addr); err == nil {
				if net.ParseIP(host) == nil {
					if addrs, rerr := net.DefaultResolver.LookupIPAddr(ctx, host); rerr == nil && len(addrs) > 0 {
						// Try every resolved address, IPv4 first. A host can publish
						// several A records and one edge may refuse while another
						// answers; returning the first address's error made the whole
						// MCP unreachable whenever DNS ordered a bad edge first.
						ordered := make([]net.IPAddr, 0, len(addrs))
						for _, a := range addrs {
							if a.IP.To4() != nil {
								ordered = append(ordered, a)
							}
						}
						for _, a := range addrs {
							if a.IP.To4() == nil {
								ordered = append(ordered, a)
							}
						}
						if conn, derr := dialResolved(ctx, dialer, network, port, ordered); derr == nil {
							return conn, nil
						} else {
							return nil, derr
						}
					}
				}
			}
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   15 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       90 * time.Second,
	}
	if insecure {
		transport.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return transport
}
