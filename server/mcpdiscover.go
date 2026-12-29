package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"obsidra-sdk/mcp"
	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/mcphttp"
)

// mcpClient is the shared surface of a connected MCP server (stdio, Streamable HTTP,
// or legacy SSE),
// so tools/list and cleanup are handled uniformly regardless of transport.
type mcpClient interface {
	Tools(context.Context) ([]actool.CoreTool, error)
	Close() error
}

// connectMCP dials one MCP server per its transport. Callers must Close the client.
func connectMCP(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	switch m.Transport {
	case "stdio":
		if m.Command == "" {
			return nil, fmt.Errorf("stdio transport is missing the command")
		}
		return mcp.NewStdioClient(ctx, m.Name, m.Command, jsonStrMap(m.Env), jsonStrSlice(m.Args)...)
	case "http":
		if m.URL == "" {
			return nil, fmt.Errorf("http transport is missing the URL")
		}
		// env map doubles as HTTP headers (e.g. Authorization).
		return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	case "sse":
		if m.URL == "" {
			return nil, fmt.Errorf("sse transport is missing the URL")
		}
		return mcphttp.NewSSE(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
	default:
		return nil, fmt.Errorf("unknown transport %q", m.Transport)
	}
}

// connectMCPWithRetry retries a transient MCP transport failure. A single
// Cloudflare refusal used to remove the server from the agent's deferred-tool
// set for that whole run, so the server disappeared until the next run. Three attempts
// with a short backoff keep one blip from changing the agent's toolset.
func connectMCPWithRetry(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	if m.Transport != "http" && m.Transport != "sse" {
		return connectMCP(ctx, m)
	}
	return retryMCPConnect(ctx, 4, 300*time.Millisecond, func() (mcpClient, error) {
		return connectMCP(ctx, m)
	})
}

func retryMCPConnect(ctx context.Context, attempts int, delay time.Duration, fn func() (mcpClient, error)) (mcpClient, error) {
	if attempts < 1 {
		attempts = 1
	}
	var last error
	for attempt := 1; attempt <= attempts; attempt++ {
		cl, err := fn()
		if err == nil {
			return cl, nil
		}
		last = err
		if attempt == attempts {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay * time.Duration(attempt)):
		}
	}
	return nil, fmt.Errorf("after %d attempts: %w", attempts, last)
}

// mcpCacheFreshnessInterval bounds no-op freshness writes: agent runs call
// syncMCPToolCache for every live server and already connected, so an unchanged
// cache needs its verified timestamp refreshed only periodically.
const mcpCacheFreshnessInterval = 5 * time.Minute

// mcpCacheRefreshTTL is how long a successful live verification is trusted by
// the periodic background refresh. Agent runs still verify live on each
// assembly; this loop covers idle periods.
const (
	mcpCacheRefreshInterval = time.Hour
	mcpCacheRefreshTTL      = 24 * time.Hour
)

// mcpToolCacheLive renders live tool definitions into cache rows, preserving
// descriptions and JSON schemas (previously only names + descriptions were
// cached, so schema drift was invisible).
func mcpToolCacheLive(ts []actool.CoreTool) []db.MCPTool {
	live := make([]db.MCPTool, 0, len(ts))
	for _, tool := range ts {
		schema, err := json.Marshal(tool.InputSchema())
		if err != nil || len(schema) == 0 {
			schema = []byte("{}")
		}
		live = append(live, db.MCPTool{Name: tool.Name(), Description: tool.Description(), Schema: schema})
	}
	return live
}

// canonicalJSON renders JSON deterministically for comparison (JSONB reorders
// object keys and adds whitespace when read back).
func canonicalJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	out, err := json.Marshal(v)
	if err != nil {
		return string(raw)
	}
	return string(out)
}

// syncMCPToolCache records a server's live tool list when it differs from the
// cached one, and records the verification time even when it is unchanged.
// This is how a server-side rename/schema change becomes visible without waiting
// for the operator to click refresh, and it feeds the capability drift check.
func syncMCPToolCache(pg *db.DB, m *db.MCPServer, ts []actool.CoreTool) {
	if pg == nil || m == nil {
		return
	}
	live := mcpToolCacheLive(ts)
	cached, err := pg.MCPToolsDetailed(m.ID)
	if err != nil {
		log.Printf("[mcp] %s cache read failed: %v", m.Name, err)
		return
	}
	if sameMCPToolSet(cached, live) {
		// Unchanged content is still a successful verification. Record it so
		// the UI does not mistake an old discovered_at for a stale cache.
		if m.ToolsCheckedAt == nil || time.Since(*m.ToolsCheckedAt) >= mcpCacheFreshnessInterval {
			if err := pg.MarkMCPToolsChecked(m.ID); err != nil {
				log.Printf("[mcp] %s freshness record failed: %v", m.Name, err)
			}
		}
		return
	}
	if err := pg.SaveMCPTools(m.ID, live); err != nil {
		log.Printf("[mcp] %s cache refresh failed: %v", m.Name, err)
		return
	}
	log.Printf("[mcp] %s cached tool set changed: cached=%d live=%d", m.Name, len(cached), len(live))
}

func sameMCPToolSet(a, b []db.MCPTool) bool {
	if len(a) != len(b) {
		return false
	}
	type fingerprint struct {
		description string
		schema      string
	}
	left := make(map[string]fingerprint, len(a))
	for _, tool := range a {
		left[tool.Name] = fingerprint{description: tool.Description, schema: canonicalJSON(tool.Schema)}
	}
	for _, tool := range b {
		prev, ok := left[tool.Name]
		if !ok || prev.description != tool.Description || prev.schema != canonicalJSON(tool.Schema) {
			return false
		}
	}
	return true
}

// discoverAndCacheMCP connects to one MCP, lists its tools, and persists the tool
// names to mcp_tools_cache so the UI shows them without a live connection.
func (s *Server) discoverAndCacheMCP(ctx context.Context, m *db.MCPServer) error {
	cl, err := connectMCPWithRetry(ctx, m)
	if err != nil {
		if markErr := s.m.pg.MarkMCPToolsCheckError(m.ID, err.Error()); markErr != nil {
			log.Printf("[mcp] %s recording discovery failure failed: %v", m.Name, markErr)
		}
		return err
	}
	defer cl.Close()
	ts, err := cl.Tools(ctx)
	if err != nil {
		if markErr := s.m.pg.MarkMCPToolsCheckError(m.ID, err.Error()); markErr != nil {
			log.Printf("[mcp] %s recording tools/list failure failed: %v", m.Name, markErr)
		}
		return err
	}
	tools := mcpToolCacheLive(ts)
	if err := s.m.pg.SaveMCPTools(m.ID, tools); err != nil {
		return err
	}
	log.Printf("[mcp] %s discovered %d tools and cached them", m.Name, len(tools))
	return nil
}

// discoverEmptyMCPsOnStartup verifies every enabled MCP's live tool list on
// startup: it fills an empty cache and refreshes changed tool names,
// descriptions or schemas, recording freshness even when unchanged. Runs
// sequentially in one goroutine so we never spawn many stdio servers (npx) at
// once, and never blocks startup. Best-effort: a failure records the error and
// keeps the last good cache to retry later.
func (s *Server) discoverEmptyMCPsOnStartup() {
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] startup discovery: failed to read the list: %v", err)
		return
	}
	for _, m := range servers {
		if !m.Enabled {
			continue
		}
		ctx, cancel := context.WithTimeout(s.ctx, 90*time.Second)
		cl, err := connectMCPWithRetry(ctx, m)
		if err != nil {
			log.Printf("[mcp] startup discovery of %s failed: %v", m.Name, err)
			_ = s.m.pg.MarkMCPToolsCheckError(m.ID, err.Error())
			cancel()
			continue
		}
		ts, err := cl.Tools(ctx)
		_ = cl.Close()
		if err != nil {
			log.Printf("[mcp] startup discovery of %s tools/list failed: %v", m.Name, err)
			_ = s.m.pg.MarkMCPToolsCheckError(m.ID, err.Error())
			cancel()
			continue
		}
		syncMCPToolCache(s.m.pg, m, ts)
		cancel()
	}
}

// mcpCacheStale reports whether an enabled server's cache has not been
// successfully verified inside the TTL (or was never verified).
func mcpCacheStale(m *db.MCPServer, now time.Time) bool {
	if m == nil || !m.Enabled {
		return false
	}
	if m.ToolsCheckError != "" {
		return true
	}
	return m.ToolsCheckedAt == nil || now.Sub(*m.ToolsCheckedAt) >= mcpCacheRefreshTTL
}

// refreshStaleMCPs verifies enabled servers whose cache is stale, sequentially
// so stdio servers are not stampeded. Each server gets its own bounded context.
func (s *Server) refreshStaleMCPs(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	servers, err := s.m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] periodic refresh: failed to read the list: %v", err)
		return
	}
	now := time.Now()
	refreshed := 0
	for _, m := range servers {
		if !mcpCacheStale(m, now) {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		if derr := s.discoverAndCacheMCP(sctx, m); derr != nil {
			log.Printf("[mcp] periodic refresh of %s failed: %v", m.Name, derr)
		} else {
			refreshed++
		}
		cancel()
	}
	if refreshed > 0 {
		log.Printf("[mcp] periodic refresh verified %d stale server(s)", refreshed)
	}
}

// runMCPCacheRefreshLoop verifies stale enabled MCP caches on a fixed cadence
// until the process context is cancelled.
func (s *Server) runMCPCacheRefreshLoop(ctx context.Context) {
	ticker := time.NewTicker(mcpCacheRefreshInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.refreshStaleMCPs(ctx)
		}
	}
}
