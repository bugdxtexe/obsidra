package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"obsidra/db"
	"obsidra/mcphttp"
	"obsidra/programs"
	"obsidra/requestpolicy"
)

// HackenProof program polling.
//
// HackenProof exposes program data through its MCP server (the row the operator
// adds under System → MCP, named "HackenProof"), while the complete public
// program list comes from the platform's sitemap. The listing therefore needs no
// credentials; the per-program reads (scope, policy, rewards) go through the MCP
// server with the operator's API key, exactly like the mosaic data source:
// direct mcphttp.Client.Call, no agent involvement, no permission prompts.

const (
	hackenProofMCPName    = "HackenProof"
	hackenProofSitemapURL = "https://hackenproof.com/sitemap.xml"
	hackenProofListLimit  = 5000

	hackenProofToolProgramInfo = "get_program_info"
)

// hackenProofUserAgent is the identity used for public HackenProof requests.
// The site is behind Cloudflare, which blackholes the TLS handshake for
// non-browser agents on its public pages, so an identifying bot UA would make
// the platform unreachable; the console's shared browser identity is used
// instead, exactly as the browser MCP does.
const hackenProofUserAgent = requestpolicy.DefaultAssessmentUserAgent

// hackenProofMCP is the slice of mcphttp.Client this source needs, so the reconnect path can
// be driven in a test without a live MCP server.
type hackenProofMCP interface {
	Call(ctx context.Context, tool string, args any) (string, error)
	Close() error
}

// mcphttpAdapter adapts *mcphttp.Client to hackenProofMCP.
type mcphttpAdapter struct{ c *mcphttp.Client }

func (a mcphttpAdapter) Call(ctx context.Context, tool string, args any) (string, error) {
	return a.c.Call(ctx, tool, args)
}

func (a mcphttpAdapter) Close() error { return a.c.Close() }

// hackenProofSource reads HackenProof programs. The public program page is the
// primary source because it also reports whether submissions are still open; the
// MCP tool is the fallback when the page cannot be read.
type hackenProofSource struct {
	// mcp is optional: it is dialled only when a program page cannot be parsed.
	mcpName     string
	mcpURL      string
	mcpHeaders  map[string]string
	mcpInsecure bool
	client      *mcphttp.Client
	http        *http.Client

	// proxy routes public-page requests through the operator proxy, when set.
	proxy *url.URL
	// dialMCP is the dial seam (nil = mcphttp.New over the configured row). A test uses it
	// to hand back two sessions in turn and watch the reconnect.
	dialMCP func(ctx context.Context) (hackenProofMCP, error)
	mu      sync.Mutex
	mcp     hackenProofMCP                    // the live session, nil until first use
	info    map[string]hackenProofProgramInfo // handle -> last MCP read
	pages   map[string]hackenProofPageProgram // handle -> last page read
}

// httpClient returns the client used for public pages, preferring IPv4 the same
// way the HackerOne client does.
func (h *hackenProofSource) httpClient() *http.Client {
	if h.http != nil {
		return h.http
	}
	return &http.Client{Timeout: 45 * time.Second, Transport: programs.PreferIPv4TransportVia(h.proxy)}
}

// hackenProofRewards is the rewards block of get_program_info.
type hackenProofRewards struct {
	CriticalMax float64 `json:"critical_max"`
	CriticalMin float64 `json:"critical_min"`
	HighMax     float64 `json:"high_max"`
	HighMin     float64 `json:"high_min"`
	LowMax      float64 `json:"low_max"`
	LowMin      float64 `json:"low_min"`
	MediumMax   float64 `json:"medium_max"`
	MediumMin   float64 `json:"medium_min"`
}

// hackenProofProgramInfo is the get_program_info tool result.
type hackenProofProgramInfo struct {
	Program      string `json:"program"`
	Title        string `json:"title"`
	ProgramRules string `json:"program_rules"`
	PocRequired  bool   `json:"poc_required"`
	Scopes       []struct {
		Criticality       string `json:"criticality"`
		OutOfScope        bool   `json:"out_of_scope"`
		Target            string `json:"target"`
		TargetDescription string `json:"target_description"`
		Title             string `json:"title"`
	} `json:"scopes"`
	Rewards *hackenProofRewards `json:"rewards"`
}

// findMCPByName returns the MCP server row with the given name, or nil.
func (p *ProgramPoller) findMCPByName(name string) (*db.MCPServer, error) {
	all, err := p.pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return nil, nil
}

// hackenProofSource dials the configured MCP row. The returned boolean reports
// whether the platform is configured at all (row present with a key), so the
// poller can park the platform instead of erroring every tick.
// hackenProofSource builds the source. HackenProof program data is public, so the
// platform polls without any credential; the MCP row, when present, is only a
// fallback for pages that cannot be parsed and is dialled lazily, so a flaky MCP
// endpoint can never stop the platform from polling.
func (p *ProgramPoller) hackenProofSource(ctx context.Context) (programSource, string, bool, error) {
	source := &hackenProofSource{
		info:  map[string]hackenProofProgramInfo{},
		pages: map[string]hackenProofPageProgram{},
		proxy: p.platformProxy(programs.PlatformHackenProof),
	}
	m, err := p.findMCPByName(hackenProofMCPName)
	if err != nil {
		return nil, "", false, fmt.Errorf("reading the %s MCP row: %w", hackenProofMCPName, err)
	}
	if m != nil && m.Enabled && strings.TrimSpace(m.URL) != "" && envHasValue(m.Env) {
		source.mcpName = m.Name
		source.mcpURL = m.URL
		source.mcpHeaders = jsonStrMap(m.Env)
		source.mcpInsecure = m.Insecure
	}
	return source, "public program pages", true, nil
}

// mcpClient returns the fallback MCP client, dialling it on first use.
func (h *hackenProofSource) mcpClient(ctx context.Context) (hackenProofMCP, error) {
	h.mu.Lock()
	client := h.mcp
	h.mu.Unlock()
	if client != nil {
		return client, nil
	}
	dial := h.dialMCP
	if dial == nil {
		if h.mcpURL == "" {
			return nil, fmt.Errorf("hackenproof: no %s MCP server configured", hackenProofMCPName)
		}
		dial = func(ctx context.Context) (hackenProofMCP, error) {
			connected, err := mcphttp.New(ctx, h.mcpName, h.mcpURL, h.mcpHeaders, h.mcpInsecure)
			if err != nil {
				return nil, err
			}
			return mcphttpAdapter{c: connected}, nil
		}
	}
	connected, err := dial(ctx)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if h.mcp == nil {
		h.mcp = connected
		client = connected
	} else {
		client = h.mcp
		_ = connected.Close()
	}
	h.mu.Unlock()
	return client, nil
}

// resetMCP drops the cached session so the next call dials a fresh one.
func (h *hackenProofSource) resetMCP() {
	h.mu.Lock()
	client := h.mcp
	h.mcp = nil
	h.mu.Unlock()
	if client != nil {
		_ = client.Close()
	}
}

// mcpCall invokes one MCP tool and reconnects ONCE when the session was dropped.
//
// An MCP session is stateful: when the server restarts or times its side of the stream out,
// every later call fails on the same dead session. Without the reconnect, one dropped session
// fails every remaining program read in the round (and can be misread as the network block
// that parks the whole platform), so the fix is to drop the client, dial a new session and
// retry the same call exactly once.
func (h *hackenProofSource) mcpCall(ctx context.Context, tool string, args any) (string, error) {
	client, err := h.mcpClient(ctx)
	if err != nil {
		return "", err
	}
	raw, callErr := client.Call(ctx, tool, args)
	if callErr == nil {
		return raw, nil
	}
	if ctx.Err() != nil {
		return "", callErr // the round is over; reconnecting would be wasted work
	}
	log.Printf("[programs] hackenproof: mcp session dropped (%v); reconnecting", callErr)
	h.resetMCP()
	client, derr := h.mcpClient(ctx)
	if derr != nil {
		return "", fmt.Errorf("%w (reconnect failed: %v)", callErr, derr)
	}
	raw, rerr := client.Call(ctx, tool, args)
	if rerr != nil {
		return "", fmt.Errorf("%w (after reconnect: %v)", callErr, rerr)
	}
	return raw, nil
}

// Close releases the MCP session; the poller calls it after the round.
func (h *hackenProofSource) Close() {
	h.resetMCP()
}

var hackenProofSitemapProgram = regexp.MustCompile(`<loc>[^<]*/programs/([a-z0-9-]+)</loc>`)

// ListPrograms enumerates every public program from the sitemap. The snapshot
// carries the handle only; the title, policy and rewards arrive with the
// per-program read (EnrichSnapshot).
func (h *hackenProofSource) ListPrograms(ctx context.Context) ([]programs.Snapshot, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, hackenProofSitemapURL, nil)
	if err != nil {
		return nil, fmt.Errorf("hackenproof: building sitemap request: %w", err)
	}
	req.Header.Set("User-Agent", hackenProofUserAgent)
	req.Header.Set("Accept", "application/xml,text/xml,text/html")
	resp, err := h.httpClient().Do(req)
	if err != nil {
		// The CDN in front of HackenProof intermittently drops a connection.
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, hackenProofSitemapURL, nil)
		if rerr != nil {
			return nil, fmt.Errorf("hackenproof: fetching sitemap: %w", err)
		}
		req.Header.Set("User-Agent", hackenProofUserAgent)
		req.Header.Set("Accept", "application/xml,text/xml,text/html")
		resp, err = h.httpClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("hackenproof: fetching sitemap: %w", err)
		}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("hackenproof: sitemap http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, fmt.Errorf("hackenproof: reading sitemap: %w", err)
	}
	matches := hackenProofSitemapProgram.FindAllSubmatch(body, hackenProofListLimit)
	out := make([]programs.Snapshot, 0, len(matches))
	seen := make(map[string]bool, len(matches))
	for _, m := range matches {
		slug := string(m[1])
		if slug == "" || seen[slug] {
			continue
		}
		seen[slug] = true
		// The sitemap carries only the slug; the per-program read replaces the
		// placeholder name and fills the submission state.
		out = append(out, hackenProofSnapshot(slug))
	}
	return out, nil
}

// FetchScopes reads one program. The public page is preferred: it carries the
// submission state as well as the scope. The MCP tool is used when the page
// cannot be parsed, so a layout change degrades to "state unknown" instead of
// losing the program.
func (h *hackenProofSource) FetchScopes(ctx context.Context, handle string) ([]programs.ScopeItem, error) {
	page, pageErr := h.fetchPagePayload(ctx, handle)
	if pageErr == nil {
		h.mu.Lock()
		h.pages[handle] = *page
		h.mu.Unlock()
		return scopeItemsFromPage(page.Scopes), nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	raw, err := h.mcpCall(ctx, hackenProofToolProgramInfo, map[string]string{"program": handle})
	if err != nil {
		return nil, fmt.Errorf("hackenproof: %s: %w", handle, err)
	}
	// The tool returns its payload as a JSON document inside the text content.
	var envelope struct {
		Result json.RawMessage `json:"result"`
	}
	var info hackenProofProgramInfo
	payload := strings.TrimSpace(raw)
	if err := json.Unmarshal([]byte(payload), &info); err != nil {
		// Some MCP builds nest the document under structuredContent-shaped keys;
		// tolerate both by re-trying the envelope form.
		if json.Unmarshal([]byte(payload), &envelope) == nil && len(envelope.Result) > 0 {
			if jerr := json.Unmarshal(envelope.Result, &info); jerr != nil {
				return nil, fmt.Errorf("hackenproof: decoding program info: %w", jerr)
			}
		} else {
			return nil, fmt.Errorf("hackenproof: decoding program info: %w", err)
		}
	}

	h.mu.Lock()
	h.info[handle] = info
	h.mu.Unlock()

	out := make([]programs.ScopeItem, 0, len(info.Scopes))
	for _, scope := range info.Scopes {
		if scope.OutOfScope || strings.TrimSpace(scope.Target) == "" {
			continue
		}
		out = append(out, programs.ScopeItem{
			AssetType:             firstNonEmpty(scope.Title, "other"),
			Identifier:            strings.TrimSpace(scope.Target),
			EligibleForBounty:     true,
			EligibleForSubmission: true,
			MaxSeverity:           strings.ToLower(strings.TrimSpace(scope.Criticality)),
			Instruction:           strings.TrimSpace(scope.TargetDescription),
		})
	}
	return out, nil
}

// EnrichSnapshot fills the fields the sitemap listing cannot know: title, policy,
// rewards and the submission state, from the page or MCP read FetchScopes just
// performed.
func (h *hackenProofSource) EnrichSnapshot(snap *programs.Snapshot) error {
	h.mu.Lock()
	page, hasPage := h.pages[snap.Handle]
	info, ok := h.info[snap.Handle]
	h.mu.Unlock()

	if hasPage {
		if page.Title != "" {
			snap.Name = page.Title
		}
		if rules := strings.TrimSpace(page.ProgramRules); rules != "" {
			snap.Policy = rules
		}
		if table := hackenProofBountyTable(page.Rewards); len(table.Rows) > 0 {
			snap.BountyTable = table
			snap.OffersBounties = true
		}
		if started := hackenProofParseDate(page.StartDate); started != nil {
			snap.StartedAcceptingAt = started
		}
		if state := hackenProofSubmissionState(page.Status, page.Activity, hackenProofParseDate(page.EndDate)); state != "" {
			snap.SubmissionState = state
		}
		if status := strings.ToLower(strings.TrimSpace(page.Status)); status != "" {
			snap.State = status
		} else if activity := strings.ToLower(strings.TrimSpace(page.Activity)); activity != "" {
			snap.State = activity
		}
	}

	if !ok {
		return nil
	}
	if title := strings.TrimSpace(info.Title); title != "" {
		snap.Name = title
	}
	if policy := strings.TrimSpace(info.ProgramRules); policy != "" {
		snap.Policy = policy
	}
	if table := hackenProofBountyTable(info.Rewards); len(table.Rows) > 0 {
		snap.BountyTable = table
		snap.OffersBounties = true
	}
	return nil
}

// FetchProgramStats maps the program's rewards into the bounty table. HackenProof's
// public report statistics live behind company-scoped tools this account has no
// company for, so ProgramStats stays nil and the UI shows the honest empty state.
func (h *hackenProofSource) FetchProgramStats(ctx context.Context, handle string) (*programs.ProgramStats, programs.BountyTable, error) {
	h.mu.Lock()
	info, ok := h.info[handle]
	h.mu.Unlock()
	if !ok {
		return nil, programs.BountyTable{}, nil
	}
	return nil, hackenProofBountyTable(info.Rewards), nil
}

// hackenProofBountyTable maps the rewards block to severity rows. HackenProof
// lists a floor and a ceiling per severity; equal bounds collapse to one amount.
func hackenProofBountyTable(rewards *hackenProofRewards) programs.BountyTable {
	var table programs.BountyTable
	if rewards == nil {
		return table
	}
	for _, sev := range []struct {
		name     string
		min, max float64
	}{
		{"critical", rewards.CriticalMin, rewards.CriticalMax},
		{"high", rewards.HighMin, rewards.HighMax},
		{"medium", rewards.MediumMin, rewards.MediumMax},
		{"low", rewards.LowMin, rewards.LowMax},
	} {
		if sev.min <= 0 && sev.max <= 0 {
			continue
		}
		if sev.min > 0 && sev.max > 0 && sev.min != sev.max {
			table.UseRange = true
			table.Rows = append(table.Rows, programs.BountyRow{Severity: sev.name, Range: true, Min: sev.min, Max: sev.max})
			continue
		}
		amount := sev.max
		if amount <= 0 {
			amount = sev.min
		}
		table.Rows = append(table.Rows, programs.BountyRow{Severity: sev.name, Amount: amount})
	}
	return table
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
