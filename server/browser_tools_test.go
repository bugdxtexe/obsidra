package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	neturl "net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/browser"
	pgdb "obsidra/db"
	"obsidra/intercept"
	"obsidra/mcphttp"
	"obsidra/traffic"
)

// The integration contract under test (Phase 3 Task 7): the built-in
// browser_session host tool owns the whole browser workflow of the current
// RunInfo task — lease acquisition and derivation, gate-checked navigation
// whose cross-host redirects are provably not followed at the request path,
// the non-blocking approval protocol with one-use invocation tokens verified
// and consumed at call time, evidence capture with provenance, and resumption
// from checkpoints after the engine dies — while keeping secrets and raw page
// content out of every public result.

// Secret canaries. The bearer values never appear in any tool output, lease
// row, manifest, artifact name or error; the download payload and HAR bodies
// live only under the protected roots and in the traffic store.
const (
	browserE2EDownloadCanary = "AKIA" + "E2EDOWNLOAD" + "CANARY" + "4271"
	browserE2EHARCanary      = "ghp_" + "e2eHarBodyCanary" + "889900"
)

// browserSessionOut mirrors the tool's public contract from the caller's
// side, independently of the implementation's own types.
type browserSessionOut struct {
	Action        string `json:"action"`
	Status        string `json:"status"`
	Outcome       string `json:"outcome,omitempty"`
	Host          string `json:"host,omitempty"`
	From          string `json:"from,omitempty"`
	Reason        string `json:"reason,omitempty"`
	Note          string `json:"note,omitempty"`
	Error         string `json:"error,omitempty"`
	LeaseID       int64  `json:"lease_id,omitempty"`
	Engine        string `json:"engine,omitempty"`
	TaskID        int64  `json:"task_id,omitempty"`
	URL           string `json:"url,omitempty"`
	FinalURL      string `json:"final_url,omitempty"`
	StatusCode    int    `json:"status_code,omitempty"`
	ContentType   string `json:"content_type,omitempty"`
	Hops          int    `json:"hops,omitempty"`
	CheckpointSeq int    `json:"checkpoint_seq,omitempty"`
	ResumedFrom   int    `json:"resumed_from"`
	OperationID   string `json:"operation_id,omitempty"`
	PendingAction string `json:"pending_action,omitempty"`
	Token         string `json:"token,omitempty"`
	ExpiresIn     int    `json:"expires_in,omitempty"`
	AnchorStatus  string `json:"anchor_status,omitempty"`
	Exchanges     int    `json:"exchanges,omitempty"`
	Stored        int64  `json:"stored,omitempty"`
}

type browserSessionIdentityOut struct {
	Consistent bool     `json:"consistent"`
	Degraded   bool     `json:"degraded"`
	Warnings   []string `json:"warnings"`
	UserAgent  string   `json:"user_agent"`
	Webdriver  bool     `json:"webdriver"`
}

type browserSessionArtifactOut struct {
	SHA256 string `json:"sha256"`
	MIME   string `json:"mime"`
	Path   string `json:"path"`
	Bytes  int64  `json:"bytes,omitempty"`
	Width  int64  `json:"width,omitempty"`
	Height int64  `json:"height,omitempty"`
}

type browserSessionCapabilitiesOut struct {
	StorageState bool `json:"storage_state"`
}

type browserSessionLeaseOut struct {
	Status            string `json:"status"`
	AwaitingOperation string `json:"awaiting_operation"`
	Engine            string `json:"engine"`
}

type browserSessionSessionOut struct {
	Live             bool   `json:"live"`
	PID              int    `json:"pid"`
	ResumedFrom      int    `json:"resumed_from"`
	LatestCheckpoint int    `json:"latest_checkpoint"`
	Note             string `json:"note,omitempty"`
}

type browserSessionEvidenceOut struct {
	Artifacts        int    `json:"artifacts"`
	LastAnchorStatus string `json:"last_anchor_status"`
}

// browserSessionFullOut is the union every action's output decodes into.
type browserSessionFullOut struct {
	browserSessionOut
	Identity     *browserSessionIdentityOut     `json:"identity,omitempty"`
	Capabilities *browserSessionCapabilitiesOut `json:"capabilities,omitempty"`
	Artifact     *browserSessionArtifactOut     `json:"artifact,omitempty"`
	Download     *browserSessionArtifactOut     `json:"download,omitempty"`
	Fill         *struct {
		Applied int `json:"applied"`
	} `json:"fill,omitempty"`
	Lease    *browserSessionLeaseOut    `json:"lease,omitempty"`
	Session  *browserSessionSessionOut  `json:"session,omitempty"`
	Evidence *browserSessionEvidenceOut `json:"evidence,omitempty"`
}

func callBrowserSession(t *testing.T, tool actool.CoreTool, ctx context.Context, input string) (browserSessionFullOut, string, bool) {
	t.Helper()
	result, err := tool.Call(ctx, json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("browser_session call failed: %v", err)
	}
	text := result.Flatten()
	var out browserSessionFullOut
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("browser_session output is not public JSON metadata: %v: %s", err, text)
	}
	return out, text, result.IsError
}

// skipBrowserSessionDB skips a test when no PostgreSQL is configured; the
// browser_session integration surface needs the real stores.
func skipBrowserSessionDB(t *testing.T) {
	t.Helper()
	dsn, _, err := pgdb.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	if _, err := pgdb.Open(dsn); err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
}

// --- the launchable fake engine --------------------------------------------
//
// e2eEngine is a real-subprocess fake backend (the Task 3 pattern): its
// launch plan runs a real /bin/sh sleeper carrying the session bearers in
// its environment exactly like a real engine, and its session issues REAL
// HTTP through the in-process capture proxy, loading every <script src> it
// sees as a subresource. It speaks enough of the Task 2 session contract
// for navigation, identity, screenshots, storage state and form fills.

const e2eEngineUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type e2eEngine struct {
	name  string
	proxy *neturl.URL
	// webdriverEngine makes every session report a detectable automation
	// flag, for the honest-degradation test.
	webdriverEngine bool
	// Optional gates used by cleanup race tests to hold engine.Start.
	startBlocked chan struct{}
	startRelease chan struct{}

	mu       sync.Mutex
	configs  []browser.SessionConfig
	sessions []*e2eEngineSession
	starts   int
}

type failingLaunchEngine struct {
	name string
}

func (e *failingLaunchEngine) Name() string { return e.name }

func (e *failingLaunchEngine) LaunchPlan(browser.SessionConfig) browser.LaunchSpec {
	return browser.LaunchSpec{Command: "/nonexistent/obsidra-failing-browser-engine"}
}

func (e *failingLaunchEngine) Start(context.Context, browser.SessionConfig) (browser.Session, error) {
	return nil, errors.New("failing launch engine must not start")
}

func (e *e2eEngine) Name() string { return e.name }

func (e *e2eEngine) LaunchPlan(cfg browser.SessionConfig) browser.LaunchSpec {
	return browser.LaunchSpec{
		Command: "/bin/sh",
		Args:    []string{"-c", "sleep 300"},
		Env:     []string{"E2E_ENGINE_CDP_TOKEN=" + cfg.BearerCDP, "E2E_ENGINE_MCP_TOKEN=" + cfg.BearerMCP},
	}
}

func (e *e2eEngine) Start(ctx context.Context, cfg browser.SessionConfig) (browser.Session, error) {
	if e.startBlocked != nil {
		e.startBlocked <- struct{}{}
	}
	if e.startRelease != nil {
		<-e.startRelease
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.starts++
	e.configs = append(e.configs, cfg)
	session := &e2eEngineSession{
		engine:    e,
		lease:     cfg.Lease,
		webdriver: e.webdriverEngine,
		proxy:     e.proxy,
		storage:   []byte(`{"cookies":[{"name":"e2e_state","value":"v1","domain":"fixture.localhost","path":"/"}],"origins":[]}`),
	}
	if jar, err := cookiejar.New(nil); err == nil {
		session.jar = jar
	}
	e.sessions = append(e.sessions, session)
	return session, nil
}

func (e *e2eEngine) lastSession() *e2eEngineSession {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sessions) == 0 {
		return nil
	}
	return e.sessions[len(e.sessions)-1]
}

var e2eScriptSrcRE = regexp.MustCompile(`<script[^>]+src="([^"]+)"`)

type e2eEngineSession struct {
	engine    *e2eEngine
	lease     pgdb.BrowserLease
	proxy     *neturl.URL
	webdriver bool

	clientsMu sync.Mutex
	clients   map[string]*http.Client

	mu      sync.Mutex
	fetched []string
	filled  map[string]string
	imports [][]byte
	closed  bool
	storage []byte
	// currentURL is the page URL after the last top-level navigation, which
	// the engine reports for location.href like a real browser page.
	currentURL string
	// jar carries browser cookies across top-level navigations and
	// subresource requests, so an authenticated URL behaves differently from
	// the server's cookie-less preflight client.
	jar *cookiejar.Jar
}

func (s *e2eEngineSession) Capabilities() browser.Capabilities {
	return browser.Capabilities{StorageState: true}
}

func (s *e2eEngineSession) ConfiguredUA() string { return e2eEngineUserAgent }

// Navigate loads the page through the capture proxy and, for HTML pages,
// fetches every declared <script src> as a subresource the same way a real
// engine does.
func (s *e2eEngineSession) Navigate(ctx context.Context, target string) error {
	body, contentType, status, finalURL, err := s.fetch(target)
	if err != nil {
		return err
	}
	if status < 200 || status >= 400 {
		return fmt.Errorf("e2e engine: page load returned status %d", status)
	}
	s.mu.Lock()
	s.currentURL = finalURL
	s.mu.Unlock()
	if strings.HasPrefix(contentType, "text/html") {
		current, err := neturl.Parse(target)
		if err != nil {
			return err
		}
		for _, match := range e2eScriptSrcRE.FindAllSubmatch(body, -1) {
			ref, err := neturl.Parse(string(match[1]))
			if err != nil {
				continue
			}
			if _, _, _, _, err := s.fetch(current.ResolveReference(ref).String()); err != nil {
				return err
			}
		}
	}
	return nil
}

// clientFor returns one HTTP client per origin, pooled the way a real
// engine pools: a connection is never shared across origins (Go's default
// proxied pool would reuse one proxy socket for every host, which the
// capture proxy's per-connection upstream binding does not follow).
func (s *e2eEngineSession) clientFor(target string) *http.Client {
	parsed, err := neturl.Parse(target)
	if err != nil {
		return &http.Client{Timeout: 20 * time.Second}
	}
	s.clientsMu.Lock()
	defer s.clientsMu.Unlock()
	if s.clients == nil {
		s.clients = map[string]*http.Client{}
	}
	if client, ok := s.clients[parsed.Host]; ok {
		return client
	}
	client := &http.Client{
		Timeout: 20 * time.Second,
		// No keep-alives: a cross-host redirect must open a fresh proxy
		// connection bound to the new target origin (the capture proxy binds
		// one upstream per connection).
		Transport: &http.Transport{Proxy: http.ProxyURL(s.proxy), DisableKeepAlives: true},
		Jar:       s.jar,
	}
	s.clients[parsed.Host] = client
	return client
}

func (s *e2eEngineSession) fetch(target string) (body []byte, contentType string, status int, finalURL string, err error) {
	resp, err := s.clientFor(target).Get(target)
	if err != nil {
		return nil, "", 0, "", err
	}
	defer resp.Body.Close()
	body, err = io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, "", 0, "", err
	}
	s.mu.Lock()
	s.fetched = append(s.fetched, target)
	s.mu.Unlock()
	return body, resp.Header.Get("Content-Type"), resp.StatusCode, resp.Request.URL.String(), nil
}

func (s *e2eEngineSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	switch {
	case strings.TrimSpace(expr) == "location.href":
		s.mu.Lock()
		current := s.currentURL
		s.mu.Unlock()
		return json.Marshal(current)
	case strings.Contains(expr, "navigator.userAgent"):
		identity := map[string]any{
			"userAgent":     e2eEngineUserAgent,
			"webdriver":     s.webdriver,
			"platform":      "MacIntel",
			"brands":        []map[string]string{{"brand": "Chromium", "version": "131"}, {"brand": "Google Chrome", "version": "131"}},
			"hintsPlatform": "macOS",
			"hintsMobile":   false,
		}
		return json.Marshal(identity)
	case strings.Contains(expr, "const approvedFill="):
		var payload struct {
			Fields map[string]string `json:"fields"`
		}
		// Scan the balanced JSON object that follows the marker.
		idx := strings.Index(expr, "const approvedFill=") + len("const approvedFill=")
		if idx >= len(expr) || expr[idx] != '{' {
			return nil, errors.New("e2e engine: malformed fill expression")
		}
		depth, end := 0, -1
		for i := idx; i < len(expr); i++ {
			switch expr[i] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = i + 1
				}
			}
			if end > 0 {
				break
			}
		}
		if end < 0 {
			return nil, errors.New("e2e engine: malformed fill expression")
		}
		if err := json.Unmarshal([]byte(expr[idx:end]), &payload); err != nil {
			return nil, err
		}
		s.mu.Lock()
		if s.filled == nil {
			s.filled = map[string]string{}
		}
		for selector, value := range payload.Fields {
			s.filled[selector] = value
		}
		applied := len(payload.Fields)
		s.mu.Unlock()
		return json.RawMessage(strconv.Itoa(applied)), nil
	default:
		return json.RawMessage("null"), nil
	}
}

func (s *e2eEngineSession) filledFields() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]string{}
	for k, v := range s.filled {
		out[k] = v
	}
	return out
}

func (s *e2eEngineSession) importedStates() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, 0, len(s.imports))
	for _, raw := range s.imports {
		out = append(out, string(raw))
	}
	return out
}

func (s *e2eEngineSession) setCookie(rawURL, name, value string) error {
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		return err
	}
	if s.jar == nil {
		return errors.New("e2e engine: cookie jar unavailable")
	}
	s.jar.SetCookies(parsed, []*http.Cookie{{Name: name, Value: value, Path: "/"}})
	return nil
}

func (s *e2eEngineSession) Screenshot(ctx context.Context, opts browser.ScreenshotOptions) (browser.Artifact, error) {
	data := e2eTestPNG()
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	dir := filepath.Join(s.lease.ArtifactRoot, "evidence")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return browser.Artifact{}, err
	}
	path := filepath.Join(dir, fmt.Sprintf("screenshot-e2e-%s.png", sha[:12]))
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return browser.Artifact{}, err
	}
	width, height, err := e2ePNGDimensions(data)
	if err != nil {
		return browser.Artifact{}, err
	}
	return browser.Artifact{
		SHA256: sha, MIME: "image/png", Path: path,
		Width: width, Height: height,
		LeaseID: s.lease.ID, TaskID: s.lease.TaskID, IntentID: s.lease.IntentID,
		Source:    map[string]any{"backend": s.engine.name, "kind": "screenshot", "mime": "image/png", "engine": s.lease.Engine},
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (s *e2eEngineSession) StorageState(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var parsed map[string]any
	if err := json.Unmarshal(s.storage, &parsed); err != nil {
		return append([]byte(nil), s.storage...), nil
	}
	cookies, _ := parsed["cookies"].([]any)
	// A real browser's storage state exports the live cookie jar, not only
	// cookies present at session creation.
	if s.jar != nil {
		for _, host := range []string{"fixture.localhost", "offscope.localhost", "cdn.localhost"} {
			for _, c := range s.jar.Cookies(&neturl.URL{Scheme: "http", Host: host, Path: "/"}) {
				cookies = append(cookies, map[string]any{
					"name": c.Name, "value": c.Value, "domain": host, "path": "/",
				})
			}
		}
	}
	parsed["cookies"] = cookies
	out, err := json.Marshal(parsed)
	if err != nil {
		return append([]byte(nil), s.storage...), nil
	}
	return out, nil
}

func (s *e2eEngineSession) SetStorageState(ctx context.Context, state []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.imports = append(s.imports, append([]byte(nil), state...))
	return nil
}

func (s *e2eEngineSession) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// e2eTestPNG renders a small deterministic PNG with known dimensions.
func e2eTestPNG() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 24, 12))
	for y := 0; y < 12; y++ {
		for x := 0; x < 24; x++ {
			img.Set(x, y, color.RGBA{R: 0x1E, G: 0x7E, B: 0xD0, A: 0xFF})
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(fmt.Sprintf("encode test png: %v", err))
	}
	return buf.Bytes()
}

// e2ePNGDimensions reads the IHDR width/height of a PNG.
func e2ePNGDimensions(data []byte) (int64, int64, error) {
	if len(data) < 24 || string(data[12:16]) != "IHDR" {
		return 0, 0, errors.New("e2e engine: not a png with an IHDR header")
	}
	width := int64(uint32(data[16])<<24 | uint32(data[17])<<16 | uint32(data[18])<<8 | uint32(data[19]))
	height := int64(uint32(data[20])<<24 | uint32(data[21])<<16 | uint32(data[22])<<8 | uint32(data[23]))
	return width, height, nil
}

// --- the end-to-end fixture -------------------------------------------------

type browserE2EFixture struct {
	manager  *Manager
	server   *Server
	taskID   int64
	expID    int64
	intentID int64
	taskRef  string

	engine       *e2eEngine
	fixture      *httptest.Server
	offscope     *httptest.Server
	cdn          *httptest.Server
	offscopeHits int64

	outputs []string
}

func newBrowserE2EFixture(t *testing.T) *browserE2EFixture {
	t.Helper()
	// The fixture serves from loopback, which the preflight reach guard refuses in
	// production; the guard has its own test.
	allowLoopbackPreflight(t)
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("browser e2e manager unavailable (%v) — skipping", err)
	}
	server := &Server{m: manager}

	// The in-process capture proxy: reserve a port, open the store, run it.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = manager.Close()
		t.Fatal(err)
	}
	proxyAddr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		_ = manager.Close()
		t.Fatal(err)
	}
	tr, err := traffic.Open(filepath.Join(manager.dir, "traffic"), proxyAddr)
	if err != nil {
		_ = manager.Close()
		t.Fatalf("open traffic recording store: %v", err)
	}
	manager.traffic = tr
	go func() { _ = tr.Start() }()

	task, err := manager.CreateTask("browser session e2e", "end-to-end browser evidence chain", nil, 0, 0)
	if err != nil {
		_ = manager.Close()
		t.Fatalf("create browser e2e task: %v", err)
	}
	taskID := mustTaskID(t, task.ID)
	intentID, err := manager.PG().Exploration(task.ExpID).AddIntent(map[string]any{"summary": "browser e2e owner intent"}, 5, nil, "planner")
	if err != nil {
		_ = manager.Close()
		t.Fatalf("create browser e2e intent: %v", err)
	}

	// The task's allow rule whitelists exactly the fixture host, so every
	// other host is out of scope for agent-initiated navigation. The three
	// fixtures live on distinct *.localhost hostnames, which the system
	// resolver maps onto loopback.
	if _, err := manager.Assets().CreateTaskInterceptRule(taskID, "allow", "exact_domain", "fixture.localhost", "browser e2e fixture site", true); err != nil {
		_ = manager.Close()
		t.Fatalf("create task allow rule: %v", err)
	}
	// The set-once flow-host declaration: redirects to the CDN host are
	// followed and observed, never promoted into scope.
	if err := manager.PG().SetSetting("browser_flow_hosts", "cdn.localhost"); err != nil {
		_ = manager.Close()
		t.Fatalf("declare flow hosts: %v", err)
	}

	f := &browserE2EFixture{
		manager: manager, server: server,
		taskID: taskID, expID: task.ExpID, intentID: intentID, taskRef: task.ID,
	}
	f.offscope = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&f.offscopeHits, 1)
		_, _ = w.Write([]byte("off-scope lure reached"))
	}))
	f.fixture = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w,
				`<html><body><form action="/login" method="post"><input name="user"><input type="password" name="pass"></form>`+
					`<a href="%s/lure">external link</a>`+
					`<script src="/app.js"></script><script src="http://%s/cdn/widget.js"></script></body></html>`,
				f.offscopeURL(), f.cdnHostPort())
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = w.Write([]byte("var e2eApp = { api: '/api/session-token', issue: function(){ fetch('/api/session-token'); } };\n"))
		case "/redirect-off":
			http.Redirect(w, r, f.offscopeURL()+"/lure", http.StatusFound)
		case "/redirect-flow":
			http.Redirect(w, r, "http://"+f.cdnHostPort()+"/flow-target", http.StatusFound)
		case "/redirect-in":
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/auth-area":
			if c, err := r.Cookie("e2e_auth"); err == nil && c.Value == "1" {
				w.Header().Set("Content-Type", "text/html")
				_, _ = w.Write([]byte(`<html><body><h1>authenticated area</h1></body></html>`))
				return
			}
			http.Redirect(w, r, "/login", http.StatusFound)
		case "/auth-redirect-off":
			if c, err := r.Cookie("e2e_auth"); err == nil && c.Value == "1" {
				http.Redirect(w, r, f.offscopeURL()+"/lure", http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body>anonymous login page</body></html>`))
		case "/download":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Disposition", `attachment; filename="payload.bin"`)
			_, _ = w.Write([]byte("BINARY-PAYLOAD " + browserE2EDownloadCanary))
		default:
			http.NotFound(w, r)
		}
	}))
	f.cdn = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte("/* cdn widget */ var cdn = true;\n"))
	}))

	proxyURL, err := neturl.Parse("http://" + proxyAddr)
	if err != nil {
		_ = manager.Close()
		t.Fatal(err)
	}
	f.engine = &e2eEngine{name: "e2e-engine", proxy: proxyURL}

	// The production wiring: the browser policy surfaces (approval flow over
	// the real intercept queue, the nested-MCP filter) plus the engine
	// registered on the session stack through the same surface a deployment
	// uses. Process-global hooks are restored on cleanup, the js fixture
	// pattern; closing the manager shuts the engines down.
	oldAuthorize := agent.CurrentAuthorizeBrowserAction()
	oldFilter := mcphttp.CurrentSensitiveCallFilter()
	wireBrowserPolicy(manager)
	if err := manager.registerBrowserEngine(f.engine); err != nil {
		_ = manager.Close()
		t.Fatalf("register the e2e engine: %v", err)
	}
	oldResolve := agent.CurrentToolResolve()
	wireTools(manager.PG(), nil)
	server.seedBrowserTools()
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		agent.SetAuthorizeBrowserAction(oldAuthorize)
		mcphttp.SetSensitiveCallFilter(oldFilter)
		// Restore the global flow-host setting the fixture declares: leaking
		// it would permanently widen redirect-following for every later task
		// on a shared database.
		_, _ = manager.PG().Exec(`DELETE FROM settings WHERE key='browser_flow_hosts'`)
		_, _ = manager.PG().Exec(`DELETE FROM tools WHERE key=$1`, browserSessionToolName)
		_, _ = manager.PG().Exec(`DELETE FROM task_intercept_rules WHERE task_id=$1`, taskID)
		_ = manager.PG().DeleteTask(taskID)
		_ = manager.Close()
	})
	return f
}

func (f *browserE2EFixture) fixtureURL(path string) string {
	return "http://" + f.fixtureHostPort() + path
}
func (f *browserE2EFixture) offscopeURL() string { return "http://" + f.offscopeHostPort() }
func (f *browserE2EFixture) fixtureHostPort() string {
	return "fixture.localhost" + portOf(f.fixture.URL)
}
func (f *browserE2EFixture) offscopeHostPort() string {
	return "offscope.localhost" + portOf(f.offscope.URL)
}
func (f *browserE2EFixture) cdnHostPort() string { return "cdn.localhost" + portOf(f.cdn.URL) }

func portOf(rawURL string) string {
	parsed, err := neturl.Parse(rawURL)
	if err != nil {
		return ""
	}
	return ":" + parsed.Port()
}

func (f *browserE2EFixture) taskContext() context.Context {
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{
		TaskID: f.taskID, ExplorationID: f.expID, IntentID: f.intentID,
	})
	return intercept.WithTaskContext(ctx, f.taskRef, "worker", nil)
}

func (f *browserE2EFixture) tool(t *testing.T) actool.CoreTool {
	t.Helper()
	tool := coreToolNamed(f.server.browserTools(), browserSessionToolName)
	if tool == nil {
		t.Fatalf("browser_session is absent from the production host-tool set")
	}
	return tool
}

func (f *browserE2EFixture) call(t *testing.T, input string) (browserSessionFullOut, string, bool) {
	t.Helper()
	out, text, isErr := callBrowserSession(t, f.tool(t), f.taskContext(), input)
	f.outputs = append(f.outputs, text)
	return out, text, isErr
}

func (f *browserE2EFixture) trafficExchangeCount(t *testing.T, urlSubstring string) int {
	t.Helper()
	var count int
	if err := f.manager.Traffic().DB().QueryRow(
		`SELECT count(*) FROM exchanges WHERE url LIKE '%' || ? || '%'`, urlSubstring).Scan(&count); err != nil {
		t.Fatalf("count traffic exchanges for %q: %v", urlSubstring, err)
	}
	return count
}

// trafficCapturedOffscopeLocation reports whether a captured response head
// carries the off-scope redirect Location.
func (f *browserE2EFixture) trafficCapturedOffscopeLocation(t *testing.T) bool {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var count int
		if err := f.manager.Traffic().DB().QueryRow(
			`SELECT count(*) FROM exchange_bodies WHERE resp_head LIKE '%' || ? || '%'`,
			"Location: http://"+f.offscopeHostPort()).Scan(&count); err != nil {
			t.Fatalf("search captured response heads: %v", err)
		}
		if count > 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func (f *browserE2EFixture) latestPendingID(t *testing.T, toolName string) int64 {
	t.Helper()
	var id int64
	if err := f.manager.PG().QueryRow(
		`SELECT id FROM intercept_pending WHERE tool_name=$1 AND status='pending' ORDER BY id DESC LIMIT 1`, toolName).Scan(&id); err != nil {
		t.Fatalf("no pending approval row for %s: %v", toolName, err)
	}
	t.Cleanup(func() { _, _ = f.manager.PG().Exec(`DELETE FROM intercept_pending WHERE id=$1`, id) })
	return id
}

func (f *browserE2EFixture) leaseRow(t *testing.T, leaseID int64) (status, awaiting, endpoint string) {
	t.Helper()
	if err := f.manager.PG().QueryRow(
		`SELECT status, awaiting_operation, endpoint::text FROM browser_leases WHERE id=$1`, leaseID).Scan(&status, &awaiting, &endpoint); err != nil {
		t.Fatal(err)
	}
	return status, awaiting, endpoint
}

// sweepCanaries asserts the session bearers and the content canaries are
// absent from every public surface: tool outputs, lease rows, the evidence
// manifest, activity rows and artifact file names.
func (f *browserE2EFixture) sweepCanaries(t *testing.T, bearers ...string) {
	t.Helper()
	leaseDump := func() string {
		var all strings.Builder
		rows, err := f.manager.PG().Query(`SELECT id::text||' '||status||' '||awaiting_operation||' '||artifact_root||' '||endpoint::text||' '||last_detail FROM browser_leases WHERE task_id=$1`, f.taskID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var line string
				_ = rows.Scan(&line)
				all.WriteString(line + "\n")
			}
		}
		return all.String()
	}
	activityDump := func() string {
		var all strings.Builder
		rows, err := f.manager.PG().Query(`SELECT summary||' '||coalesce(detail,'')||' '||coalesce(metadata::text,'') FROM activity WHERE exploration_id=$1`, f.expID)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var line string
				_ = rows.Scan(&line)
				all.WriteString(line + "\n")
			}
		}
		return all.String()
	}
	var names []string
	root := filepath.Join(f.manager.dir, "data", "protected", "tasks", strconv.FormatInt(f.taskID, 10), "browser")
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() && filepath.Base(path) != "supervisor.json" {
			names = append(names, filepath.Base(path))
		}
		return nil
	})
	surfaces := map[string]string{
		"tool outputs":   strings.Join(f.outputs, "\n---\n"),
		"lease rows":     leaseDump(),
		"evidence file":  f.readEvidenceFile(t, "manifest.json"),
		"activity rows":  activityDump(),
		"artifact names": strings.Join(names, "\n"),
	}
	for _, bearer := range bearers {
		if strings.TrimSpace(bearer) == "" {
			continue
		}
		for surface, content := range surfaces {
			if strings.Contains(content, bearer) {
				t.Errorf("session bearer leaked into %s", surface)
			}
		}
	}
	for _, canary := range []string{browserE2EDownloadCanary, browserE2EHARCanary} {
		for _, surface := range []string{surfaces["tool outputs"], surfaces["evidence file"], surfaces["activity rows"], surfaces["artifact names"]} {
			if strings.Contains(surface, canary) {
				t.Errorf("content canary leaked into a public surface")
			}
		}
	}
}

func (f *browserE2EFixture) readEvidenceFile(t *testing.T, name string) string {
	t.Helper()
	paths, _ := filepath.Glob(filepath.Join(f.manager.dir, "data", "protected", "tasks",
		strconv.FormatInt(f.taskID, 10), "browser", "*", "evidence", name))
	if len(paths) == 0 {
		return ""
	}
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// --- Test 1: the tool contract pieces that need no database -----------------

func TestBrowserSessionInputValidationWithoutTaskContext(t *testing.T) {
	server := &Server{}
	tool := coreToolNamed(server.browserTools(), browserSessionToolName)
	if tool == nil {
		t.Fatal("browser_session is absent from the host-tool set")
	}
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{"invalid action", `{"action":"detonate"}`, "browser_session action must be one of"},
		{"missing action", `{"url":"http://example.test/"}`, "browser_session action must be one of"},
		{"malformed json", `{`, "invalid browser_session input"},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			out, text, isErr := callBrowserSession(t, tool, context.Background(), testCase.input)
			if !isErr {
				t.Fatalf("expected an error result, got %s", text)
			}
			if !strings.Contains(out.Error, testCase.want) {
				t.Fatalf("error = %q, want it to contain %q", out.Error, testCase.want)
			}
		})
	}
	out, text, isErr := callBrowserSession(t, tool, context.Background(), `{"action":"open"}`)
	if !isErr || !strings.Contains(out.Error, "requires a task context") {
		t.Fatalf("open without a task context = (%v, %q)", isErr, text)
	}
}

func TestBrowserSessionOpenFailureMarksLeaseFailedClassification(t *testing.T) {
	for _, err := range []error{
		fmt.Errorf("%w: missing image", browser.ErrSupervisorLaunchFailed),
		fmt.Errorf("%w: unknown engine", browser.ErrSupervisorUnknownEngine),
		fmt.Errorf("%w: not launchable", browser.ErrSupervisorNotLaunchable),
		fmt.Errorf("%w: invalid custody", browser.ErrSidecarInvalid),
	} {
		if !browserSessionOpenFailureMarksLeaseFailed(err) {
			t.Fatalf("error %v should mark the lease failed", err)
		}
	}
	for _, err := range []error{
		fmt.Errorf("%w: another open", browser.ErrManagerOpenInProgress),
		context.Canceled,
		browser.ErrSupervisorShutdown,
		browser.ErrSupervisorLeaseHeld,
	} {
		if browserSessionOpenFailureMarksLeaseFailed(err) {
			t.Fatalf("error %v must not mark the lease failed", err)
		}
	}
}

func TestIntegrationBrowserSessionLaunchFailureFailsLease(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	if err := fixture.manager.registerBrowserEngine(&failingLaunchEngine{name: "failing-engine"}); err != nil {
		t.Fatalf("register failing engine: %v", err)
	}

	out, text, isErr := fixture.call(t, `{"action":"open","engine":"failing-engine"}`)
	if !isErr {
		t.Fatalf("open with failing engine unexpectedly succeeded: %s", text)
	}
	if out.Error == "" || !strings.Contains(out.Error, "marked failed") {
		t.Fatalf("open error did not explain the failed lease: %s", text)
	}
	var status, detail string
	if err := fixture.manager.PG().QueryRow(
		`SELECT status,last_detail FROM browser_leases WHERE task_id=$1 AND engine=$2 ORDER BY id DESC LIMIT 1`,
		fixture.taskID, "failing-engine").Scan(&status, &detail); err != nil {
		t.Fatalf("read failed lease: %v", err)
	}
	if status != pgdb.BrowserLeaseStatusFailed || !strings.Contains(detail, "marked failed") {
		t.Fatalf("lease after launch failure = %q / %q, want failed / marked failed", status, detail)
	}

	_, text, isErr = fixture.call(t, `{"action":"open","engine":"failing-engine"}`)
	if !isErr {
		t.Fatalf("second open with failing engine unexpectedly succeeded: %s", text)
	}
	var count, nonTerminal int
	if err := fixture.manager.PG().QueryRow(
		`SELECT count(*), count(*) FILTER (WHERE status NOT IN ('expired','released','failed'))
		 FROM browser_leases WHERE task_id=$1 AND engine=$2`,
		fixture.taskID, "failing-engine").Scan(&count, &nonTerminal); err != nil {
		t.Fatalf("count failing-engine leases: %v", err)
	}
	if count != 2 || nonTerminal != 0 {
		t.Fatalf("failing-engine leases = %d total / %d non-terminal, want 2 / 0", count, nonTerminal)
	}
}

// --- Test 2: catalog shape (mirrors recon_run / js_pipeline) -----------------

func TestBrowserSessionToolVisibleAndBoundToPlannerAndWorkerByDefault(t *testing.T) {
	skipBrowserSessionDB(t)
	manager, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{m: manager}
	oldResolve := agent.CurrentToolResolve()
	// The catalog is a shared database: another test may have left a binding on this
	// key, and SeedTool is first-insert-only. Start from no row so the default shape
	// is what this test asserts.
	_, _ = manager.PG().Exec(`DELETE FROM tools WHERE key=$1`, browserSessionToolName)
	wireTools(manager.PG(), nil)
	server.seedBrowserTools()
	t.Cleanup(func() {
		agent.SetToolResolve(oldResolve)
		_, _ = manager.PG().Exec(`DELETE FROM tools WHERE key=$1`, browserSessionToolName)
		_ = manager.Close()
	})

	row, err := manager.PG().GetTool(browserSessionToolName)
	if err != nil || row == nil {
		t.Fatalf("browser_session was not seeded into the discoverable catalog: row=%+v err=%v", row, err)
	}
	bound := map[string]bool{}
	for _, a := range row.Agents {
		bound[a] = true
	}
	if !row.System || !row.Enabled || row.Deferred || len(row.Agents) != 2 || !bound["planner"] || !bound["worker"] {
		t.Fatalf("browser_session default catalog binding = %+v", row)
	}
	tools, deferred := server.hostTools()
	if coreToolNamed(tools, browserSessionToolName) == nil {
		t.Fatal("browser_session is absent from the production host-tool path")
	}
	if agents, ok := deferred[browserSessionToolName]; ok {
		t.Fatalf("browser_session must not be deferred: %v", agents)
	}
	for _, agentKey := range []string{"mainagent", "auto", "pentest"} {
		if got := coreToolNamed(agent.ToolResolve(t.Context(), agentKey, tools), browserSessionToolName); got != nil {
			t.Errorf("browser_session leaked to %s", agentKey)
		}
	}
	for _, agentKey := range []string{"planner", "worker"} {
		if got := coreToolNamed(agent.ToolResolve(t.Context(), agentKey, tools), browserSessionToolName); got == nil {
			t.Errorf("default browser_session did not resolve for %s", agentKey)
		}
	}
	updatedAgents, _ := json.Marshal([]string{"worker"})
	if err := manager.PG().UpdateTool(row.Key, row.Description, row.Schema, updatedAgents, true); err != nil {
		t.Fatalf("enable browser_session through the production tool update: %v", err)
	}
	tools, deferred = server.hostTools()
	if agents, ok := deferred[browserSessionToolName]; ok {
		t.Fatalf("enabled browser_session must not be deferred: %v", agents)
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "worker", tools), browserSessionToolName); got == nil {
		t.Fatal("enabled browser_session did not resolve through production ToolResolve")
	}
	if got := coreToolNamed(agent.ToolResolve(t.Context(), "planner", tools), browserSessionToolName); got != nil {
		t.Fatal("enabled browser_session leaked to unbound planner")
	}
}

// --- Test 3: lease binding refuses another task's lease ---------------------

func TestBrowserSessionLeaseBindingRefusesForeignTaskLease(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)

	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	if open.LeaseID <= 0 {
		t.Fatalf("open returned no lease id: %s", text)
	}

	// A different task's context must not reach that lease, even though the
	// caller names it explicitly: the lease is derived from the run's task
	// and validated against the store, never trusted from the caller.
	otherTask, err := fixture.manager.CreateTask("browser foreign lease task", "another task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fixture.manager.PG().DeleteTask(mustTaskID(t, otherTask.ID)) })
	otherCtx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: mustTaskID(t, otherTask.ID), ExplorationID: otherTask.ExpID})
	out, text, isErr := callBrowserSession(t, fixture.tool(t), otherCtx, fmt.Sprintf(`{"action":"status","lease_id":%d}`, open.LeaseID))
	if !isErr {
		t.Fatalf("foreign-task lease use was not refused: %s", text)
	}
	if !strings.Contains(out.Error, "belongs to another task") {
		t.Fatalf("error = %q, want the foreign-lease refusal", out.Error)
	}
	out, text, isErr = callBrowserSession(t, fixture.tool(t), otherCtx, `{"action":"status","lease_id":999999}`)
	if !isErr || !strings.Contains(out.Error, "unavailable") {
		t.Fatalf("unknown lease = (%v, %q)", isErr, text)
	}
}

func TestBrowserSessionCloseKeepsSharedLeaseWhileAnotherWorkerHoldsIt(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	tool := fixture.tool(t)
	intentB, err := fixture.manager.PG().Exploration(fixture.expID).AddIntent(map[string]any{"summary": "second browser worker"}, 5, nil, "planner")
	if err != nil {
		t.Fatalf("create second worker intent: %v", err)
	}
	workerCtx := func(intentID int64) context.Context {
		ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{
			TaskID: fixture.taskID, ExplorationID: fixture.expID, IntentID: intentID,
		})
		return intercept.WithTaskContext(ctx, fixture.taskRef, "worker", nil)
	}
	ctxA, ctxB := workerCtx(fixture.intentID), workerCtx(intentB)

	openA, text, isErr := callBrowserSession(t, tool, ctxA, `{"action":"open","engine":"e2e-engine","profile_slot":"shared"}`)
	if isErr || openA.LeaseID <= 0 {
		t.Fatalf("open A = %s", text)
	}
	openB, text, isErr := callBrowserSession(t, tool, ctxB, `{"action":"open","engine":"e2e-engine","profile_slot":"shared"}`)
	if isErr || openB.LeaseID != openA.LeaseID {
		t.Fatalf("open B = %s, want the same shared lease %d", text, openA.LeaseID)
	}

	// Worker A closing its use must not tear down the shared browser while B
	// still holds it.
	closedA, text, isErr := callBrowserSession(t, tool, ctxA, fmt.Sprintf(`{"action":"close","lease_id":%d}`, openA.LeaseID))
	if isErr || closedA.Status == "released" || !strings.Contains(text, `"released":false`) {
		t.Fatalf("close A = %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, openA.LeaseID); status != "active" {
		t.Fatalf("lease after A close = %q, want active", status)
	}
	statusB, text, isErr := callBrowserSession(t, tool, ctxB, fmt.Sprintf(`{"action":"status","lease_id":%d}`, openA.LeaseID))
	if isErr || statusB.Session == nil || !statusB.Session.Live {
		t.Fatalf("status B after A close = %s", text)
	}

	// The last holder releases the lease normally.
	closedB, text, isErr := callBrowserSession(t, tool, ctxB, fmt.Sprintf(`{"action":"close","lease_id":%d}`, openA.LeaseID))
	if isErr || closedB.Status != "released" {
		t.Fatalf("close B = %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, openA.LeaseID); status != "released" {
		t.Fatalf("lease after B close = %q, want released", status)
	}
}

// --- Test 4: the end-to-end chain --------------------------------------------

func TestIntegrationBrowserSessionEndToEnd(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)

	// Phase 1: open — lease, engine, identity report, honest fresh start.
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	leaseID := open.LeaseID
	if leaseID <= 0 || open.Engine != "e2e-engine" || open.Status != "active" || open.ResumedFrom != 0 {
		t.Fatalf("open = %s", text)
	}
	if open.Identity == nil || !open.Identity.Consistent || open.Identity.Degraded || open.Identity.Webdriver {
		t.Fatalf("open identity report = %+v", open.Identity)
	}
	if open.Capabilities == nil || !open.Capabilities.StorageState {
		t.Fatalf("open capabilities = %+v", open.Capabilities)
	}
	root := filepath.Join(fixture.manager.dir, "data", "protected", "tasks",
		strconv.FormatInt(fixture.taskID, 10), "browser", strconv.FormatInt(leaseID, 10))
	if info, err := os.Stat(root); err != nil || !info.IsDir() {
		t.Fatalf("lease artifact root %s missing: %v", root, err)
	}
	sidecar := filepath.Join(root, "supervisor.json")
	if info, err := os.Stat(sidecar); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("sidecar %s = mode %v err %v (want 0600)", sidecar, info.Mode().Perm(), err)
	}
	custody, err := browser.ReadSupervisorSidecar(root)
	if err != nil {
		t.Fatalf("read sidecar: %v", err)
	}
	// The canary sweep must have real secrets to sweep for.
	if custody.BearerCDP == "" || custody.BearerMCP == "" {
		t.Fatalf("the crash custody sidecar carries no session bearers to sweep for: %s", custody.String())
	}

	// Phase 2: in-scope navigation. The gate allows the fixture host; the
	// engine's real HTTP lands in the traffic store; JS export picks the
	// script up; the CDN subresource is observed.
	navURL := fixture.fixtureURL("/login")
	nav, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, navURL))
	if isErr {
		t.Fatalf("in-scope navigate = %s", text)
	}
	if nav.Status != "performed" || nav.Outcome != "allowed" || nav.FinalURL != navURL || nav.StatusCode != 200 || nav.Hops != 0 {
		t.Fatalf("in-scope navigate = %s", text)
	}
	if nav.CheckpointSeq < 1 {
		t.Fatalf("navigation did not checkpoint: %s", text)
	}
	if got := fixture.trafficExchangeCount(t, "/login"); got < 1 {
		t.Fatalf("the page exchange was not captured through the proxy (count=%d)", got)
	}
	if got := fixture.trafficExchangeCount(t, "/app.js"); got < 1 {
		t.Fatalf("the script subresource was not captured through the proxy (count=%d)", got)
	}
	// The CDN subresource loads asynchronously after navigation settles;
	// poll briefly instead of asserting at a fixed instant (CI runners are
	// slower than the dev host and raced this into a false failure).
	deadline := time.Now().Add(15 * time.Second)
	for {
		if got := fixture.trafficExchangeCount(t, "/cdn/widget.js"); got >= 1 {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("the cdn subresource was not observed in the traffic store (count=%d)", got)
		}
		time.Sleep(100 * time.Millisecond)
	}
	jsRecords, err := fixture.manager.Traffic().ExportJavaScript(context.Background(), 10,
		filepath.Join(fixture.manager.dir, "data", "protected", "tasks", strconv.FormatInt(fixture.taskID, 10), "js"))
	if err != nil {
		t.Fatalf("export captured javascript: %v", err)
	}
	foundScript := false
	for _, record := range jsRecords {
		if strings.HasSuffix(record.URL, "/app.js") {
			foundScript = true
		}
	}
	if !foundScript {
		t.Fatalf("JS export did not pick the captured script up: %+v", jsRecords)
	}

	// Phase 3: cross-host navigation refused pre-request. The off-scope
	// server receives ZERO requests.
	before := atomic.LoadInt64(&fixture.offscopeHits)
	out, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.offscopeURL()+"/lure"))
	if !isErr {
		t.Fatalf("cross-host navigation was not refused: %s", text)
	}
	if out.Status != "refused" || out.Outcome != browser.OutcomeOutOfScope || out.Host != "offscope.localhost" {
		t.Fatalf("cross-host refusal = %s", text)
	}
	if got := atomic.LoadInt64(&fixture.offscopeHits); got != before {
		t.Fatalf("the off-scope host received %d requests on a refused navigation", got-before)
	}

	// Phase 4: the redirect case. The off-scope target server receives ZERO
	// requests; the refusal is typed and names the host; the Location header
	// was captured in traffic.
	before = atomic.LoadInt64(&fixture.offscopeHits)
	out, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.fixtureURL("/redirect-off")))
	if !isErr {
		t.Fatalf("the off-scope redirect was followed: %s", text)
	}
	if out.Status != "refused" || out.Outcome != browser.OutcomeRedirectOutOfScope || out.Host != "offscope.localhost" {
		t.Fatalf("redirect refusal = %s", text)
	}
	if got := atomic.LoadInt64(&fixture.offscopeHits); got != before {
		t.Fatalf("the off-scope redirect target received %d requests; the redirect WAS followed at the request path", got-before)
	}
	if !fixture.trafficCapturedOffscopeLocation(t) {
		t.Fatal("the Location header of the off-scope redirect was not captured in traffic")
	}

	// Phase 5: redirects the flow rules allow. An in-scope redirect target
	// is followed; a declared flow host is followed and observed but NEVER
	// promoted into scope.
	out, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.fixtureURL("/redirect-in")))
	if isErr || out.Hops != 1 || !strings.HasSuffix(out.FinalURL, "/login") {
		t.Fatalf("in-scope redirect not followed: %s", text)
	}
	out, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, fixture.fixtureURL("/redirect-flow")))
	if isErr || out.Hops != 1 || !strings.HasSuffix(out.FinalURL, "/flow-target") {
		t.Fatalf("declared flow-host redirect not followed: %s", text)
	}
	out, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, "http://"+fixture.cdnHostPort()+"/"))
	if !isErr || out.Outcome != browser.OutcomeOutOfScope || out.Host != "cdn.localhost" {
		t.Fatalf("cdn navigation after a followed redirect = %s; the flow host was promoted into scope", text)
	}

	// Phase 6: identity audit stays consistent.
	audit, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"audit_identity","lease_id":%d}`, leaseID))
	if isErr || audit.Identity == nil || !audit.Identity.Consistent {
		t.Fatalf("identity audit = %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("lease status after a consistent audit = %s", status)
	}

	// Phase 6.5: an explicit checkpoint snapshots the live session state.
	checkpoint, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"checkpoint","lease_id":%d}`, leaseID))
	if isErr || checkpoint.CheckpointSeq < 1 {
		t.Fatalf("checkpoint = %s", text)
	}
	var statusOut browserSessionFullOut
	statusOut, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, leaseID))
	if isErr || statusOut.Session == nil || statusOut.Session.LatestCheckpoint != checkpoint.CheckpointSeq {
		t.Fatalf("status after the explicit checkpoint = %s", text)
	}

	// Phase 7: screenshot evidence with provenance and an intent anchor.
	shot, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"screenshot","lease_id":%d}`, leaseID))
	if isErr {
		t.Fatalf("screenshot = %s", text)
	}
	if shot.Artifact == nil || shot.Artifact.SHA256 == "" || shot.Artifact.MIME != "image/png" ||
		shot.Artifact.Width != 24 || shot.Artifact.Height != 12 {
		t.Fatalf("screenshot artifact = %s", text)
	}
	if shot.AnchorStatus != "anchored" {
		t.Fatalf("screenshot anchor status = %q, want anchored: %s", shot.AnchorStatus, text)
	}
	if _, err := os.Stat(shot.Artifact.Path); err != nil {
		t.Fatalf("screenshot artifact file missing: %v", err)
	}
	var anchored int
	if err := fixture.manager.PG().QueryRow(
		`SELECT count(*) FROM activity WHERE exploration_id=$1 AND node_id=$2 AND metadata::text LIKE '%' || $3 || '%'`,
		fixture.expID, fixture.intentID, shot.Artifact.SHA256).Scan(&anchored); err != nil || anchored < 1 {
		t.Fatalf("intent anchor activity for the screenshot: count=%d err=%v", anchored, err)
	}

	// Phase 9: the signed-approval download path. Ask -> human approval ->
	// one-use token -> perform -> replay refused.
	downloadURL := fixture.fixtureURL("/download")
	ask, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, leaseID, downloadURL))
	if !isErr || ask.Status != "APPROVAL_REQUIRED" || ask.OperationID == "" || ask.PendingAction != "browser_download" {
		t.Fatalf("download ask = %s", text)
	}
	if status, awaiting, _ := fixture.leaseRow(t, leaseID); status != "awaiting_approval" || awaiting != ask.OperationID {
		t.Fatalf("lease during the ask = (%s, %s)", status, awaiting)
	}
	// The pending row carries task and agent attribution.
	pendingID := fixture.latestPendingID(t, "browser_download")
	var rowTask, rowAgent, rowInput string
	if err := fixture.manager.PG().QueryRow(
		`SELECT coalesce(task_id,''), coalesce(agent_name,''), tool_input::text FROM intercept_pending WHERE id=$1`, pendingID).Scan(&rowTask, &rowAgent, &rowInput); err != nil {
		t.Fatal(err)
	}
	if rowTask != fixture.taskRef || rowAgent != "worker" {
		t.Fatalf("pending row attribution = (%q, %q), want (%q, worker)", rowTask, rowAgent, fixture.taskRef)
	}
	if !strings.Contains(rowInput, downloadURL) {
		t.Fatalf("pending row tool_input = %s, want the download url", rowInput)
	}
	// Still pending: a second ask reports the same operation, not performed.
	again, _, _ := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, leaseID, downloadURL))
	if again.Status != "APPROVAL_REQUIRED" || again.OperationID != ask.OperationID {
		t.Fatalf("re-ask while pending = %+v", again)
	}
	// The human allows.
	if resolved, err := fixture.manager.PG().ResolveIntercept(pendingID, "allowed", "allow", "allowed by browser e2e"); err != nil || !resolved {
		t.Fatalf("resolve approval: resolved=%v err=%v", resolved, err)
	}
	approved, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, leaseID, downloadURL))
	if isErr || approved.Status != "APPROVED" || approved.Token == "" || approved.OperationID != ask.OperationID {
		t.Fatalf("approved ask = %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "active" {
		t.Fatalf("lease after the approval was consumed = %s", status)
	}
	// The download itself has not happened yet.
	if got := fixture.trafficExchangeCount(t, "/download"); got != 0 {
		t.Fatalf("the download was performed before the token was presented (count=%d)", got)
	}
	// A token presented against different arguments than the approved
	// request is refused without consuming anything.
	mismatch, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true,"token":%q}`, leaseID, fixture.fixtureURL("/login"), approved.Token))
	if !isErr || !strings.Contains(mismatch.Error, "approved for a different request") {
		t.Fatalf("args-mismatch token use = (%v, %q)", isErr, text)
	}
	// A garbage token is refused.
	garbage, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true,"token":"not-a-token"}`, leaseID, downloadURL))
	if !isErr || !strings.Contains(garbage.Error, "invalid or expired") {
		t.Fatalf("a garbage token = (%v, %q)", isErr, text)
	}
	// Present the token: the download runs exactly once.
	performed, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true,"token":%q}`, leaseID, downloadURL, approved.Token))
	if isErr || performed.Download == nil || performed.Download.SHA256 == "" || performed.Download.Bytes == 0 {
		t.Fatalf("token-backed download = %s", text)
	}
	if strings.Contains(text, browserE2EDownloadCanary) {
		t.Fatalf("the download payload leaked into the tool output: %s", text)
	}
	if _, err := os.Stat(performed.Download.Path); err != nil {
		t.Fatalf("the downloaded payload was not stored: %v", err)
	}
	// Replay of the same token is refused.
	replay, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true,"token":%q}`, leaseID, downloadURL, approved.Token))
	if !isErr || !strings.Contains(replay.Error, "already consumed") {
		t.Fatalf("token replay = (%v, %q), want the consumed refusal", isErr, text)
	}

	// Phase 10: sensitive form-fill routing through the same protocol.
	fillURL := fixture.fixtureURL("/login")
	fillInput := func(url string, token string) string {
		if token == "" {
			return fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"fill":{"input[name=user]":"tester","input[name=pass]":"secret-value-e2e"}}`, leaseID, url)
		}
		return fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"fill":{"input[name=user]":"tester","input[name=pass]":"secret-value-e2e"},"token":%q}`, leaseID, url, token)
	}
	fillAsk, text, isErr := fixture.call(t, fillInput(fillURL, ""))
	if !isErr || fillAsk.Status != "APPROVAL_REQUIRED" || fillAsk.PendingAction != "browser_fill_form" {
		t.Fatalf("fill ask = %s", text)
	}
	fillPending := fixture.latestPendingID(t, "browser_fill_form")
	if resolved, err := fixture.manager.PG().ResolveIntercept(fillPending, "allowed", "allow", "allowed by browser e2e"); err != nil || !resolved {
		t.Fatalf("resolve fill approval: %v", err)
	}
	fillApproved, text, isErr := fixture.call(t, fillInput(fillURL, ""))
	if isErr || fillApproved.Status != "APPROVED" || fillApproved.Token == "" {
		t.Fatalf("fill approved = %s", text)
	}
	fillDone, text, isErr := fixture.call(t, fillInput(fillURL, fillApproved.Token))
	if isErr || fillDone.Fill == nil || fillDone.Fill.Applied != 2 {
		t.Fatalf("token-backed fill = %s", text)
	}
	if fields := fixture.engine.lastSession().filledFields(); fields["input[name=user]"] != "tester" {
		t.Fatalf("the fill did not reach the page: %+v", fields)
	}
	if strings.Contains(text, "secret-value-e2e") {
		t.Fatalf("the fill secret leaked into the tool output: %s", text)
	}
	fillReplay, text, isErr := fixture.call(t, fillInput(fillURL, fillApproved.Token))
	if !isErr || !strings.Contains(fillReplay.Error, "already consumed") {
		t.Fatalf("fill token replay = (%v, %q)", isErr, text)
	}

	// Phase 11: HAR import with deterministic ids and no inline bodies.
	har := fmt.Sprintf(`{"log":{"version":"1.2","entries":[`+
		`{"startedDateTime":"2026-11-19T10:00:00Z","request":{"method":"GET","url":"http://fixture.localhost/har-target","headers":[]},`+
		`"response":{"status":200,"headers":[],"content":{"mimeType":"text/plain","text":"token=%s"}}}`+
		`]}}`, browserE2EHARCanary)
	harAction := fmt.Sprintf(`{"action":"har","lease_id":%d,"har":%q}`, leaseID, har)
	imported, text, isErr := fixture.call(t, harAction)
	if isErr || imported.Artifact == nil || imported.Artifact.SHA256 == "" || imported.Exchanges != 1 || imported.Stored != 1 {
		t.Fatalf("har import = %s", text)
	}
	if strings.Contains(text, browserE2EHARCanary) {
		t.Fatalf("the HAR body leaked into the tool output: %s", text)
	}
	reImported, text, isErr := fixture.call(t, harAction)
	if isErr || reImported.Stored != 0 || reImported.Exchanges != 1 || reImported.Artifact.SHA256 != imported.Artifact.SHA256 {
		t.Fatalf("repeated har import = %s", text)
	}

	// Phase 11: kill the engine mid-session. The supervisor restarts within
	// its budget, so engine generations are killed until the budget is
	// exhausted and the session goes terminal; the lease is honest about the
	// crash and the next action resumes from the newest checkpoint.
	statusOut, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, leaseID))
	if isErr || statusOut.Session == nil || !statusOut.Session.Live || statusOut.Session.PID <= 0 {
		t.Fatalf("status before the kill = %s", text)
	}
	checkpointBefore := statusOut.Session.LatestCheckpoint
	if checkpointBefore < 1 {
		t.Fatalf("no checkpoint existed before the crash: %d", checkpointBefore)
	}
	// Kill engine generations until the restart budget is exhausted: after
	// each kill the watchdog either restarts within budget (a fresh
	// generation to kill too) or fails the lease honestly. The phase ends
	// when the session is terminal AND the lease row records the failure.
	deadPIDs := []int{}
	killDeadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(killDeadline) {
		statusOut, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, leaseID))
		if isErr || statusOut.Session == nil {
			t.Fatalf("status during the kill phase = %s", text)
		}
		if !statusOut.Session.Live {
			leaseStatus, _, _ := fixture.leaseRow(t, leaseID)
			if leaseStatus == "failed" {
				break
			}
			// The watchdog has not acted on the death yet; give it a beat.
			time.Sleep(200 * time.Millisecond)
			continue
		}
		current := statusOut.Session.PID
		if current <= 0 {
			t.Fatalf("a live session reported pid 0: %s", text)
		}
		// A restarting session may still report the previous generation's
		// pid; a pid that is already gone needs no kill.
		if !e2eProcessAlive(current) {
			time.Sleep(150 * time.Millisecond)
			continue
		}
		deadPIDs = append(deadPIDs, current)
		if err := syscall.Kill(current, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
			t.Fatalf("kill engine %d: %v", current, err)
		}
		time.Sleep(150 * time.Millisecond)
	}
	if statusOut.Session == nil || statusOut.Session.Live {
		t.Fatalf("the engine death was not observed honestly after repeated kills: %s", text)
	}
	if leaseStatus, _, _ := fixture.leaseRow(t, leaseID); leaseStatus != "failed" {
		t.Fatalf("lease status after the crash = %s, want failed", leaseStatus)
	}
	// The next navigation restarts from the newest checkpoint.
	out, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, leaseID, navURL))
	if isErr {
		t.Fatalf("navigate after the crash = %s", text)
	}
	if out.ResumedFrom != checkpointBefore {
		t.Fatalf("resumed_from = %d, want the honest checkpoint %d", out.ResumedFrom, checkpointBefore)
	}
	if out.CheckpointSeq <= checkpointBefore {
		t.Fatalf("the resumed session did not checkpoint again: %s", text)
	}
	if session := fixture.engine.lastSession(); session == nil || len(session.importedStates()) == 0 {
		t.Fatal("the resumed engine did not import the checkpoint state")
	}
	// No zombies: every killed pid left the process table.
	for _, pid := range deadPIDs {
		deadline := time.Now().Add(10 * time.Second)
		for e2eProcessAlive(pid) && time.Now().Before(deadline) {
			time.Sleep(50 * time.Millisecond)
		}
		if e2eProcessAlive(pid) {
			t.Fatalf("the killed engine pid %d lingers as a zombie", pid)
		}
	}

	// Phase 12 (after the crash phases): close the crashed lease honestly —
	// its resumed engine stops and the terminal row moves to released.
	closed, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"close","lease_id":%d}`, leaseID))
	if isErr || closed.Status != "released" {
		t.Fatalf("close = %s", text)
	}
	if status, _, _ := fixture.leaseRow(t, leaseID); status != "released" {
		t.Fatalf("lease after close = %s", status)
	}

	// Phase 13: repeated open after release acquires a fresh lease; a second
	// open while live derives the same lease; the pair uniqueness holds; and
	// pause/resume transitions stay honest on the fresh active lease.
	reopened, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("reopen = %s", text)
	}
	if reopened.LeaseID == leaseID {
		t.Fatalf("open derived the released lease %d instead of acquiring a fresh one", leaseID)
	}
	derived, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("second open = %s", text)
	}
	if derived.LeaseID != reopened.LeaseID {
		t.Fatalf("second open acquired a duplicate lease %d beside the live %d", derived.LeaseID, reopened.LeaseID)
	}
	var live int
	if err := fixture.manager.PG().QueryRow(
		`SELECT count(*) FROM browser_leases WHERE task_id=$1 AND engine='e2e-engine' AND status NOT IN ('expired','released','failed')`, fixture.taskID).Scan(&live); err != nil || live != 1 {
		t.Fatalf("non-terminal leases for the task/engine = %d err=%v; uniqueness broken", live, err)
	}
	paused, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"pause","lease_id":%d}`, reopened.LeaseID))
	if isErr || paused.Status != "blocked" {
		t.Fatalf("pause = %s", text)
	}
	resumedLease, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"resume","lease_id":%d}`, reopened.LeaseID))
	if isErr || resumedLease.Status != "active" {
		t.Fatalf("resume = %s", text)
	}
	_, _, _ = fixture.call(t, fmt.Sprintf(`{"action":"close","lease_id":%d}`, reopened.LeaseID))

	// Phase 14: the workspace API refuses the browser evidence path at the
	// request level.
	rel := filepath.ToSlash(strings.TrimPrefix(shot.Artifact.Path, fixture.manager.dir+string(filepath.Separator)))
	for _, route := range []struct {
		name, method, path string
		handler            func(http.ResponseWriter, *http.Request)
	}{
		{"read", http.MethodGet, "/api/workspace/read?path=" + neturl.QueryEscape(rel), fixture.server.wsRead},
		{"download", http.MethodGet, "/api/workspace/download?path=" + neturl.QueryEscape(rel), fixture.server.wsDownload},
		{"list", http.MethodGet, "/api/workspace/list?path=" + neturl.QueryEscape(filepath.ToSlash(filepath.Dir(rel))), fixture.server.wsList},
	} {
		t.Run("workspace refuses "+route.name, func(t *testing.T) {
			req := httptest.NewRequest(route.method, route.path, nil)
			rec := httptest.NewRecorder()
			route.handler(rec, req)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("workspace %s on the browser evidence path = %d, want 400", route.name, rec.Code)
			}
		})
	}

	// Phase 15: the canary sweep over every public surface.
	fixture.sweepCanaries(t, custody.BearerCDP, custody.BearerMCP)
}

// e2eProcessAlive reports whether a pid is still in the process table.
func e2eProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM
}

// --- Test 5: honest identity degradation ------------------------------------

func TestBrowserSessionIdentityAuditDegradesTheLeaseHonestly(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	fixture.engine.webdriverEngine = true

	out, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	if out.Identity == nil || out.Identity.Consistent || !out.Identity.Degraded {
		t.Fatalf("degraded identity = %+v", out.Identity)
	}
	if status, _, _ := fixture.leaseRow(t, out.LeaseID); status != "degraded" {
		t.Fatalf("lease status after a degraded audit = %s, want degraded", status)
	}
	audit, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"audit_identity","lease_id":%d}`, out.LeaseID))
	if isErr || audit.Identity == nil || !audit.Identity.Degraded || len(audit.Identity.Warnings) == 0 {
		t.Fatalf("audit of a degraded identity = %s", text)
	}
	for _, warning := range audit.Identity.Warnings {
		if strings.TrimSpace(warning) == "" {
			t.Fatalf("an empty identity warning was returned: %+q", audit.Identity.Warnings)
		}
	}
}

// --- Test 6: pause while an approval is pending stays honest -----------------

func TestBrowserSessionPauseDuringPendingApprovalStaysAwaiting(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	ask, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, open.LeaseID, fixture.fixtureURL("/download")))
	if !isErr || ask.Status != "APPROVAL_REQUIRED" {
		t.Fatalf("download ask = %s", text)
	}
	// Pause cannot clear a pending approval: the lease stays awaiting.
	paused, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"pause","lease_id":%d}`, open.LeaseID))
	if isErr || paused.Status != "awaiting_approval" {
		t.Fatalf("pause during a pending approval = %s", text)
	}
	resumed, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"resume","lease_id":%d}`, open.LeaseID))
	if isErr || resumed.Status != "awaiting_approval" {
		t.Fatalf("resume during a pending approval = %s", text)
	}
	if status, awaiting, _ := fixture.leaseRow(t, open.LeaseID); status != "awaiting_approval" || awaiting != ask.OperationID {
		t.Fatalf("lease = (%s, %s); the pending approval was disturbed", status, awaiting)
	}
	status, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"status","lease_id":%d}`, open.LeaseID))
	if isErr || status.Lease == nil || status.Lease.AwaitingOperation != ask.OperationID {
		t.Fatalf("status during a pending approval = %s", text)
	}
}

// --- Audit fixes: pending-approval gate, TTL enforcement, preflight redirect ---

// A real pending ask must block ordinary navigation/screenshot/audit/checkpoint
// while still letting the exact pending request be re-invoked to poll it.
func TestPendingApprovalBlocksOrdinaryActionsButAllowsExactPoll(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	downloadURL := fixture.fixtureURL("/download")
	ask, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, open.LeaseID, downloadURL))
	if !isErr || ask.Status != "APPROVAL_REQUIRED" || ask.OperationID == "" {
		t.Fatalf("download ask = %s", text)
	}
	before := engineFetchedTotal(fixture.engine)

	// Ordinary actions must not touch the engine while the approval is pending.
	for _, action := range []struct{ name, input string }{
		{"plain navigate", fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, fixture.fixtureURL("/login"))},
		{"screenshot", fmt.Sprintf(`{"action":"screenshot","lease_id":%d}`, open.LeaseID)},
		{"checkpoint", fmt.Sprintf(`{"action":"checkpoint","lease_id":%d}`, open.LeaseID)},
		{"audit_identity", fmt.Sprintf(`{"action":"audit_identity","lease_id":%d}`, open.LeaseID)},
		{"har", fmt.Sprintf(`{"action":"har","lease_id":%d,"har":"x"}`, open.LeaseID)},
	} {
		_, text, isErr := fixture.call(t, action.input)
		if !isErr || !strings.Contains(text, "approval is pending") {
			t.Fatalf("%s while approval pending = (%v, %s), want typed refusal", action.name, isErr, text)
		}
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatalf("pending approval must block engine traffic (fetches %d -> %d)", before, got)
	}

	// The exact pending request can be re-invoked to poll; it reports the same
	// operation and still does not perform.
	poll, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, open.LeaseID, downloadURL))
	if !isErr || poll.Status != "APPROVAL_REQUIRED" || poll.OperationID != ask.OperationID {
		t.Fatalf("exact pending poll = (%v, %s), want same APPROVAL_REQUIRED", isErr, text)
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatalf("polling a pending approval must not reach the engine (fetches %d -> %d)", before, got)
	}
	if status, awaiting, _ := fixture.leaseRow(t, open.LeaseID); status != "awaiting_approval" || awaiting != ask.OperationID {
		t.Fatalf("lease while pending = (%s, %s), want awaiting %s", status, awaiting, ask.OperationID)
	}

	// A different sensitive request while pending is refused too (different
	// action, and different arguments for the same action).
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, open.LeaseID, fixture.fixtureURL("/login"))); !isErr {
		t.Fatalf("different download request while pending must be refused: %s", text)
	}
	if _, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"fill":{"#a":"b"}}`, open.LeaseID, fixture.fixtureURL("/login"))); !isErr {
		t.Fatalf("fill request while download approval pending must be refused: %s", text)
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatalf("mismatched pending requests must not reach the engine (fetches %d -> %d)", before, got)
	}

	// After the human allows, the same request returns the one-use token and
	// then performs exactly once.
	pendingID := fixture.latestPendingID(t, "browser_download")
	if resolved, err := fixture.manager.PG().ResolveIntercept(pendingID, "allowed", "allow", "allowed by pending-gate test"); err != nil || !resolved {
		t.Fatalf("resolve approval: resolved=%v err=%v", resolved, err)
	}
	approved, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true}`, open.LeaseID, downloadURL))
	if isErr || approved.Status != "APPROVED" || approved.Token == "" {
		t.Fatalf("approved request = (%v, %s)", isErr, text)
	}
	performed, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q,"download":true,"token":%q}`, open.LeaseID, downloadURL, approved.Token))
	if isErr || performed.Download == nil || performed.Download.SHA256 == "" {
		t.Fatalf("token-backed download = (%v, %s)", isErr, text)
	}
}

// A lease whose TTL has passed must not act or be reattached, even before the
// periodic reaper's next tick; the reaper itself must mark it expired and
// stop its engine.
func TestBrowserLeaseTTLIsEnforcedAndReaped(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	if _, err := fixture.manager.PG().Exec(`UPDATE browser_leases SET expires_at = now() - interval '1 minute' WHERE id=$1`, open.LeaseID); err != nil {
		t.Fatal(err)
	}
	before := engineFetchedTotal(fixture.engine)
	_, text, isErr = fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, fixture.fixtureURL("/login")))
	if !isErr || !strings.Contains(text, "expired") {
		t.Fatalf("navigation on a TTL-expired lease = (%v, %s), want typed expired refusal", isErr, text)
	}
	if got := engineFetchedTotal(fixture.engine); got != before {
		t.Fatalf("an expired lease must not reach the engine (fetches %d -> %d)", before, got)
	}
	if status, _, _ := fixture.leaseRow(t, open.LeaseID); status != "expired" {
		t.Fatalf("lease status after TTL enforcement = %s, want expired", status)
	}
	session := fixture.engine.lastSession()
	session.mu.Lock()
	closed := session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("the expired lease's engine session was not closed")
	}

	// Opening again must acquire a fresh lease, not derive the expired one.
	reopened, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr || reopened.LeaseID == open.LeaseID || reopened.Status != "active" {
		t.Fatalf("open after expiry = (%v, %s), want a fresh active lease", isErr, text)
	}
	if _, err := fixture.manager.PG().Exec(`UPDATE browser_leases SET expires_at = now() - interval '1 minute' WHERE id=$1`, reopened.LeaseID); err != nil {
		t.Fatal(err)
	}
	reaped := fixture.server.reapExpiredBrowserLeases()
	found := false
	for _, id := range reaped {
		if id == reopened.LeaseID {
			found = true
		}
	}
	if !found {
		t.Fatalf("reapExpiredBrowserLeases() = %v, want lease %d", reaped, reopened.LeaseID)
	}
	if status, _, _ := fixture.leaseRow(t, reopened.LeaseID); status != "expired" {
		t.Fatalf("reaped lease status = %s, want expired", status)
	}
	session = fixture.engine.lastSession()
	session.mu.Lock()
	closed = session.closed
	session.mu.Unlock()
	if !closed {
		t.Fatal("the reaper did not stop the expired lease's engine session")
	}
}

// The preflight HTTP client has no browser cookies: an authenticated URL that
// redirects anonymous requests to /login must still load the authorized URL
// in the engine (with its cookies), not the preflight's /login final URL.
func TestBrowserPreflightNavigatesEngineToAuthorizedURL(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	session := fixture.engine.lastSession()
	authURL := fixture.fixtureURL("/auth-area")
	if err := session.setCookie(authURL, "e2e_auth", "1"); err != nil {
		t.Fatalf("set engine cookie: %v", err)
	}
	out, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, authURL))
	if isErr {
		t.Fatalf("authenticated navigation = %s", text)
	}
	if out.FinalURL != authURL || out.Hops != 0 || out.Status != "performed" {
		t.Fatalf("authenticated navigation = %s, want final_url %s with 0 hops", text, authURL)
	}
	session.mu.Lock()
	fetched := append([]string(nil), session.fetched...)
	session.mu.Unlock()
	sawAuth, sawLogin := false, false
	for _, target := range fetched {
		if target == authURL {
			sawAuth = true
		}
		if strings.HasSuffix(target, "/login") {
			sawLogin = true
		}
	}
	if !sawAuth || sawLogin {
		t.Fatalf("engine fetches = %v, want the authorized URL and not /login", fetched)
	}
}

// Even when the engine's authenticated view of a URL redirects to a host the
// cookie-less preflight never saw, the engine's actual final URL is gate
// checked before the navigation is reported as performed.
func TestBrowserEngineFinalRedirectIsGateChecked(t *testing.T) {
	skipBrowserSessionDB(t)
	fixture := newBrowserE2EFixture(t)
	open, text, isErr := fixture.call(t, `{"action":"open","engine":"e2e-engine"}`)
	if isErr {
		t.Fatalf("open = %s", text)
	}
	session := fixture.engine.lastSession()
	target := fixture.fixtureURL("/auth-redirect-off")
	if err := session.setCookie(target, "e2e_auth", "1"); err != nil {
		t.Fatalf("set engine cookie: %v", err)
	}
	before := atomic.LoadInt64(&fixture.offscopeHits)
	out, text, isErr := fixture.call(t, fmt.Sprintf(`{"action":"navigate","lease_id":%d,"url":%q}`, open.LeaseID, target))
	if !isErr {
		t.Fatalf("engine redirect to an out-of-scope host must be refused: %s", text)
	}
	if out.Status != "refused" || out.Outcome != browser.OutcomeRedirectOutOfScope || out.Host != "offscope.localhost" {
		t.Fatalf("engine redirect refusal = %s", text)
	}
	if got := atomic.LoadInt64(&fixture.offscopeHits); got != before {
		t.Fatalf("authenticated engine redirect reached the off-scope target before the gate: hits %d -> %d", before, got)
	}
}
