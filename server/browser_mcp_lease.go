package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/browser"
	pgdb "obsidra/db"
)

// browserMCPLeaseOwner is the owner string for leases created by the seeded
// Playwright MCP browser surface. It is distinct from browser_session so the
// two surfaces cannot release each other's rows.
const browserMCPLeaseOwner = "browser_mcp"

// onceCloser makes an MCP client's Close idempotent: the assembly cleanup and
// a browser MCP live session can both close it without killing the child twice.
type onceCloser struct {
	once sync.Once
	fn   func() error
	err  error
}

func (c *onceCloser) Close() error {
	if c == nil {
		return nil
	}
	c.once.Do(func() {
		if c.fn != nil {
			c.err = c.fn()
		}
	})
	return c.err
}

type browserMCPLeaseHookFunc func(ctx context.Context, closeClient func() error, srv *pgdb.MCPServer, rawTools, innerTools []actool.CoreTool, outputDir string) ([]actool.CoreTool, func())

// browserMCPLeaseHook is installed by the server constructor. Keeping the
// Manager/Server wiring behind this hook lets assembly tests keep working
// without a live server while production wraps every Playwright MCP tool.
var browserMCPLeaseHook browserMCPLeaseHookFunc

func wireBrowserMCPLease(m *Manager, s *Server) {
	if m == nil || m.pg == nil {
		browserMCPLeaseHook = nil
		return
	}
	browserMCPLeaseHook = func(ctx context.Context, closeClient func() error, srv *pgdb.MCPServer, rawTools, innerTools []actool.CoreTool, outputDir string) ([]actool.CoreTool, func()) {
		b := &browserMCPLeaseBinder{
			m:           m,
			closeClient: closeClient,
			rawTools:    browserMCPRawToolMap(rawTools),
			outputDir:   outputDir,
			touch: func(leaseID int64) {
				if s != nil {
					s.takeoverRuntime().touchLease(leaseID)
				}
			},
		}
		if cwd, err := os.Getwd(); err == nil {
			b.workspaceDir = cwd
		}
		return b.wrap(innerTools), b.cleanup
	}
}

func browserMCPToolName(name string) string {
	if strings.HasPrefix(name, "mcp__") {
		if parts := strings.SplitN(name, "__", 3); len(parts) == 3 && parts[2] != "" {
			return parts[2]
		}
	}
	return name
}

func browserMCPRawToolMap(tools []actool.CoreTool) map[string]actool.CoreTool {
	out := make(map[string]actool.CoreTool, len(tools))
	for _, t := range tools {
		if t == nil {
			continue
		}
		out[browserMCPToolName(t.Name())] = t
	}
	return out
}

func isBrowserMCPServer(srv *pgdb.MCPServer, tools []actool.CoreTool) bool {
	if srv != nil && srv.Name == browserMCPName {
		return true
	}
	for _, t := range tools {
		if t != nil && strings.HasPrefix(browserMCPToolName(t.Name()), "browser_") {
			return true
		}
	}
	return false
}

type browserMCPLeaseBinder struct {
	m            *Manager
	closeClient  func() error
	rawTools     map[string]actool.CoreTool
	outputDir    string
	workspaceDir string
	touch        func(int64)

	mu      sync.Mutex
	leaseID int64
	adapter *browserMCPLiveSession
	runInfo agent.RunInfo
}

func (b *browserMCPLeaseBinder) wrap(inner []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(inner))
	for _, t := range inner {
		if t == nil {
			continue
		}
		out = append(out, &browserMCPLeaseTool{inner: t, binder: b})
	}
	return out
}

func (b *browserMCPLeaseBinder) prepare(ctx context.Context) (context.Context, int64, error) {
	ri := agent.RunInfoFrom(ctx)
	if ri.TaskID <= 0 {
		return ctx, 0, nil
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.leaseID > 0 && b.adapter != nil {
		select {
		case <-b.adapter.Done():
			b.resetLocked()
		default:
			if err := b.m.pg.BrowserLeases().Renew(b.leaseID, browserMCPLeaseOwner, b.m.browserLeaseTTL()); err == nil {
				if b.touch != nil {
					b.touch(b.leaseID)
				}
				return ctx, b.leaseID, nil
			}
			b.resetLocked()
		}
	}
	lease, err := b.ensureLeaseLocked(ctx, ri)
	if err != nil {
		return ctx, 0, err
	}
	adapter := newBrowserMCPLiveSession(lease, b.rawTools, b.outputDir, b.workspaceDir)
	if stack := b.m.browserSessionStackOf(); stack != nil {
		stack.adoptSession(lease.ID, adapter)
		stack.addLeaseHolder(lease.ID, ri)
	}
	b.leaseID = lease.ID
	b.adapter = adapter
	b.runInfo = ri
	if b.touch != nil {
		b.touch(lease.ID)
	}
	return ctx, lease.ID, nil
}

func (b *browserMCPLeaseBinder) ensureLeaseLocked(ctx context.Context, ri agent.RunInfo) (pgdb.BrowserLease, error) {
	browserDir := filepath.Join(b.m.dir, "data", "protected", "tasks", strconv.FormatInt(ri.TaskID, 10), "browser")
	profile := browserSessionProfilePath(browserDir, browser.PlaywrightMCPEngine, "mcp-"+browserLeaseHolderKey(ri))
	if row, found, err := b.m.browserLeaseRowWhere(
		`WHERE task_id=$1 AND engine=$2 AND profile_path=$3 AND status NOT IN ('expired','released','failed') ORDER BY id DESC LIMIT 1`,
		ri.TaskID, browser.PlaywrightMCPEngine, profile); err != nil {
		return pgdb.BrowserLease{}, err
	} else if found {
		if row.expiresAt == nil || row.expiresAt.After(time.Now()) {
			return b.m.pg.BrowserLeases().Recover(row.id, browserMCPLeaseOwner)
		}
	}
	leases := b.m.pg.BrowserLeases()
	lease, err := leases.Acquire(pgdb.BrowserLease{
		TaskID:       ri.TaskID,
		IntentID:     positiveIDPtr(ri.IntentID),
		Engine:       browser.PlaywrightMCPEngine,
		ProfilePath:  profile,
		Owner:        browserMCPLeaseOwner,
		ProxyPolicy:  browserMCPProxyPolicy(b.m),
		UAPolicy:     "default",
		Status:       pgdb.BrowserLeaseStatusActive,
		ArtifactRoot: browserDir,
		Endpoint:     map[string]any{},
		ExpiresAt:    browserLeaseExpiry(time.Now(), b.m.browserLeaseTTL()),
	})
	if err != nil {
		if errors.Is(err, pgdb.ErrBrowserLeaseAlreadyHeld) {
			if row, found, rerr := b.m.browserLeaseRowWhere(
				`WHERE task_id=$1 AND engine=$2 AND profile_path=$3 AND status NOT IN ('expired','released','failed') ORDER BY id DESC LIMIT 1`,
				ri.TaskID, browser.PlaywrightMCPEngine, profile); rerr == nil && found {
				return b.m.pg.BrowserLeases().Recover(row.id, browserMCPLeaseOwner)
			}
		}
		return pgdb.BrowserLease{}, err
	}
	root := filepath.Join(browserDir, strconv.FormatInt(lease.ID, 10))
	if _, err := b.m.pg.Exec(`UPDATE browser_leases SET artifact_root=$2 WHERE id=$1 AND owner=$3`,
		lease.ID, root, browserMCPLeaseOwner); err != nil {
		_ = leases.Release(lease.ID, browserMCPLeaseOwner)
		return pgdb.BrowserLease{}, err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		_ = leases.Release(lease.ID, browserMCPLeaseOwner)
		return pgdb.BrowserLease{}, err
	}
	lease.ArtifactRoot = root
	return lease, nil
}

func browserMCPProxyPolicy(m *Manager) string {
	if m != nil && m.Traffic() != nil {
		return "capture-proxy"
	}
	return "direct"
}

// browserMCPWithOutputDir returns a per-run copy of the browser MCP server
// configured to write automatic screenshot files into dir and to omit inline
// image blocks. Obsidra's MCP client consumes only the text link; omitting the
// duplicate base64 image keeps live frames cheap over the stdio pipe.
func browserMCPWithOutputDir(src *pgdb.MCPServer, dir string) *pgdb.MCPServer {
	cp := *src
	args := stripBrowserMCPArg(decodeStrSlice(cp.Args), "--output-dir")
	args = append(args, "--output-dir", dir)
	args = stripBrowserMCPArg(args, "--image-responses")
	args = append(args, "--image-responses", "omit")
	cp.Args = encodeJSON(args)
	return &cp
}

func stripBrowserMCPArg(args []string, flag string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == flag {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, flag+"=") {
			continue
		}
		out = append(out, arg)
	}
	return out
}

func (b *browserMCPLeaseBinder) resetLocked() {
	if b.adapter != nil {
		b.adapter.closeDoneOnly()
	}
	if b.leaseID > 0 {
		if stack := b.m.browserSessionStackOf(); stack != nil {
			stack.dropAdoptedSession(b.leaseID, b.adapter)
			stack.removeLeaseHolder(b.leaseID, b.runInfo)
		}
		_ = b.m.pg.BrowserLeases().Release(b.leaseID, browserMCPLeaseOwner)
	}
	b.leaseID = 0
	b.adapter = nil
}

func (b *browserMCPLeaseBinder) cleanup() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.leaseID > 0 {
		if b.adapter != nil {
			b.adapter.closeDoneOnly()
		}
		if stack := b.m.browserSessionStackOf(); stack != nil {
			stack.dropAdoptedSession(b.leaseID, b.adapter)
			stack.removeLeaseHolder(b.leaseID, b.runInfo)
		}
		_ = b.m.pg.BrowserLeases().Release(b.leaseID, browserMCPLeaseOwner)
		b.leaseID = 0
		b.adapter = nil
	}
	if b.closeClient != nil {
		_ = b.closeClient()
	}
	if b.outputDir != "" {
		base := filepath.Base(b.outputDir)
		if strings.HasPrefix(base, "obsidra-browser-mcp-") {
			_ = os.RemoveAll(b.outputDir)
		}
	}
}

type browserMCPLeaseTool struct {
	inner  actool.CoreTool
	binder *browserMCPLeaseBinder
}

func (t *browserMCPLeaseTool) Name() string                { return t.inner.Name() }
func (t *browserMCPLeaseTool) Description() string         { return t.inner.Description() }
func (t *browserMCPLeaseTool) Prompt() string              { return t.inner.Prompt() }
func (t *browserMCPLeaseTool) InputSchema() map[string]any { return t.inner.InputSchema() }
func (t *browserMCPLeaseTool) IsReadOnly(in json.RawMessage) bool {
	return t.inner.IsReadOnly(in)
}
func (t *browserMCPLeaseTool) IsConcurrencySafe(in json.RawMessage) bool {
	return t.inner.IsConcurrencySafe(in)
}
func (t *browserMCPLeaseTool) CheckPermissions(ctx context.Context, in json.RawMessage, pc permission.Context) permission.Decision {
	return t.inner.CheckPermissions(ctx, in, pc)
}

func (t *browserMCPLeaseTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ctx, leaseID, err := t.binder.prepare(ctx)
	if err != nil {
		return actool.Errorf("Error: browser MCP lease unavailable: " + err.Error()), nil
	}
	if leaseID > 0 {
		ctx = agent.WithBrowserLeaseHint(ctx, leaseID)
	}
	return t.inner.Call(ctx, input, tc)
}

var browserMCPFileLinkRE = regexp.MustCompile(`\[[^\]]*\]\(([^)]+)\)`)

type browserMCPLiveSession struct {
	lease        pgdb.BrowserLease
	tools        map[string]actool.CoreTool
	outputDir    string
	workspaceDir string
	done         chan struct{}
	doneOnce     sync.Once
	infoMu       sync.Mutex
	pageInfo     browser.PageInfo
	infoAt       time.Time
}

func newBrowserMCPLiveSession(lease pgdb.BrowserLease, tools map[string]actool.CoreTool, outputDir, workspaceDir string) *browserMCPLiveSession {
	return &browserMCPLiveSession{
		lease: lease, tools: tools, outputDir: outputDir, workspaceDir: workspaceDir,
		done: make(chan struct{}),
	}
}

func (s *browserMCPLiveSession) Capabilities() browser.Capabilities {
	return browser.Capabilities{StorageState: false, LiveControl: false}
}

func (s *browserMCPLiveSession) ConfiguredUA() string { return "" }

func (s *browserMCPLiveSession) PID() int              { return 0 }
func (s *browserMCPLiveSession) Done() <-chan struct{} { return s.done }

func (s *browserMCPLiveSession) closeDoneOnly() {
	s.doneOnce.Do(func() { close(s.done) })
}

func (s *browserMCPLiveSession) Close(context.Context) error {
	s.closeDoneOnly()
	return nil
}

func (s *browserMCPLiveSession) callTool(ctx context.Context, name string, args map[string]any) (string, error) {
	tool := s.tools[name]
	if tool == nil {
		return "", fmt.Errorf("browser MCP tool %s is unavailable", name)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return "", err
	}
	res, err := tool.Call(ctx, raw, nil)
	if err != nil {
		return "", err
	}
	text := res.Flatten()
	if res.IsError {
		text = strings.TrimSpace(text)
		if text == "" {
			text = name + " failed"
		}
		return "", errors.New(text)
	}
	return text, nil
}

func (s *browserMCPLiveSession) Navigate(ctx context.Context, target string) error {
	_, err := s.callTool(ctx, browser.ToolNavigate, map[string]any{"url": target})
	return err
}

func (s *browserMCPLiveSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	text, err := s.callTool(ctx, browser.ToolEvaluate, map[string]any{"function": expr})
	if err != nil {
		return nil, err
	}
	return browser.MCPEvaluateJSON(text), nil
}

func (s *browserMCPLiveSession) Screenshot(ctx context.Context, opts browser.ScreenshotOptions) (browser.Artifact, error) {
	text, err := s.callTool(ctx, browser.ToolScreenshot, map[string]any{
		"scale": "css", "type": "png", "fullPage": opts.FullPage,
	})
	if err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	path, err := s.resolveLinkedFile(text)
	if err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	data, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	width, height, mime, err := browser.ImageDimensions(data)
	if err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	dir := filepath.Join(s.lease.ArtifactRoot, "evidence")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	ext := ".png"
	if mime == "image/jpeg" {
		ext = ".jpg"
	}
	outPath := filepath.Join(dir, fmt.Sprintf("screenshot-%d-%s%s", time.Now().UnixNano(), sha[:8], ext))
	if err := os.WriteFile(outPath, data, 0o600); err != nil {
		return browser.Artifact{}, fmt.Errorf("%w: %v", browser.ErrScreenshotFailed, err)
	}
	return browser.Artifact{
		SHA256: sha, MIME: mime, Path: outPath, Width: width, Height: height,
		LeaseID: s.lease.ID, TaskID: s.lease.TaskID, IntentID: s.lease.IntentID,
		Source:    map[string]any{"backend": "playwright-mcp", "kind": "screenshot", "mime": mime, "engine": s.lease.Engine},
		CreatedAt: time.Now().UTC(),
	}, nil
}

func (s *browserMCPLiveSession) StorageState(context.Context) ([]byte, error) {
	return nil, browser.ErrStorageStateUnsupported
}

func (s *browserMCPLiveSession) SetStorageState(context.Context, []byte) error {
	return browser.ErrStorageStateUnsupported
}

func (s *browserMCPLiveSession) CaptureFrame(ctx context.Context) (browser.Frame, error) {
	info := s.cachedPageInfo(ctx)
	text, err := s.callTool(ctx, browser.ToolScreenshot, map[string]any{
		"scale": "css", "type": "jpeg", "fullPage": false,
	})
	if err != nil {
		text, err = s.callTool(ctx, browser.ToolScreenshot, map[string]any{
			"scale": "css", "fullPage": false,
		})
		if err != nil {
			return browser.Frame{}, fmt.Errorf("%w: %v", browser.ErrLiveFrameUnavailable, err)
		}
	}
	path, err := s.resolveLinkedFile(text)
	if err != nil {
		return browser.Frame{}, fmt.Errorf("%w: %v", browser.ErrLiveFrameUnavailable, err)
	}
	data, err := os.ReadFile(path)
	_ = os.Remove(path)
	if err != nil {
		return browser.Frame{}, fmt.Errorf("%w: %v", browser.ErrLiveFrameUnavailable, err)
	}
	if len(data) > browser.MaxLiveFrameBytes {
		return browser.Frame{}, browser.ErrLiveFrameTooLarge
	}
	width, height, mime, err := browser.ImageDimensions(data)
	if err != nil {
		return browser.Frame{}, fmt.Errorf("%w: %v", browser.ErrLiveFrameUnavailable, err)
	}
	return browser.Frame{
		Data: data, MIME: mime, Width: int(width), Height: int(height),
		PageURL: info.URL, PageTitle: info.Title, CapturedAt: time.Now().UTC(),
	}, nil
}

func (s *browserMCPLiveSession) Control(context.Context, browser.ControlAction) error {
	return browser.ErrLiveControlUnsupported
}

func (s *browserMCPLiveSession) PageInfo(ctx context.Context) (browser.PageInfo, error) {
	text, err := s.callTool(ctx, "browser_snapshot", map[string]any{})
	if err != nil {
		return browser.PageInfo{}, err
	}
	info := parseBrowserMCPPageInfo(text)
	if info.URL == "" && info.Title == "" {
		return browser.PageInfo{}, browser.ErrLiveFrameUnavailable
	}
	return info, nil
}

func (s *browserMCPLiveSession) cachedPageInfo(ctx context.Context) browser.PageInfo {
	s.infoMu.Lock()
	info, at := s.pageInfo, s.infoAt
	s.infoMu.Unlock()
	if !at.IsZero() && time.Since(at) < 2*time.Second {
		return info
	}
	next, err := s.PageInfo(ctx)
	if err != nil {
		return info
	}
	s.infoMu.Lock()
	s.pageInfo = next
	s.infoAt = time.Now()
	s.infoMu.Unlock()
	return next
}

func parseBrowserMCPPageInfo(text string) browser.PageInfo {
	var info browser.PageInfo
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "- Page URL:"):
			info.URL = strings.TrimSpace(strings.TrimPrefix(line, "- Page URL:"))
		case strings.HasPrefix(line, "- Page Title:"):
			info.Title = strings.TrimSpace(strings.TrimPrefix(line, "- Page Title:"))
		}
	}
	return info
}

func (s *browserMCPLiveSession) resolveLinkedFile(text string) (string, error) {
	match := browserMCPFileLinkRE.FindStringSubmatch(text)
	if match == nil {
		return "", errors.New("tool result carried no file link")
	}
	ref := strings.TrimSpace(match[1])
	if ref == "" || strings.ContainsRune(ref, 0) {
		return "", errors.New("tool result carried an unusable file link")
	}
	root := s.outputDir
	if root == "" {
		root = s.workspaceDir
	}
	if root == "" {
		return "", errors.New("browser MCP workspace is unavailable")
	}
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	var candidates []string
	if filepath.IsAbs(ref) {
		candidates = []string{ref}
	} else {
		if s.workspaceDir != "" {
			candidates = append(candidates, filepath.Join(s.workspaceDir, ref))
		}
		if s.outputDir != "" {
			candidates = append(candidates, filepath.Join(s.outputDir, ref))
		}
	}
	for _, candidate := range candidates {
		real, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		rel, err := filepath.Rel(rootReal, real)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		return real, nil
	}
	return "", errors.New("the linked file is outside the browser MCP output directory")
}
