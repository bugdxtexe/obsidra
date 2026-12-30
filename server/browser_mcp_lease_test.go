package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"obsidra-sdk/mcp"
	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/browser"
	pgdb "obsidra/db"
)

type fakeBrowserMCPTool struct {
	name      string
	outputDir string
	workspace string
	mu        sync.Mutex
	calls     int
	hintLease int64
	lastArgs  map[string]any
}

func (t *fakeBrowserMCPTool) Name() string                           { return "mcp__browser__" + t.name }
func (t *fakeBrowserMCPTool) Description() string                    { return "fake browser MCP tool" }
func (t *fakeBrowserMCPTool) Prompt() string                         { return "" }
func (t *fakeBrowserMCPTool) InputSchema() map[string]any            { return map[string]any{"type": "object"} }
func (t *fakeBrowserMCPTool) IsReadOnly(json.RawMessage) bool        { return true }
func (t *fakeBrowserMCPTool) IsConcurrencySafe(json.RawMessage) bool { return false }
func (t *fakeBrowserMCPTool) CheckPermissions(context.Context, json.RawMessage, permission.Context) permission.Decision {
	return permission.Allowed()
}
func (t *fakeBrowserMCPTool) Call(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
	t.mu.Lock()
	t.calls++
	t.hintLease = agent.BrowserLeaseHintFrom(ctx)
	t.lastArgs = nil
	_ = json.Unmarshal(input, &t.lastArgs)
	t.mu.Unlock()
	switch t.name {
	case "browser_snapshot":
		return actool.Text("### Page\n- Page URL: https://scope.test/live\n- Page Title: Live fixture\n### Snapshot\n```yaml\n- generic\n```"), nil
	case "browser_take_screenshot":
		name := fmt.Sprintf("frame-%d.jpeg", time.Now().UnixNano())
		path := filepath.Join(t.outputDir, name)
		data, err := testBrowserMCPJPEGBytes()
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return actool.Errorf(err.Error()), nil
		}
		rel, err := filepath.Rel(t.workspace, path)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return actool.Text(fmt.Sprintf("### Result\n- [Screenshot of viewport](%s)\n", rel)), nil
	default:
		return actool.Text("ok"), nil
	}
}

func testBrowserMCPJPEGBytes() ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, 4, 3))
	for y := 0; y < 3; y++ {
		for x := 0; x < 4; x++ {
			img.Set(x, y, color.RGBA{R: 40, G: 120, B: 200, A: 255})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 70}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func TestBrowserMCPLeaseBindsLiveSessionAndCleansUp(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	oldHook := browserMCPLeaseHook
	t.Cleanup(func() { browserMCPLeaseHook = oldHook })
	wireBrowserMCPLease(f.m, f.server)

	outputDir, err := os.MkdirTemp("", "obsidra-browser-mcp-*")
	if err != nil {
		t.Fatal(err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tools := []actool.CoreTool{
		&fakeBrowserMCPTool{name: "browser_snapshot", outputDir: outputDir, workspace: cwd},
		&fakeBrowserMCPTool{name: "browser_take_screenshot", outputDir: outputDir, workspace: cwd},
		&fakeBrowserMCPTool{name: "browser_evaluate", outputDir: outputDir, workspace: cwd},
	}
	var closeCalls int
	closeClient := func() error { closeCalls++; return nil }
	wrapped, cleanup := browserMCPLeaseHook(context.Background(), closeClient, &pgdb.MCPServer{Name: browserMCPName}, tools, tools, outputDir)
	if len(wrapped) != len(tools) {
		t.Fatalf("wrapped tools = %d, want %d", len(wrapped), len(tools))
	}
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: f.taskID})
	if _, err := wrapped[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("snapshot call: %v", err)
	}
	row, found, err := f.m.browserLeaseRowWhere(`WHERE task_id=$1 AND engine=$2`, f.taskID, browser.PlaywrightMCPEngine)
	if err != nil || !found {
		t.Fatalf("browser MCP lease row: found=%v err=%v", found, err)
	}
	if row.status != pgdb.BrowserLeaseStatusActive || !strings.Contains(row.profilePath, "mcp-task-") {
		t.Fatalf("browser MCP lease = %+v", row)
	}
	if _, err := f.m.pg.BrowserLeases().Recover(row.id, browserMCPLeaseOwner); err != nil {
		t.Fatalf("browser MCP lease owner/recover: %v", err)
	}
	if _, err := wrapped[2].Call(ctx, json.RawMessage(`{"function":"1+1"}`), nil); err != nil {
		t.Fatalf("evaluate call: %v", err)
	}
	evalTool := tools[2].(*fakeBrowserMCPTool)
	evalTool.mu.Lock()
	hint := evalTool.hintLease
	evalTool.mu.Unlock()
	if hint != row.id {
		t.Fatalf("browser lease hint = %d, want %d", hint, row.id)
	}

	lc, err := f.server.browserTakeoverOpenLive(context.Background(), row.id)
	if err != nil {
		t.Fatalf("open adopted live controller: %v", err)
	}
	frame, err := lc.CaptureFrame(context.Background())
	if err != nil {
		t.Fatalf("adopted CaptureFrame: %v", err)
	}
	if frame.MIME != "image/jpeg" || frame.Width != 4 || frame.Height != 3 || frame.PageURL != "https://scope.test/live" || frame.PageTitle != "Live fixture" {
		t.Fatalf("adopted frame = %+v", frame)
	}
	// Idle/task cleanup may close the adopted session; the MCP client stays
	// alive and the next browser tool call reacquires a fresh lease.
	if err := f.m.browserSessionStackOf().closeSession(context.Background(), row.id); err != nil {
		t.Fatalf("close adopted session: %v", err)
	}
	if closeCalls != 0 {
		t.Fatalf("closing the lease adapter killed the MCP client: closeCalls=%d", closeCalls)
	}
	if _, err := wrapped[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatalf("tool call after adapter cleanup: %v", err)
	}
	row2, found, err := f.m.browserLeaseRowWhere(`WHERE task_id=$1 AND engine=$2 AND status='active' ORDER BY id DESC LIMIT 1`, f.taskID, browser.PlaywrightMCPEngine)
	if err != nil || !found {
		t.Fatalf("reacquired browser MCP lease: found=%v err=%v", found, err)
	}
	if row2.id == row.id {
		t.Fatalf("reacquired lease reused terminal row %d", row.id)
	}
	cleanup()
	after, found, err := f.m.browserLeaseRowWhere(`WHERE id=$1`, row2.id)
	if err != nil || !found {
		t.Fatalf("lease row after cleanup: found=%v err=%v", found, err)
	}
	if after.status != pgdb.BrowserLeaseStatusReleased {
		t.Fatalf("lease status after cleanup = %q, want released", after.status)
	}
	if closeCalls != 1 {
		t.Fatalf("closeClient calls = %d, want 1", closeCalls)
	}
	if _, err := os.Stat(outputDir); !os.IsNotExist(err) {
		t.Fatalf("output dir %s still exists after cleanup: %v", outputDir, err)
	}
}

func TestBrowserMCPWithOutputDirReplacesLiveArgs(t *testing.T) {
	src := &pgdb.MCPServer{
		Name: browserMCPName,
		Args: encodeJSON([]string{
			"--headless", "--proxy-server", "http://127.0.0.1:8788",
			"--output-dir", "/old", "--image-responses=allow",
		}),
	}
	got := browserMCPWithOutputDir(src, "/new")
	args := decodeStrSlice(got.Args)
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--output-dir /new") || !strings.Contains(joined, "--image-responses omit") {
		t.Fatalf("browser MCP args = %v", args)
	}
	if strings.Contains(joined, "/old") || strings.Contains(joined, "allow") {
		t.Fatalf("old live args survived: %v", args)
	}
	if !strings.Contains(joined, "--proxy-server http://127.0.0.1:8788") {
		t.Fatalf("proxy args lost: %v", args)
	}
}

func TestBrowserActionAuthorizerUsesMCPLeaseHint(t *testing.T) {
	key := []byte("browser-mcp-lease-hint-test-key-007")
	leaseState := map[int64]browser.LeaseState{
		77: {Found: true, Status: pgdb.BrowserLeaseStatusActive},
		88: {Found: true, Status: pgdb.BrowserLeaseStatusActive},
	}
	var awaitedLease int64
	flow, err := browser.NewApprovalFlow(browser.ApprovalFlowDeps{
		LoadLease: func(leaseID int64) (browser.LeaseState, error) { return leaseState[leaseID], nil },
		AwaitApproval: func(leaseID int64, operationID string) error {
			awaitedLease = leaseID
			st := leaseState[leaseID]
			st.Status = pgdb.BrowserLeaseStatusAwaitingApproval
			st.AwaitingOperation = operationID
			leaseState[leaseID] = st
			return nil
		},
		ClearApproval: func(leaseID int64, _ string) error {
			st := leaseState[leaseID]
			st.Status = pgdb.BrowserLeaseStatusActive
			st.AwaitingOperation = ""
			leaseState[leaseID] = st
			return nil
		},
		BlockLease:      func(int64, string) error { return nil },
		ConsumeApproval: func(int64, string) error { return nil },
		EnqueueApproval: func(context.Context, string, string, json.RawMessage) (int64, error) { return 1, nil },
		ApprovalStatus:  func(int64) (string, error) { return "pending", nil },
		Key:             key,
	})
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}
	authorize := browserActionAuthorizerWithLookup(
		flow,
		func(leaseID int64) (int64, error) {
			if leaseID == 77 {
				return 42, nil
			}
			return 99, nil
		},
		func(int64, int64) (int64, error) { return 88, nil },
	)
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 42, IntentID: 9})
	ctx = agent.WithBrowserLeaseHint(ctx, 77)
	dec := authorize(ctx, "browser_evaluate", json.RawMessage(`{"function":"1+1"}`))
	if dec.Outcome != browser.OutcomeApprovalRequired {
		t.Fatalf("hinted call = %+v, want APPROVAL_REQUIRED", dec)
	}
	if awaitedLease != 77 {
		t.Fatalf("approval bound to lease %d, want hint lease 77 (not task lookup 88)", awaitedLease)
	}
}

func TestLivePlaywrightMCPLeaseAdapter(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("OBSIDRA_LIVE_PW_MCP_BIN"))
	if bin == "" {
		t.Skip("set OBSIDRA_LIVE_PW_MCP_BIN to a playwright-mcp binary to run the live adapter test")
	}
	outputDir, err := os.MkdirTemp("", "obsidra-browser-mcp-live-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(outputDir) })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cl, err := mcp.NewStdioClient(ctx, "browser", bin, nil,
		"--headless", "--no-sandbox", "--isolated",
		"--output-dir", outputDir, "--image-responses", "omit")
	if err != nil {
		t.Fatalf("start live playwright-mcp: %v", err)
	}
	defer func() { _ = cl.Close() }()
	tools, err := cl.Tools(ctx)
	if err != nil {
		t.Fatalf("live playwright-mcp tools/list: %v", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	adapter := newBrowserMCPLiveSession(pgdb.BrowserLease{
		ID: 1, TaskID: 1, Engine: browser.PlaywrightMCPEngine, ArtifactRoot: t.TempDir(),
	}, browserMCPRawToolMap(tools), outputDir, cwd)
	defer adapter.Close(context.Background())
	if err := adapter.Navigate(ctx, "https://example.com"); err != nil {
		t.Fatalf("live Navigate: %v", err)
	}
	frame, err := adapter.CaptureFrame(ctx)
	if err != nil {
		t.Fatalf("live CaptureFrame: %v", err)
	}
	if frame.MIME != "image/jpeg" || frame.Width <= 0 || frame.Height <= 0 || len(frame.Data) == 0 {
		t.Fatalf("live adapter frame = %+v", frame)
	}
	if !strings.Contains(frame.PageURL, "example.com") || frame.PageTitle == "" {
		t.Fatalf("live adapter page info = %q / %q", frame.PageURL, frame.PageTitle)
	}
	artifact, err := adapter.Screenshot(ctx, browser.ScreenshotOptions{})
	if err != nil {
		t.Fatalf("live Screenshot: %v", err)
	}
	if artifact.MIME != "image/png" || artifact.Width <= 0 || artifact.Height <= 0 || artifact.SHA256 == "" {
		t.Fatalf("live adapter screenshot artifact = %+v", artifact)
	}
	if _, err := os.Stat(artifact.Path); err != nil {
		t.Fatalf("live adapter screenshot file: %v", err)
	}
}
