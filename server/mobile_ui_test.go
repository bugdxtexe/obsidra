package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

const (
	uiTestSerial  = "emulator-5554"
	uiTestPackage = "com.target.app"
	uiTestTask    = "task-1"
)

type uiCall struct {
	Args    []string
	Request MobileUIRequest
	Raw     []byte
}

type uiFake struct {
	mu           sync.Mutex
	calls        []uiCall
	respond      func(req MobileUIRequest) ([]byte, error)
	pidReply     string
	cmdlineReply string
	killLog      []string
}

func (u *uiFake) handle(args []string) ([]byte, error) {
	if len(args) == 7 && args[0] == "shell" && strings.HasPrefix(args[1], "CLASSPATH=") &&
		args[2] == "app_process" && args[3] == "/system/bin" &&
		strings.HasPrefix(args[4], "--nice-name=") && args[5] == MobileCompanionClassUiRunner {
		raw, err := base64.RawURLEncoding.DecodeString(args[6])
		if err != nil {
			return nil, fmt.Errorf("ui request arg is not raw-url base64 (no padding): %w", err)
		}
		var req MobileUIRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			return nil, fmt.Errorf("ui request json: %w", err)
		}
		u.mu.Lock()
		u.calls = append(u.calls, uiCall{Args: append([]string(nil), args...), Request: req, Raw: append([]byte(nil), raw...)})
		respond := u.respond
		u.mu.Unlock()
		if respond == nil {
			return nil, fmt.Errorf("no ui responder configured")
		}
		return respond(req)
	}
	if len(args) == 3 && args[0] == "shell" && args[1] == "pidof" {
		u.mu.Lock()
		defer u.mu.Unlock()
		return []byte(u.pidReply), nil
	}
	if len(args) == 3 && args[0] == "exec-out" && args[1] == "cat" && strings.HasPrefix(args[2], "/proc/") {
		u.mu.Lock()
		defer u.mu.Unlock()
		if u.cmdlineReply == "" {
			return nil, fmt.Errorf("unexpected cmdline read %v", args)
		}
		return []byte(u.cmdlineReply), nil
	}
	if len(args) == 4 && args[0] == "shell" && args[1] == "kill" && args[2] == "-TERM" {
		u.mu.Lock()
		defer u.mu.Unlock()
		u.killLog = append(u.killLog, args[3])
		return nil, nil
	}
	return nil, fmt.Errorf("unexpected adb call: %v", args)
}

func (u *uiFake) Calls() []uiCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	out := make([]uiCall, len(u.calls))
	for i := range u.calls {
		out[i] = uiCall{Args: append([]string(nil), u.calls[i].Args...), Request: u.calls[i].Request, Raw: append([]byte(nil), u.calls[i].Raw...)}
	}
	return out
}

type uiHarness struct {
	t       *testing.T
	s       *Server
	dataDir string
	adb     *fakeADB
	cf      *companionFake
	uf      *uiFake
	png     []byte
	jpeg    []byte
}

func makeTestPNG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("encode png: %v", err)
	}
	return buf.Bytes()
}

func makeTestJPEG(t *testing.T, w, h int) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	img.Set(0, 0, color.RGBA{G: 255, A: 255})
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, img, &jpeg.Options{Quality: 70}); err != nil {
		t.Fatalf("encode jpeg: %v", err)
	}
	return buf.Bytes()
}

func uiTestPayload(t *testing.T, nonce string, result MobileUIResult, pngData, jpegData []byte) []byte {
	t.Helper()
	resultRaw, err := json.Marshal(result)
	if err != nil {
		t.Fatalf("marshal ui result: %v", err)
	}
	env := map[string]any{"nonce": nonce, "result": json.RawMessage(resultRaw)}
	if pngData != nil {
		env["png"] = base64.StdEncoding.EncodeToString(pngData)
	}
	if jpegData != nil {
		env["jpeg"] = base64.StdEncoding.EncodeToString(jpegData)
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal ui payload: %v", err)
	}
	// A noisy non-payload line proves the parser ignores unrelated driver output.
	return append([]byte("WARNING: linker: unrelated diagnostic line\nbaiz_payload="), append(raw, '\n')...)
}

func uiTestNodes(pkg string) []MobileUINode {
	return []MobileUINode{
		{
			Path: "0/0", Fingerprint: "fp-node-0", Package: pkg, Class: "android.widget.Button",
			ResourceID: "btn_login", Text: "Log in", Bounds: [4]int{10, 100, 200, 200},
			CenterX: 500, CenterY: 500, Clickable: true, Enabled: true,
		},
		{
			Path: "0/1", Fingerprint: "fp-node-1", Package: pkg, Class: "android.widget.EditText",
			ResourceID: "input_email", Text: "Email", Bounds: [4]int{10, 300, 200, 400},
			CenterX: 500, CenterY: 600, Clickable: true, Editable: true, Enabled: true, Focused: true,
		},
		{
			Path: "0/2", Fingerprint: "fp-node-2", Package: pkg, Class: "android.widget.TextView",
			Bounds: [4]int{0, 0, 10, 10}, Enabled: true,
		},
	}
}

func uiTestObserveResult(req MobileUIRequest, nodes []MobileUINode, fingerprint string) MobileUIResult {
	res := MobileUIResult{
		OK: true, Package: req.Package, TargetPackage: req.Package,
		Bounds: [4]int{0, 0, 100, 300}, DisplayWidth: 1080, DisplayHeight: 2400,
		Fingerprint: fingerprint, Nodes: nodes,
	}
	if req.Screenshot {
		res.Screenshot = "screen.png"
		res.ImageWidth, res.ImageHeight = 2, 2
	}
	return res
}

func uiTestActionResult(req MobileUIRequest, fingerprint string, nodes []MobileUINode) MobileUIResult {
	res := uiTestObserveResult(req, nodes, fingerprint)
	res.ActionDelivered = true
	return res
}

func newUIHarness(t *testing.T) *uiHarness {
	t.Helper()
	mobileUIStores.reset()
	t.Cleanup(func() { mobileUIStores.reset() })
	priorOwnerVerify := mobileUISerialOwnerVerify
	mobileUISerialOwnerVerify = func(*Server, context.Context, string, string) error { return nil }
	t.Cleanup(func() { mobileUISerialOwnerVerify = priorOwnerVerify })
	dataDir := t.TempDir()
	h := &uiHarness{
		t:       t,
		s:       &Server{m: &Manager{dir: dataDir}},
		dataDir: dataDir,
		cf:      newCompanionFake(t),
		uf:      &uiFake{},
	}
	h.png = makeTestPNG(t, 2, 2)
	h.jpeg = makeTestJPEG(t, 2, 2)
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
		var jpegData []byte
		if req.IncludeImage {
			jpegData = h.jpeg
		}
		var pngData []byte
		if req.Screenshot {
			pngData = h.png
		}
		return uiTestPayload(t, req.Nonce, res, pngData, jpegData), nil
	}
	h.adb = &fakeADB{handler: func(_ context.Context, _ string, _ time.Duration, args []string) ([]byte, error) {
		if out, handled, err := h.cf.handle(args); handled {
			return out, err
		}
		return h.uf.handle(args)
	}}
	setFakeADB(t, h.adb)
	// The simulated install must record the embedded artifact's sha256 so the
	// post-install verification succeeds.
	artifact, err := embeddedMobileCompanion()
	if err != nil {
		t.Fatalf("embedded companion: %v", err)
	}
	h.cf.installHashSet = artifact.SHA256
	return h
}

func uiToolCall(t *testing.T, tool actool.CoreTool, args any) (string, bool) {
	t.Helper()
	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatalf("marshal tool input: %v", err)
	}
	res, callErr := tool.Call(context.Background(), json.RawMessage(raw), nil)
	if callErr != nil {
		t.Fatalf("tool Call error: %v", callErr)
	}
	return res.Flatten(), res.IsError
}

func uiJSON(t *testing.T, flat string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(flat), &out); err != nil {
		t.Fatalf("decode tool JSON %q: %v", flat, err)
	}
	return out
}

// observePage runs the observe tool with default arguments.
func (h *uiHarness) observePage() map[string]any {
	h.t.Helper()
	flat, isErr := uiToolCall(h.t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
	})
	if isErr {
		h.t.Fatalf("observe failed: %s", flat)
	}
	return uiJSON(h.t, flat)
}

// action runs the action tool merging base args; returns parsed outcome, raw
// flat text, and whether the tool reported a rejection (IsError).
func (h *uiHarness) action(args map[string]any) (map[string]any, string, bool) {
	h.t.Helper()
	base := map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask}
	for k, v := range args {
		base[k] = v
	}
	flat, isErr := uiToolCall(h.t, h.s.toolMobileUIAction(), base)
	if isErr {
		return nil, flat, true
	}
	return uiJSON(h.t, flat), flat, false
}

func (h *uiHarness) observeSnapshotID() string {
	h.t.Helper()
	page := h.observePage()
	id, _ := page["snapshot_id"].(string)
	if !strings.HasPrefix(id, "ui_snapshot_") {
		h.t.Fatalf("unexpected snapshot id %v", page["snapshot_id"])
	}
	return id
}

// withActionResponder installs an action responder that succeeds and returns
// fingerprint fp-2 with the post-action nodes ("Logged in").
func (h *uiHarness) withActionResponder() {
	h.t.Helper()
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		if req.Action == "" || req.Action == "observe" {
			res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
			var pngData, jpegData []byte
			if req.Screenshot {
				pngData = h.png
			}
			if req.IncludeImage {
				jpegData = h.jpeg
			}
			return uiTestPayload(h.t, req.Nonce, res, pngData, jpegData), nil
		}
		nodes := uiTestNodes(req.Package)
		nodes[0].Text = "Logged in"
		nodes[1].Text = ""
		res := uiTestActionResult(req, "fp-2", nodes)
		var pngData, jpegData []byte
		if req.Screenshot {
			pngData = h.png
		}
		if req.IncludeImage {
			jpegData = h.jpeg
		}
		return uiTestPayload(h.t, req.Nonce, res, pngData, jpegData), nil
	}
}

func TestMobileUIObserveToolEvidenceAndInvocation(t *testing.T) {
	h := newUIHarness(t)
	flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"include_image": true, "limit": 1,
	})
	if isErr {
		t.Fatalf("observe error: %s", flat)
	}
	page := uiJSON(t, flat)
	snapshotID, _ := page["snapshot_id"].(string)
	if !strings.HasPrefix(snapshotID, "ui_snapshot_") || len(snapshotID) != len("ui_snapshot_")+32 {
		t.Fatalf("snapshot_id = %q", snapshotID)
	}
	if evidenceID, _ := page["evidence_id"].(string); evidenceID != snapshotID {
		t.Fatalf("evidence_id = %q, want %q", evidenceID, snapshotID)
	}
	if got, _ := page["package"].(string); got != uiTestPackage {
		t.Fatalf("package = %q", got)
	}
	if got, _ := page["target_package"].(string); got != uiTestPackage {
		t.Fatalf("target_package = %q", got)
	}
	if pd, _ := page["permission_dialog"].(bool); pd {
		t.Fatal("permission_dialog should be false")
	}
	if fp, _ := page["fingerprint"].(string); fp != "fp-1" {
		t.Fatalf("fingerprint = %q", fp)
	}
	nodes, _ := page["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("page nodes = %d, want 1", len(nodes))
	}
	n0, _ := nodes[0].(map[string]any)
	if id, _ := n0["id"].(string); id != "n0" {
		t.Fatalf("node id = %v", n0["id"])
	}
	if text, _ := n0["text"].(string); text != "Log in" {
		t.Fatalf("node text = %v", n0["text"])
	}
	if clickable, _ := n0["clickable"].(bool); !clickable {
		t.Fatalf("node clickable = %v", n0["clickable"])
	}
	if got, _ := page["total"].(float64); got != 2 {
		t.Fatalf("total = %v, want 2 (hidden unlabeled node filtered)", page["total"])
	}
	if more, _ := page["has_more"].(bool); !more {
		t.Fatal("has_more should be true with limit=1 total=2")
	}
	if got, _ := page["next_offset"].(float64); got != 1 {
		t.Fatalf("next_offset = %v", page["next_offset"])
	}
	if cs, _ := page["coordinate_system"].(string); !strings.Contains(cs, "0-1000") {
		t.Fatalf("coordinate_system = %q", cs)
	}
	if notice, _ := page["notice"].(string); !strings.Contains(strings.ToLower(notice), "untrusted") {
		t.Fatalf("notice = %q", notice)
	}
	imageBlock, ok := page["image"].(map[string]any)
	if !ok {
		t.Fatalf("expected inline image block, got %v", page["image"])
	}
	if mt, _ := imageBlock["mimeType"].(string); mt != "image/jpeg" {
		t.Fatalf("image mimeType = %q", mt)
	}
	jpegData, err := base64.StdEncoding.DecodeString(imageBlock["data"].(string))
	if err != nil {
		t.Fatalf("image base64: %v", err)
	}
	if !bytes.Equal(jpegData, h.jpeg) {
		t.Fatal("inline JPEG differs from emitted JPEG")
	}

	// Evidence artifacts exist with matching hashes and 0600 modes.
	jsonPath, _ := page["hierarchy_path"].(string)
	pngPath, _ := page["screenshot_path"].(string)
	if !strings.Contains(jsonPath, filepath.Join("evidence", "device-ui", snapshotID)) {
		t.Fatalf("hierarchy_path = %q", jsonPath)
	}
	if filepath.Dir(jsonPath) != filepath.Dir(pngPath) {
		t.Fatalf("artifacts in different dirs: %q vs %q", jsonPath, pngPath)
	}
	jsonRaw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read result.json: %v", err)
	}
	if page["hierarchy_sha256"] != mobileUISha256Hex(jsonRaw) {
		t.Fatalf("hierarchy sha mismatch")
	}
	pngRaw, err := os.ReadFile(pngPath)
	if err != nil {
		t.Fatalf("read screen.png: %v", err)
	}
	if page["screenshot_sha256"] != mobileUISha256Hex(pngRaw) {
		t.Fatalf("screenshot sha mismatch")
	}
	if !bytes.Equal(pngRaw, h.png) {
		t.Fatal("saved PNG differs from emitted PNG")
	}
	for _, p := range []string{jsonPath, pngPath, filepath.Join(filepath.Dir(pngPath), "screen.jpg")} {
		info, statErr := os.Stat(p)
		if statErr != nil {
			t.Fatalf("missing artifact %s: %v", p, statErr)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode = %o, want 600", p, info.Mode().Perm())
		}
	}
	// result.json is the raw result object (untrusted target text intact).
	var savedResult MobileUIResult
	if err := json.Unmarshal(jsonRaw, &savedResult); err != nil {
		t.Fatalf("result.json is not a UIResult: %v", err)
	}
	if !savedResult.OK || savedResult.TargetPackage != uiTestPackage || len(savedResult.Nodes) != 3 {
		t.Fatalf("result.json content mismatch: %+v", savedResult)
	}

	// Exactly one driver invocation with the companion classpath and fresh nonce.
	calls := h.uf.Calls()
	if len(calls) != 1 {
		t.Fatalf("driver calls = %d, want 1", len(calls))
	}
	call := calls[0]
	wantArgs := []string{
		"shell", "CLASSPATH=" + fakeCompanionAPKPath, "app_process", "/system/bin",
		"--nice-name=baiz-ui-" + call.Request.Nonce, MobileCompanionClassUiRunner,
	}
	if len(call.Args) != len(wantArgs)+1 {
		t.Fatalf("driver argv = %v", call.Args)
	}
	for i := range wantArgs {
		if call.Args[i] != wantArgs[i] {
			t.Fatalf("driver argv[%d] = %q, want %q", i, call.Args[i], wantArgs[i])
		}
	}
	req := call.Request
	if req.Package != uiTestPackage || req.Action != "observe" || !req.Screenshot || !req.IncludeImage {
		t.Fatalf("driver request = %+v", req)
	}
	if !regexp32Hex(req.Nonce) {
		t.Fatalf("driver nonce = %q, want 32 lowercase hex chars", req.Nonce)
	}
	if len(call.Raw) > mobileUIMaxRequestJSON {
		t.Fatalf("request JSON = %d bytes > %d", len(call.Raw), mobileUIMaxRequestJSON)
	}
	// Companion was installed and verified before dispatch.
	if !h.cf.installed || h.cf.installAttempts != 1 {
		t.Fatalf("companion install state: installed=%v attempts=%d", h.cf.installed, h.cf.installAttempts)
	}
	// No destructive adb command anywhere.
	for _, args := range h.adb.Calls() {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "force-stop") || strings.Contains(joined, "uninstall") {
			t.Fatalf("destructive adb command: %q", joined)
		}
	}
}

func regexp32Hex(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func TestMobileUIObserveQueryPaginationAndScreenshotOff(t *testing.T) {
	h := newUIHarness(t)
	// Query is case-insensitive across text/resource_id and keeps original node ids.
	page := uiJSON(t, func() string {
		flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
			"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
			"query": "EMAIL", "offset": 0, "limit": 30,
		})
		if isErr {
			t.Fatalf("query observe error: %s", flat)
		}
		return flat
	}())
	nodes := page["nodes"].([]any)
	if len(nodes) != 1 {
		t.Fatalf("query nodes = %d, want 1", len(nodes))
	}
	if id := nodes[0].(map[string]any)["id"]; id != "n1" {
		t.Fatalf("filtered node id = %v, want n1 (original index preserved)", id)
	}
	// Second page of the unfiltered view.
	page2, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"offset": 1, "limit": 5,
	})
	if isErr {
		t.Fatalf("page2 error: %s", page2)
	}
	p2 := uiJSON(t, page2)
	if got := p2["nodes"].([]any); len(got) != 1 || got[0].(map[string]any)["id"] != "n1" {
		t.Fatalf("page2 nodes = %v", p2["nodes"])
	}
	if more, _ := p2["has_more"].(bool); more {
		t.Fatal("has_more should be false on last page")
	}
	if got, _ := p2["next_offset"].(float64); got != 2 {
		t.Fatalf("next_offset = %v, want 2", p2["next_offset"])
	}
	// A query with no matches returns an empty JSON array, not null.
	emptyFlat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"query": "no-such-node",
	})
	if isErr {
		t.Fatalf("empty query error: %s", emptyFlat)
	}
	if !strings.Contains(emptyFlat, `"nodes":[]`) {
		t.Fatalf("empty page nodes not an empty array: %s", emptyFlat)
	}

	// screenshot=false: no screenshot requested, no screen.png written.
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-noshot")
		return uiTestPayload(t, req.Nonce, res, nil, nil), nil
	}
	flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"screenshot": false,
	})
	if isErr {
		t.Fatalf("screenshot=false observe error: %s", flat)
	}
	pageNoShot := uiJSON(t, flat)
	if got, _ := pageNoShot["screenshot_path"].(string); got != "" {
		t.Fatalf("screenshot_path = %q, want empty", got)
	}
	if _, hasImage := pageNoShot["image"]; hasImage {
		t.Fatal("image block present without include_image")
	}
	dir := filepath.Join(h.dataDir, "evidence", "device-ui", pageNoShot["snapshot_id"].(string))
	if _, err := os.Stat(filepath.Join(dir, "result.json")); err != nil {
		t.Fatalf("result.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "screen.png")); !os.IsNotExist(err) {
		t.Fatalf("screen.png written despite screenshot=false: %v", err)
	}
	last := h.uf.Calls()[len(h.uf.Calls())-1].Request
	if last.Screenshot {
		t.Fatal("driver request had screenshot=true despite screenshot=false")
	}

	// Restore the screenshot-capable responder before the direct exported call.
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
		var jpegData []byte
		if req.IncludeImage {
			jpegData = h.jpeg
		}
		return uiTestPayload(t, req.Nonce, res, h.png, jpegData), nil
	}
	// Exported MobileUIObserve returns the full node list (no pagination) and saves evidence.
	snap, err := h.s.MobileUIObserve(context.Background(), MobileUIObserveInput{
		Serial: uiTestSerial, Package: uiTestPackage, TaskID: uiTestTask, Screenshot: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("MobileUIObserve: %v", err)
	}
	if len(snap.Nodes) != 3 || snap.Nodes[1].ResourceID != "input_email" || snap.ResultRaw == nil {
		t.Fatalf("snapshot = %+v", snap)
	}
	if snap.Screenshot != "screen.png" || snap.ImagePath == "" || snap.ImageSHA256 == "" {
		t.Fatalf("screenshot fields = %+v", snap)
	}
	// include_image + screenshot=false must be rejected before any adb call.
	before := h.adb.CallCount()
	_, isErr = uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"include_image": true, "screenshot": false,
	})
	if !isErr {
		t.Fatal("include_image with screenshot=false accepted")
	}
	if h.adb.CallCount() != before {
		t.Fatal("invalid include_image combination dispatched adb calls")
	}
}

func boolPtr(b bool) *bool { return &b }

func TestMobileUIObserveRejectsBadToolInputs(t *testing.T) {
	h := newUIHarness(t)
	cases := []struct {
		name string
		args map[string]any
	}{
		{"missing serial", map[string]any{"package": uiTestPackage}},
		{"bad serial", map[string]any{"serial": "bad serial!", "package": uiTestPackage}},
		{"missing package", map[string]any{"serial": uiTestSerial}},
		{"bad package", map[string]any{"serial": uiTestSerial, "package": "NotAPackage"}},
		{"limit too high", map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "limit": 81}},
		{"negative offset", map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "offset": -1}},
		{"query too long", map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "query": strings.Repeat("a", 257)}},
	}
	before := h.adb.CallCount()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), tc.args)
			if !isErr {
				t.Fatalf("expected tool error, got %s", flat)
			}
			if flat == "" {
				t.Fatal("empty error text")
			}
		})
	}
	if h.adb.CallCount() != before {
		t.Fatalf("invalid observe inputs dispatched %d adb calls", h.adb.CallCount()-before)
	}
}

func TestMobileUIObserveDriverContractFailures(t *testing.T) {
	failures := []struct {
		name      string
		respond   func(h *uiHarness, req MobileUIRequest) ([]byte, error)
		include   bool
		wantError string
	}{
		{
			name: "missing payload",
			respond: func(_ *uiHarness, _ MobileUIRequest) ([]byte, error) {
				return []byte("no payload here\n"), nil
			},
			wantError: "界面工具未返回确认",
		},
		{
			name: "duplicate payload",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				one := uiTestPayload(h.t, req.Nonce, uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1"), h.png, nil)
				return append(one, []byte("baiz_payload={}\n")...), nil
			},
			wantError: "重复确认",
		},
		{
			name: "wrong nonce",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				return uiTestPayload(h.t, strings.Repeat("0", 32), uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1"), h.png, nil), nil
			},
			wantError: "响应格式无效",
		},
		{
			name: "malformed payload json",
			respond: func(_ *uiHarness, _ MobileUIRequest) ([]byte, error) {
				return []byte("baiz_payload={not-json\n"), nil
			},
			wantError: "响应格式无效",
		},
		{
			name: "driver ok=false rejected",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := MobileUIResult{OK: false, Error: "foreground_outside_task_app_use_launch", ActionDelivered: false}
				return uiTestPayload(h.t, req.Nonce, res, nil, nil), nil
			},
			wantError: "foreground_outside_task_app_use_launch",
		},
		{
			name: "target package mismatch",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Package, res.TargetPackage = "com.other.app", "com.other.app"
				return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
			},
			wantError: "目标与任务不符",
		},
		{
			name: "screenshot marker without png",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = "screen.png"
				return uiTestPayload(h.t, req.Nonce, res, nil, nil), nil
			},
			wantError: "界面截图响应无效",
		},
		{
			name: "unexpected screenshot name",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = "other.png"
				return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
			},
			wantError: "界面截图响应无效",
		},
		{
			name: "garbage png bytes",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = "screen.png"
				return uiTestPayload(h.t, req.Nonce, res, []byte("not a png"), nil), nil
			},
			wantError: "界面截图格式无效",
		},
		{
			name: "oversized png dimensions",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = "screen.png"
				big := makeTestPNG(h.t, 1400, 2)
				return uiTestPayload(h.t, req.Nonce, res, big, nil), nil
			},
			wantError: "尺寸无效",
		},
		{
			name: "include_image without jpeg",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = "screen.png"
				return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
			},
			include:   true,
			wantError: "界面截图响应无效",
		},
		{
			name: "include_image with screenshot error",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Screenshot = ""
				res.ScreenshotError = "screenshot_blocked_or_secure_window"
				return uiTestPayload(h.t, req.Nonce, res, nil, nil), nil
			},
			include:   true,
			wantError: "界面截图响应无效",
		},
		{
			name: "too many nodes",
			respond: func(h *uiHarness, req MobileUIRequest) ([]byte, error) {
				res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
				res.Nodes = make([]MobileUINode, mobileUIMaxNodes+1)
				return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
			},
			wantError: "响应格式无效",
		},
	}
	for _, tc := range failures {
		t.Run(tc.name, func(t *testing.T) {
			h := newUIHarness(t)
			tc := tc
			h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
				return tc.respond(h, req)
			}
			args := map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask}
			if tc.include {
				args["include_image"] = true
			}
			flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), args)
			if !isErr {
				t.Fatalf("expected error containing %q, got %s", tc.wantError, flat)
			}
			if !strings.Contains(flat, tc.wantError) {
				t.Fatalf("error %q does not contain %q", flat, tc.wantError)
			}
			// No evidence directory may be left behind on failed observations.
			entries, _ := os.ReadDir(filepath.Join(h.dataDir, "evidence", "device-ui"))
			if len(entries) != 0 {
				t.Fatalf("failed observe left %d evidence dirs", len(entries))
			}
		})
	}
}

func TestMobileUIObserveTransportFailureKillsOnlyOwnedDriver(t *testing.T) {
	h := newUIHarness(t)
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		h.uf.mu.Lock()
		h.uf.pidReply = "4242\n"
		h.uf.cmdlineReply = mobileUIProcessPrefix + req.Nonce + "\x00com.baiz.capture\x00"
		h.uf.mu.Unlock()
		return nil, fmt.Errorf("exit status 1: adb transport dropped")
	}
	flat, isErr := uiToolCall(t, h.s.toolMobileUIObserve(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
	})
	if !isErr {
		t.Fatalf("expected error, got %s", flat)
	}
	if !strings.Contains(flat, "未返回确认") || !strings.Contains(flat, "操作结果可能未知") {
		t.Fatalf("transport error text = %q", flat)
	}
	if len(h.uf.killLog) != 1 || h.uf.killLog[0] != "4242" {
		t.Fatalf("kill log = %v, want [4242]", h.uf.killLog)
	}
	var sawPidof, sawCmdline, sawKill bool
	for _, args := range h.adb.Calls() {
		joined := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(joined, "shell pidof baiz-ui-"):
			sawPidof = true
		case strings.HasPrefix(joined, "exec-out cat /proc/4242/cmdline"):
			sawCmdline = true
		case joined == "shell kill -TERM 4242":
			sawKill = true
		}
		if strings.Contains(joined, "force-stop") || strings.Contains(joined, "killall") || strings.Contains(joined, "pm clear") {
			t.Fatalf("unsafe cleanup command: %q", joined)
		}
	}
	if !sawPidof || !sawCmdline || !sawKill {
		t.Fatalf("cleanup steps missing: pidof=%v cmdline=%v kill=%v", sawPidof, sawCmdline, sawKill)
	}
	entries, _ := os.ReadDir(filepath.Join(h.dataDir, "evidence", "device-ui"))
	if len(entries) != 0 {
		t.Fatalf("failed observe left %d evidence dirs", len(entries))
	}
}

func TestMobileUIActionTapFreshnessDedupeAndReplay(t *testing.T) {
	h := newUIHarness(t)
	h.withActionResponder()
	snap1 := h.observeSnapshotID()

	input := map[string]any{
		"request_id": "req-1", "snapshot_id": snap1, "node_id": "n0", "action": "tap",
	}
	out, flat, isErr := h.action(input)
	if isErr {
		t.Fatalf("tap error: %s", flat)
	}
	op, _ := out["operation"].(map[string]any)
	if status, _ := op["status"].(string); status != "completed" {
		t.Fatalf("status = %v (raw %s)", op["status"], flat)
	}
	if action, _ := op["action"].(string); action != "tap" {
		t.Fatalf("action = %v", op["action"])
	}
	if before, _ := op["before_snapshot_id"].(string); before != snap1 {
		t.Fatalf("before_snapshot_id = %v, want %s", op["before_snapshot_id"], snap1)
	}
	after, _ := op["after_snapshot_id"].(string)
	if !strings.HasPrefix(after, "ui_snapshot_") || after == snap1 {
		t.Fatalf("after_snapshot_id = %q", after)
	}
	if delivered, _ := out["action_delivered"].(bool); !delivered {
		t.Fatalf("action_delivered = %v", out["action_delivered"])
	}
	if replayed, _ := out["replayed"].(bool); replayed {
		t.Fatal("first action marked replayed")
	}
	opID, _ := op["id"].(string)
	if !strings.HasPrefix(opID, "ui_action_") || len(opID) != len("ui_action_")+32 {
		t.Fatalf("operation id = %q", opID)
	}
	if ev, _ := out["evidence_id"].(string); ev != opID {
		t.Fatalf("evidence_id = %q, want %q", ev, opID)
	}
	obs, ok := out["observation"].(map[string]any)
	if !ok {
		t.Fatalf("missing observation: %v", out)
	}
	if id, _ := obs["snapshot_id"].(string); id != after {
		t.Fatalf("observation snapshot = %v, want %s", obs["snapshot_id"], after)
	}
	if fp, _ := obs["fingerprint"].(string); fp != "fp-2" {
		t.Fatalf("observation fingerprint = %v", obs["fingerprint"])
	}
	obsNodes, _ := obs["nodes"].([]any)
	if len(obsNodes) == 0 {
		t.Fatal("observation has no nodes")
	}
	if text, _ := obsNodes[0].(map[string]any)["text"].(string); text != "Logged in" {
		t.Fatalf("post-action node text = %q", text)
	}

	// Driver request carries the snapshot/node fingerprints that protect against
	// a changed screen between observe and action.
	calls := h.uf.Calls()
	if len(calls) != 2 {
		t.Fatalf("driver calls = %d, want 2 (observe + tap)", len(calls))
	}
	req := calls[1].Request
	if req.Action != "tap" || req.Package != uiTestPackage {
		t.Fatalf("driver request = %+v", req)
	}
	if req.SnapshotFingerprint != "fp-1" {
		t.Fatalf("snapshot_fingerprint = %q", req.SnapshotFingerprint)
	}
	if req.NodePath != "0/0" || req.NodeFingerprint != "fp-node-0" {
		t.Fatalf("node ref = path %q fp %q", req.NodePath, req.NodeFingerprint)
	}
	if req.X != nil || req.Y != nil || req.Text != "" || req.Append {
		t.Fatalf("unexpected tap request fields: %+v", req)
	}
	if !req.Screenshot || req.IncludeImage {
		t.Fatalf("screenshot/include flags = %v/%v", req.Screenshot, req.IncludeImage)
	}
	if req.Nonce == calls[0].Request.Nonce {
		t.Fatal("action reused observe nonce")
	}
	if !regexp32Hex(req.Nonce) {
		t.Fatalf("action nonce = %q", req.Nonce)
	}

	// Replaying the same request_id+arguments returns the recorded outcome and
	// does not invoke the driver again.
	replayOut, replayFlat, replayErr := h.action(input)
	if replayErr {
		t.Fatalf("replay error: %s", replayFlat)
	}
	if replayed, _ := replayOut["replayed"].(bool); !replayed {
		t.Fatal("replay not marked replayed")
	}
	replayOp, _ := replayOut["operation"].(map[string]any)
	if got, _ := replayOp["id"].(string); got != opID {
		t.Fatalf("replayed operation id = %v, want %s", got, opID)
	}
	if got, _ := replayOp["after_snapshot_id"].(string); got != after {
		t.Fatalf("replayed after_snapshot_id = %v, want %s", got, after)
	}
	if got, _ := replayOut["action_delivered"].(bool); !got {
		t.Fatal("replayed action_delivered lost")
	}
	if obs, ok := replayOut["observation"].(map[string]any); !ok || obs["snapshot_id"] != after {
		t.Fatalf("replayed observation missing/wrong: %v", replayOut["observation"])
	}
	if got := len(h.uf.Calls()); got != 2 {
		t.Fatalf("replay invoked driver again: calls = %d, want 2", got)
	}

	// Same request_id with different arguments is refused, never overwritten.
	conflict := map[string]any{
		"request_id": "req-1", "snapshot_id": after, "node_id": "n0", "action": "long_press",
	}
	if _, conflictFlat, conflictErr := h.action(conflict); !conflictErr {
		t.Fatalf("conflicting request_id accepted: %s", conflictFlat)
	} else if !strings.Contains(conflictFlat, "request_id 已用于其他动作") {
		t.Fatalf("conflict error = %q", conflictFlat)
	}

	// Acting on the superseded snapshot is refused; the latest snapshot works.
	stale := map[string]any{"request_id": "req-2", "snapshot_id": snap1, "node_id": "n0", "action": "tap"}
	if _, staleFlat, staleErr := h.action(stale); !staleErr {
		t.Fatalf("stale snapshot accepted: %s", staleFlat)
	} else if !strings.Contains(staleFlat, "只能使用最新观察") {
		t.Fatalf("stale error = %q", staleFlat)
	}
	next := map[string]any{"request_id": "req-3", "snapshot_id": after, "node_id": "n0", "action": "tap"}
	nextOut, nextFlat, nextErr := h.action(next)
	if nextErr {
		t.Fatalf("action on latest snapshot error: %s", nextFlat)
	}
	nextOp, _ := nextOut["operation"].(map[string]any)
	if id, _ := nextOp["id"].(string); id == opID {
		t.Fatalf("new request_id reused prior operation id")
	}
	if got := len(h.uf.Calls()); got != 3 {
		t.Fatalf("driver calls = %d, want 3", got)
	}
	if fp := h.uf.Calls()[2].Request.SnapshotFingerprint; fp != "fp-2" {
		t.Fatalf("second action snapshot_fingerprint = %q, want fp-2", fp)
	}

	// No snapshot at all is refused for an action that needs one.
	mobileUIStores.clearCurrent(mobileUISessionKey(uiTestTask, uiTestSerial))
	if _, noSnapFlat, noSnapErr := h.action(map[string]any{"request_id": "req-4", "action": "back"}); !noSnapErr {
		t.Fatalf("back without snapshot accepted: %s", noSnapFlat)
	} else if !strings.Contains(noSnapFlat, "需要当前运行的有效 snapshot_id") {
		t.Fatalf("missing snapshot error = %q", noSnapFlat)
	}
	// A different task's session cannot use this task's snapshot.
	otherTaskFlat, otherTaskErr := uiToolCall(t, h.s.toolMobileUIAction(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": "task-other",
		"request_id": "req-other", "snapshot_id": nextOp["after_snapshot_id"], "node_id": "n0", "action": "tap",
	})
	if !otherTaskErr || !strings.Contains(otherTaskFlat, "需要当前运行的有效 snapshot_id") {
		t.Fatalf("cross-task snapshot use: isErr=%v text=%s", otherTaskErr, otherTaskFlat)
	}

	// Snapshot TTL: a 61 s old snapshot is refused.
	snapID := h.observeSnapshotID()
	key := mobileUISessionKey(uiTestTask, uiTestSerial)
	mobileUIStores.mu.Lock()
	sess := mobileUIStores.sessionLocked(key)
	cur := sess.snapshots[sess.current]
	cur.created = time.Now().Add(-(mobileUISnapshotTTL + time.Second))
	mobileUIStores.mu.Unlock()
	if _, expFlat, expErr := h.action(map[string]any{
		"request_id": "req-expired", "snapshot_id": snapID, "node_id": "n0", "action": "tap",
	}); !expErr || !strings.Contains(expFlat, "超过60秒") {
		t.Fatalf("expired snapshot: isErr=%v text=%s", expErr, expFlat)
	}
}

func TestMobileUIActionInputValidationAndText(t *testing.T) {
	h := newUIHarness(t)
	h.withActionResponder()
	snap1 := h.observeSnapshotID()

	// input with node ref + text reaches the driver with node fingerprints.
	out, flat, isErr := h.action(map[string]any{
		"request_id": "in-1", "snapshot_id": snap1, "node_id": "n1", "action": "input",
		"text": "hello@example.com",
	})
	if isErr {
		t.Fatalf("input error: %s", flat)
	}
	snap2 := out["observation"].(map[string]any)["snapshot_id"].(string)
	req := h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.Action != "input" || req.Text != "hello@example.com" || req.Append {
		t.Fatalf("input request = %+v", req)
	}
	if req.NodePath != "0/1" || req.NodeFingerprint != "fp-node-1" || req.SnapshotFingerprint != "fp-1" {
		t.Fatalf("input node/snapshot refs = %q/%q/%q", req.NodePath, req.NodeFingerprint, req.SnapshotFingerprint)
	}
	if req.X != nil || req.Y != nil {
		t.Fatalf("input request unexpectedly carried coords: %+v", req)
	}

	// Explicit empty text clears the field and is still a valid input.
	out, flat, isErr = h.action(map[string]any{
		"request_id": "in-2", "snapshot_id": snap2, "node_id": "n1", "action": "input", "text": "",
	})
	if isErr {
		t.Fatalf("clear-input error: %s", flat)
	}
	snap3 := out["observation"].(map[string]any)["snapshot_id"].(string)
	req = h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.Action != "input" || req.Text != "" {
		t.Fatalf("clear input request = %+v", req)
	}

	// append=true passes through; the driver enforces password restrictions.
	out, flat, isErr = h.action(map[string]any{
		"request_id": "in-3", "snapshot_id": snap3, "node_id": "n1", "action": "input",
		"text": "-more", "append": true,
	})
	if isErr {
		t.Fatalf("append input error: %s", flat)
	}
	snap4 := out["observation"].(map[string]any)["snapshot_id"].(string)
	req = h.uf.Calls()[len(h.uf.Calls())-1].Request
	if !req.Append || req.Text != "-more" {
		t.Fatalf("append request = %+v", req)
	}

	// Make n3 a scrollable node so the direction check (not the node check) is
	// reached for the bad-direction case.
	mobileUIStores.mu.Lock()
	curSnap := mobileUIStores.sessionLocked(mobileUISessionKey(uiTestTask, uiTestSerial)).snapshots[snap4]
	curSnap.Nodes = append(curSnap.Nodes, MobileUINode{
		Path: "0/3", Fingerprint: "fp-node-3", Package: uiTestPackage, Class: "android.widget.ListView",
		Bounds: [4]int{0, 0, 100, 100}, CenterX: 500, CenterY: 500, Scrollable: true, Enabled: true,
	})
	mobileUIStores.mu.Unlock()

	// Validation errors must be rejected before dispatch.
	before := h.uf.Calls()
	rejections := []struct {
		name       string
		args       map[string]any
		wantSubstr string
	}{
		{"input without node", map[string]any{"request_id": "bad-1", "snapshot_id": snap4, "action": "input", "text": "x"}, "必须指定"},
		{"input without text", map[string]any{"request_id": "bad-2", "snapshot_id": snap4, "node_id": "n1", "action": "input"}, "必须明确提供 text"},
		{"input on non-editable node", map[string]any{"request_id": "bad-3", "snapshot_id": snap4, "node_id": "n0", "action": "input", "text": "x"}, "可编辑控件"},
		{"input text too long", map[string]any{"request_id": "bad-4", "snapshot_id": snap4, "node_id": "n1", "action": "input", "text": strings.Repeat("a", 2049)}, "too long"},
		{"tap coord too high", map[string]any{"request_id": "bad-5", "snapshot_id": snap4, "action": "tap", "x": 1001, "y": 500}, "0–1000"},
		{"tap coord negative", map[string]any{"request_id": "bad-6", "snapshot_id": snap4, "action": "tap", "x": -1, "y": 500}, "0–1000"},
		{"tap without node or coords", map[string]any{"request_id": "bad-7", "snapshot_id": snap4, "action": "tap"}, "node_id 或坐标"},
		{"swipe missing end", map[string]any{"request_id": "bad-8", "snapshot_id": snap4, "action": "swipe", "x": 10, "y": 10, "to_x": 20}, "起点和终点"},
		{"swipe duration short", map[string]any{"request_id": "bad-9", "snapshot_id": snap4, "action": "swipe", "x": 10, "y": 10, "to_x": 20, "to_y": 20, "duration_ms": 50}, "100–1200"},
		{"swipe duration long", map[string]any{"request_id": "bad-10", "snapshot_id": snap4, "action": "swipe", "x": 10, "y": 10, "to_x": 20, "to_y": 20, "duration_ms": 1201}, "100–1200"},
		{"scroll bad direction", map[string]any{"request_id": "bad-11", "snapshot_id": snap4, "node_id": "n3", "action": "scroll", "direction": "sideways"}, "forward 或 backward"},
		{"scroll non-scrollable node", map[string]any{"request_id": "bad-12", "snapshot_id": snap4, "node_id": "n0", "action": "scroll", "direction": "forward"}, "可滚动控件"},
		{"scroll without node", map[string]any{"request_id": "bad-13", "snapshot_id": snap4, "action": "scroll", "direction": "forward"}, "必须指定 node_id"},
		{"node out of range", map[string]any{"request_id": "bad-14", "snapshot_id": snap4, "node_id": "n99", "action": "tap"}, "不属于当前快照"},
		{"node not an n-id", map[string]any{"request_id": "bad-15", "snapshot_id": snap4, "node_id": "x0", "action": "tap"}, "不属于当前快照"},
		{"unknown action", map[string]any{"request_id": "bad-16", "snapshot_id": snap4, "action": "longclick"}, "不支持"},
		{"invalid request id", map[string]any{"request_id": "has space", "snapshot_id": snap4, "action": "tap", "node_id": "n0"}, "request_id"},
		{"invalid package", map[string]any{"request_id": "bad-17", "package": "bad", "snapshot_id": snap4, "action": "tap", "node_id": "n0"}, "package"},
		{"invalid serial", map[string]any{"request_id": "bad-18", "serial": "bad serial!", "snapshot_id": snap4, "action": "tap", "node_id": "n0"}, "serial"},
	}
	for _, tc := range rejections {
		t.Run(tc.name, func(t *testing.T) {
			_, flat, isErr := h.action(tc.args)
			if !isErr {
				t.Fatalf("expected rejection, got %s", flat)
			}
			if !strings.Contains(flat, tc.wantSubstr) {
				t.Fatalf("error %q does not contain %q", flat, tc.wantSubstr)
			}
		})
	}
	if len(h.uf.Calls()) != len(before) {
		t.Fatalf("rejected actions dispatched driver calls: %d -> %d", len(before), len(h.uf.Calls()))
	}

	// Back/enter require a current snapshot and carry its fingerprint only.
	out, flat, isErr = h.action(map[string]any{"request_id": "back-1", "snapshot_id": snap4, "action": "back"})
	if isErr {
		t.Fatalf("back error: %s", flat)
	}
	backSnap := out["observation"].(map[string]any)["snapshot_id"].(string)
	req = h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.Action != "back" || req.SnapshotFingerprint != "fp-2" || req.NodePath != "" || req.NodeFingerprint != "" {
		t.Fatalf("back request = %+v", req)
	}
	out, flat, isErr = h.action(map[string]any{"request_id": "enter-1", "snapshot_id": backSnap, "action": "enter"})
	if isErr {
		t.Fatalf("enter error: %s", flat)
	}
	enterSnap := out["observation"].(map[string]any)["snapshot_id"].(string)
	req = h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.Action != "enter" || req.SnapshotFingerprint != "fp-2" {
		t.Fatalf("enter request = %+v", req)
	}

	// Direct exported call with invalid UTF-8 text is rejected (JSON cannot carry it).
	bad := "\xff\xfe"
	if _, err := h.s.MobileUIAction(context.Background(), MobileUIActionInput{
		Serial: uiTestSerial, TaskID: uiTestTask, Package: uiTestPackage, RequestID: "utf8-1",
		SnapshotID: enterSnap, NodeID: "n1", Action: "input", Text: &bad,
	}); err == nil || !strings.Contains(err.Error(), "UTF-8") {
		t.Fatalf("invalid UTF-8 text error = %v", err)
	}

	// launch works without any current snapshot and sends no snapshot ref.
	mobileUIStores.clearCurrent(mobileUISessionKey(uiTestTask, uiTestSerial))
	out, flat, isErr = h.action(map[string]any{"request_id": "launch-1", "action": "launch"})
	if isErr {
		t.Fatalf("launch error: %s", flat)
	}
	if op, _ := out["operation"].(map[string]any); op["status"] != "completed" {
		t.Fatalf("launch status = %v", op["status"])
	}
	req = h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.Action != "launch" || req.SnapshotFingerprint != "" || req.NodePath != "" {
		t.Fatalf("launch request = %+v", req)
	}

	// open_url: browser-only, http(s) only, no userinfo, bounded length; no snapshot needed.
	openCases := []struct {
		name       string
		pkg        string
		url        string
		wantErr    string
		wantDriver bool
	}{
		{"non-browser rejected", uiTestPackage, "https://example.com/path", "受控浏览器", false},
		{"javascript rejected", "com.android.chrome", "javascript:alert(1)", "invalid open_url", false},
		{"userinfo rejected", "com.android.chrome", "https://user:pass@example.com/", "userinfo", false},
		{"too long rejected", "com.android.chrome", "https://example.com/" + strings.Repeat("a", 1024), "too long", false},
		{"relative rejected", "com.android.chrome", "relative/path", "invalid open_url", false},
		{"browser https accepted", "com.android.chrome", "https://example.com/path?q=1", "", true},
	}
	for i, tc := range openCases {
		t.Run("open_url/"+tc.name, func(t *testing.T) {
			args := map[string]any{"request_id": fmt.Sprintf("open-%d", i), "package": tc.pkg, "action": "open_url", "url": tc.url}
			_, flat, isErr := h.action(args)
			if tc.wantErr != "" {
				if !isErr || !strings.Contains(flat, tc.wantErr) {
					t.Fatalf("isErr=%v flat=%s want %q", isErr, flat, tc.wantErr)
				}
				return
			}
			if isErr {
				t.Fatalf("open_url error: %s", flat)
			}
			req := h.uf.Calls()[len(h.uf.Calls())-1].Request
			if req.Action != "open_url" || req.Package != "com.android.chrome" || req.URL != tc.url {
				t.Fatalf("open_url request = %+v", req)
			}
			if req.SnapshotFingerprint != "" || req.NodePath != "" {
				t.Fatalf("open_url carried snapshot refs: %+v", req)
			}
		})
	}
}

func TestMobileUIActionConfirmationErrorAndUncertainNoReplay(t *testing.T) {
	h := newUIHarness(t)
	h.withActionResponder()
	snap1 := h.observeSnapshotID()

	// Driver reports ok=false, action_delivered=false (e.g. stale node ref).
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		if req.Action == "observe" {
			res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
			return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
		}
		res := MobileUIResult{OK: false, Error: "stale_node_refresh_required", ActionDelivered: false}
		return uiTestPayload(h.t, req.Nonce, res, nil, nil), nil
	}
	input := map[string]any{"request_id": "uncertain-1", "snapshot_id": snap1, "node_id": "n0", "action": "tap"}
	out, flat, isErr := h.action(input)
	if isErr {
		t.Fatalf("dispatched uncertain action must return an outcome, not a tool error: %s", flat)
	}
	op, _ := out["operation"].(map[string]any)
	if status, _ := op["status"].(string); status != "uncertain" {
		t.Fatalf("status = %v", op["status"])
	}
	if delivered, _ := out["action_delivered"].(bool); delivered {
		t.Fatal("action_delivered should be false")
	}
	errText, _ := op["error"].(string)
	if !strings.Contains(errText, "stale_node_refresh_required") || !strings.Contains(errText, "不要重放") {
		t.Fatalf("uncertain error = %q", errText)
	}
	if _, hasObs := out["observation"]; hasObs {
		t.Fatal("uncertain action must not carry an observation")
	}
	if len(h.uf.Calls()) != 2 {
		t.Fatalf("driver calls = %d, want 2", len(h.uf.Calls()))
	}

	// Replaying the same request does not re-dispatch and preserves uncertainty.
	replay, replayFlat, replayErr := h.action(input)
	if replayErr {
		t.Fatalf("replay error: %s", replayFlat)
	}
	if replayed, _ := replay["replayed"].(bool); !replayed {
		t.Fatal("uncertain replay not marked replayed")
	}
	if n := len(h.uf.Calls()); n != 2 {
		t.Fatalf("uncertain replay re-dispatched driver: calls = %d", n)
	}
	if op2, _ := replay["operation"].(map[string]any); op2["status"] != "uncertain" {
		t.Fatalf("replay lost uncertain status: %v", op2["status"])
	}

	// Driver delivered the action but could not observe afterwards: uncertain
	// with action_delivered=true, and no "do not replay" tail (the action did
	// land), yet it is still never replayed automatically.
	snap2 := h.observeSnapshotID()
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		if req.Action == "observe" {
			res := uiTestObserveResult(req, uiTestNodes(req.Package), "fp-1")
			return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
		}
		res := MobileUIResult{OK: false, Error: "invalid_window_bounds", ActionDelivered: true}
		return uiTestPayload(h.t, req.Nonce, res, nil, nil), nil
	}
	out, flat, isErr = h.action(map[string]any{"request_id": "uncertain-2", "snapshot_id": snap2, "node_id": "n0", "action": "tap"})
	if isErr {
		t.Fatalf("delivered-but-unobserved action should return outcome: %s", flat)
	}
	if delivered, _ := out["action_delivered"].(bool); !delivered {
		t.Fatal("action_delivered should be true")
	}
	op, _ = out["operation"].(map[string]any)
	errText, _ = op["error"].(string)
	if !strings.Contains(errText, "invalid_window_bounds") {
		t.Fatalf("error = %q", errText)
	}
	if strings.Contains(errText, "不要重放") {
		t.Fatalf("delivered action error should not say do-not-replay: %q", errText)
	}
	if status, _ := op["status"].(string); status != "uncertain" {
		t.Fatalf("status = %v", status)
	}
	callsAfter := len(h.uf.Calls())
	replay2, _, replay2Err := h.action(map[string]any{"request_id": "uncertain-2", "snapshot_id": snap2, "node_id": "n0", "action": "tap"})
	if replay2Err {
		t.Fatal("replay2 rejected")
	}
	if got := len(h.uf.Calls()); got != callsAfter {
		t.Fatalf("delivered-uncertain replay re-dispatched: %d -> %d", callsAfter, got)
	}
	if delivered, _ := replay2["action_delivered"].(bool); !delivered {
		t.Fatal("replay lost action_delivered=true")
	}

	// Transport failure: outcome uncertain, delivered=false, stale driver killed,
	// no replay, no force-stop.
	snap3 := h.observeSnapshotID()
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		h.uf.mu.Lock()
		h.uf.pidReply = "5150\n"
		h.uf.cmdlineReply = mobileUIProcessPrefix + req.Nonce + "\x00com.baiz.capture\x00"
		h.uf.mu.Unlock()
		return nil, fmt.Errorf("adb command timed out")
	}
	out, flat, isErr = h.action(map[string]any{"request_id": "uncertain-3", "snapshot_id": snap3, "node_id": "n0", "action": "tap"})
	if isErr {
		t.Fatalf("transport failure should return outcome: %s", flat)
	}
	op, _ = out["operation"].(map[string]any)
	if status, _ := op["status"].(string); status != "uncertain" {
		t.Fatalf("transport uncertain status = %v", op["status"])
	}
	if delivered, _ := out["action_delivered"].(bool); delivered {
		t.Fatal("transport failure must not claim delivered")
	}
	errText, _ = op["error"].(string)
	if !strings.Contains(errText, "未返回确认") || !strings.Contains(errText, "不要重放") {
		t.Fatalf("transport uncertain error = %q", errText)
	}
	if len(h.uf.killLog) != 1 || h.uf.killLog[0] != "5150" {
		t.Fatalf("transport failure kill log = %v", h.uf.killLog)
	}
	for _, args := range h.adb.Calls() {
		joined := strings.Join(args, " ")
		if strings.Contains(joined, "force-stop") || strings.Contains(joined, "pm clear") || strings.Contains(joined, "uninstall") {
			t.Fatalf("unsafe command: %q", joined)
		}
	}
	callsAfter = len(h.uf.Calls())
	replay3, _, replay3Err := h.action(map[string]any{"request_id": "uncertain-3", "snapshot_id": snap3, "node_id": "n0", "action": "tap"})
	if replay3Err {
		t.Fatal("replay3 rejected")
	}
	if got := len(h.uf.Calls()); got != callsAfter {
		t.Fatalf("transport-uncertain replay re-dispatched driver")
	}
	if replayed, _ := replay3["replayed"].(bool); !replayed {
		t.Fatal("transport-uncertain replay not marked")
	}
}

func TestMobileUIActionLimitAndPreDispatchCompanionFailure(t *testing.T) {
	h := newUIHarness(t)
	h.withActionResponder()
	snap := h.observeSnapshotID()
	key := mobileUISessionKey(uiTestTask, uiTestSerial)

	// Session action cap: 200 dispatched actions per task/serial session.
	mobileUIStores.mu.Lock()
	mobileUIStores.sessionLocked(key).actionCount = mobileUIMaxActions
	mobileUIStores.mu.Unlock()
	before := len(h.uf.Calls())
	flat, isErr := uiToolCall(t, h.s.toolMobileUIAction(), map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask,
		"request_id": "cap-1", "snapshot_id": snap, "node_id": "n0", "action": "tap",
	})
	if !isErr || !strings.Contains(flat, "已达200次") {
		t.Fatalf("action cap: isErr=%v flat=%s", isErr, flat)
	}
	if len(h.uf.Calls()) != before {
		t.Fatal("capped action dispatched driver")
	}
	mobileUIStores.mu.Lock()
	mobileUIStores.sessionLocked(key).actionCount = 0
	mobileUIStores.mu.Unlock()

	// Companion setup failure before dispatch is a clean rejection: request_id
	// stays reusable and no driver process is launched.
	h.cf.installed = false
	h.cf.installFailText = "Failure [INSTALL_FAILED_INTERNAL_ERROR: simulated]"
	args := map[string]any{"request_id": "retry-after-fix", "snapshot_id": snap, "node_id": "n0", "action": "tap"}
	_, badFlat, badErr := h.action(args)
	if !badErr || !strings.Contains(badFlat, "设备助手未就绪，未派发界面动作") {
		t.Fatalf("pre-dispatch companion failure: isErr=%v flat=%s", badErr, badFlat)
	}
	if len(h.uf.Calls()) != before {
		t.Fatal("pre-dispatch companion failure launched UI driver")
	}
	// Same request_id works after the companion install is repaired.
	h.cf.installFailText = ""
	out, okFlat, okErr := h.action(args)
	if okErr {
		t.Fatalf("retry after companion repair error: %s", okFlat)
	}
	if op, _ := out["operation"].(map[string]any); op["status"] != "completed" {
		t.Fatalf("retry status = %v", op["status"])
	}
	if len(h.uf.Calls()) != before+1 {
		t.Fatalf("retry driver calls = %d, want %d", len(h.uf.Calls()), before+1)
	}

	// Tool-level invalid inputs never reach the driver.
	before = len(h.uf.Calls())
	for _, bad := range []map[string]any{
		{"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask, "request_id": "x", "action": "observe"},
		{"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask, "request_id": "x", "action": "tap", "snapshot_id": snap, "node_id": "n0", "limit": 81},
		{"serial": uiTestSerial, "package": uiTestPackage, "task_id": uiTestTask, "request_id": "x", "action": "tap", "snapshot_id": snap, "node_id": "n0", "include_image": true, "screenshot": false},
	} {
		if _, flat, isErr := h.action(bad); !isErr {
			t.Fatalf("invalid tool input accepted: %v -> %s", bad, flat)
		}
	}
	if len(h.uf.Calls()) != before {
		t.Fatal("invalid action inputs dispatched driver")
	}
}

func TestMobileUIPermissionDialogObservationAndTap(t *testing.T) {
	h := newUIHarness(t)
	dialogNodes := []MobileUINode{{
		Path: "0/0", Fingerprint: "fp-allow", Package: "com.android.permissioncontroller",
		Class: "android.widget.Button", ResourceID: "com.android.permissioncontroller:id/permission_allow_button",
		Text: "While using the app", Bounds: [4]int{10, 200, 300, 260}, CenterX: 500, CenterY: 800,
		Clickable: true, Enabled: true,
	}}
	h.uf.respond = func(req MobileUIRequest) ([]byte, error) {
		if req.Action == "" || req.Action == "observe" {
			res := MobileUIResult{
				OK: true, Package: "com.android.permissioncontroller", TargetPackage: req.Package,
				PermissionDialog: true, Bounds: [4]int{0, 0, 100, 300}, DisplayWidth: 1080, DisplayHeight: 2400,
				Fingerprint: "fp-dialog", Nodes: dialogNodes, Screenshot: "screen.png", ImageWidth: 2, ImageHeight: 2,
			}
			return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
		}
		res := uiTestActionResult(req, "fp-after-dialog", uiTestNodes(req.Package))
		return uiTestPayload(h.t, req.Nonce, res, h.png, nil), nil
	}
	page := h.observePage()
	if pd, _ := page["permission_dialog"].(bool); !pd {
		t.Fatalf("permission_dialog = %v", page["permission_dialog"])
	}
	if pkg, _ := page["package"].(string); pkg != "com.android.permissioncontroller" {
		t.Fatalf("page package = %q", pkg)
	}
	if tgt, _ := page["target_package"].(string); tgt != uiTestPackage {
		t.Fatalf("page target_package = %q", tgt)
	}
	snapID := page["snapshot_id"].(string)
	// A tap on the permission dialog node is allowed: the driver permits nodes
	// outside the target package only while permission_dialog is true.
	out, flat, isErr := h.action(map[string]any{
		"request_id": "allow-1", "snapshot_id": snapID, "node_id": "n0", "action": "tap",
	})
	if isErr {
		t.Fatalf("dialog tap error: %s", flat)
	}
	if op, _ := out["operation"].(map[string]any); op["status"] != "completed" {
		t.Fatalf("dialog tap status = %v", op["status"])
	}
	req := h.uf.Calls()[len(h.uf.Calls())-1].Request
	if req.SnapshotFingerprint != "fp-dialog" || req.NodePath != "0/0" || req.NodeFingerprint != "fp-allow" {
		t.Fatalf("dialog tap request = %+v", req)
	}
}

func TestMobileUIAllowsActionsOnNewSnapshotAfterAction(t *testing.T) {
	// A quick end-to-end loop: tap -> after snapshot -> swipe on after snapshot
	// -> after snapshot -> scroll on the new snapshot; each carries the latest
	// fingerprint, proving freshness updates after every action.
	h := newUIHarness(t)
	h.withActionResponder()
	snap := h.observeSnapshotID()
	steps := []struct {
		id      string
		args    map[string]any
		wantReq string
	}{
		{"step-tap", map[string]any{"node_id": "n0", "action": "tap"}, "tap"},
		{"step-swipe", map[string]any{"action": "swipe", "x": 100, "y": 900, "to_x": 100, "to_y": 100, "duration_ms": 400}, "swipe"},
		{"step-back", map[string]any{"action": "back"}, "back"},
	}
	for _, st := range steps {
		args := map[string]any{"request_id": st.id, "snapshot_id": snap}
		for k, v := range st.args {
			args[k] = v
		}
		out, flat, isErr := h.action(args)
		if isErr {
			t.Fatalf("%s error: %s", st.id, flat)
		}
		obs := out["observation"].(map[string]any)
		snap = obs["snapshot_id"].(string)
		req := h.uf.Calls()[len(h.uf.Calls())-1].Request
		if req.Action != st.wantReq {
			t.Fatalf("%s request action = %q", st.id, req.Action)
		}
		if req.SnapshotFingerprint == "" {
			t.Fatalf("%s missing snapshot fingerprint", st.id)
		}
	}
	if len(h.uf.Calls()) != 4 {
		t.Fatalf("driver calls = %d, want 4", len(h.uf.Calls()))
	}
}

// A run-context task owns the UI session: a mismatching explicit task_id must
// be rejected before any driver/companion call, and an omitted task_id binds to
// the run's task instead of an unowned serial session.
func TestMobileUITaskIDMustMatchRunContext(t *testing.T) {
	h := newUIHarness(t)
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 42})
	raw, _ := json.Marshal(map[string]any{"serial": uiTestSerial, "package": uiTestPackage, "task_id": "7"})
	res, err := h.s.toolMobileUIObserve().Call(ctx, raw, nil)
	if err != nil || !strings.Contains(res.Flatten(), "must match the current run's task 42") {
		t.Fatalf("mismatching observe task_id = err=%v res=%s", err, res.Flatten())
	}
	if len(h.uf.Calls()) != 0 {
		t.Fatalf("mismatching observe still invoked driver: %d calls", len(h.uf.Calls()))
	}
	// Omitted task_id is bound to the run's task (42), not a serial-only session.
	raw, _ = json.Marshal(map[string]any{"serial": uiTestSerial, "package": uiTestPackage})
	res, err = h.s.toolMobileUIObserve().Call(ctx, raw, nil)
	if err != nil || res.IsError {
		t.Fatalf("observe with run task failed: err=%v res=%s", err, res.Flatten())
	}
	page := uiJSON(t, res.Flatten())
	snap, _ := page["snapshot_id"].(string)
	if snap == "" {
		t.Fatalf("observe returned no snapshot: %s", res.Flatten())
	}
	if mobileUIStores.currentSnapshot("task:42:"+uiTestSerial) == nil {
		t.Fatal("observe with run task did not use the run task's session")
	}
	// The same mismatch is rejected on action before snapshot/dedupe handling.
	raw, _ = json.Marshal(map[string]any{
		"serial": uiTestSerial, "package": uiTestPackage, "task_id": "43",
		"request_id": "req-cross", "snapshot_id": snap, "node_id": "n0", "action": "tap",
	})
	res, err = h.s.toolMobileUIAction().Call(ctx, raw, nil)
	if err != nil || !strings.Contains(res.Flatten(), "must match the current run's task 42") {
		t.Fatalf("mismatching action task_id = err=%v res=%s", err, res.Flatten())
	}
	if len(h.uf.Calls()) != 1 {
		t.Fatalf("mismatching action invoked driver: calls=%d", len(h.uf.Calls()))
	}
}
