package browser

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestObscuraCDPLiveControllerCapabilityFrameAndControls(t *testing.T) {
	fake := newFakeCDPServer(t, "cdp-live-bearer", false)
	backend, err := NewObscuraCDP(fake.srv.URL)
	if err != nil {
		t.Fatalf("NewObscuraCDP: %v", err)
	}
	lease := newBrowserTestLease(t)
	session, err := backend.Start(context.Background(), SessionConfig{Lease: lease, BearerCDP: "cdp-live-bearer"})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer session.Close(context.Background())
	caps := session.Capabilities()
	if !caps.StorageState || !caps.LiveControl {
		t.Fatalf("capabilities = %+v, want storage + live control", caps)
	}
	lc, ok := session.(LiveController)
	if !ok {
		t.Fatal("Obscura CDP session does not implement LiveController")
	}
	frame, err := lc.CaptureFrame(context.Background())
	if err != nil {
		t.Fatalf("CaptureFrame: %v", err)
	}
	if frame.MIME != "image/jpeg" || frame.Width != 8 || frame.Height != 6 || len(frame.Data) == 0 {
		t.Fatalf("frame = mime %q %dx%d bytes %d", frame.MIME, frame.Width, frame.Height, len(frame.Data))
	}
	if frame.CapturedAt.IsZero() {
		t.Fatal("frame captured_at is zero")
	}
	// A live frame is transient: no file may be written into the artifact root.
	if entries, _ := os.ReadDir(lease.ArtifactRoot); len(entries) != 0 {
		t.Fatalf("live frame wrote artifacts: %v", entries)
	}

	actions := []ControlAction{
		{Kind: "click", X: 4, Y: 3, Button: "left"},
		{Kind: "type", Text: "secret-operator-input"},
		{Kind: "key", Key: "Enter"},
		{Kind: "scroll", DX: 0, DY: 120},
		{Kind: "back"},
		{Kind: "forward"},
		{Kind: "reload"},
		{Kind: "navigate", URL: "https://scope.test/after-operator"},
	}
	for _, action := range actions {
		if err := lc.Control(context.Background(), action); err != nil {
			t.Fatalf("Control(%s): %v", action.Kind, err)
		}
	}
	fake.mu.Lock()
	calls := append([]map[string]any(nil), fake.inputCalls...)
	fake.mu.Unlock()
	// click = mousePressed + mouseReleased; type = insertText; key = keyDown + keyUp.
	// scroll/back/forward use Runtime.evaluate and reload uses Page.reload.
	if len(calls) != 5 {
		t.Fatalf("input calls = %d, want 5: %#v", len(calls), calls)
	}
	if calls[0]["method"] != "Input.dispatchMouseEvent" || calls[1]["method"] != "Input.dispatchMouseEvent" {
		t.Fatalf("click calls = %#v", calls[:2])
	}
	if calls[2]["method"] != "Input.insertText" {
		t.Fatalf("type call = %#v", calls[2])
	}
	if calls[3]["method"] != "Input.dispatchKeyEvent" || calls[4]["method"] != "Input.dispatchKeyEvent" {
		t.Fatalf("key calls = %#v", calls[3:])
	}
	// No input error may echo the typed secret.
	for _, action := range []ControlAction{{Kind: "type", Text: ""}, {Kind: "navigate", URL: "javascript:alert(1)"}, {Kind: "click", X: -1, Y: 0}, {Kind: "scroll", DX: 100000, DY: 0}} {
		err := lc.Control(context.Background(), action)
		if !errors.Is(err, ErrLiveControlInvalid) {
			t.Fatalf("Control(%s) err = %v, want ErrLiveControlInvalid", action.Kind, err)
		}
		if strings.Contains(err.Error(), "javascript") || strings.Contains(err.Error(), "secret") {
			t.Fatalf("control error leaked operator input: %v", err)
		}
	}
}

func TestControlModifiersAndKeyIdentity(t *testing.T) {
	for _, modifiers := range []int{0, 1, 2, 4, 8, 15} {
		if err := validateControlAction(ControlAction{Kind: "key", Key: "Tab", Modifiers: modifiers}); err != nil {
			t.Fatalf("modifiers %d rejected: %v", modifiers, err)
		}
	}
	for _, modifiers := range []int{-1, 16, 99} {
		if err := validateControlAction(ControlAction{Kind: "click", X: 1, Y: 1, Modifiers: modifiers}); !errors.Is(err, ErrLiveControlInvalid) {
			t.Fatalf("modifiers %d err = %v, want ErrLiveControlInvalid", modifiers, err)
		}
	}
	cases := map[string]struct {
		code string
		vk   int
	}{
		"a":   {"KeyA", 65},
		"Z":   {"KeyZ", 90},
		"7":   {"Digit7", 55},
		"Tab": {"Tab", 9},
	}
	for key, want := range cases {
		code, vk, ok := cdpKeyIdentity(key)
		if !ok || code != want.code || vk != want.vk {
			t.Fatalf("cdpKeyIdentity(%q) = %q, %d, %v; want %q, %d, true", key, code, vk, ok, want.code, want.vk)
		}
	}
}

func TestCheckpointEnvelopeV2RoundTripAndV1Compatibility(t *testing.T) {
	root := t.TempDir()
	prov := checkpointProvenance{LeaseID: 7, TaskID: 3, Engine: ObscuraCDPEngine}
	v2 := checkpointEnvelope{
		Version: checkpointVersion, LeaseID: 7, TaskID: 3, Engine: ObscuraCDPEngine,
		Seq: 1, CreatedAt: time.Now().UTC(), StorageState: json.RawMessage(`{"cookies":[],"origins":[]}`),
		PageURL: "https://scope.test/login", TakeoverID: 12, Operator: "obsidra",
	}
	if err := writeCheckpointFile(root, v2); err != nil {
		t.Fatalf("write v2: %v", err)
	}
	got, err := readCheckpointFile(root, 1, prov)
	if err != nil {
		t.Fatalf("read v2: %v", err)
	}
	if got.Version != 2 || got.PageURL != v2.PageURL || got.TakeoverID != 12 || got.Operator != "obsidra" {
		t.Fatalf("v2 round-trip = %+v", got)
	}
	seq, env, skipped, err := newestCheckpointEnvelope(root, prov)
	if err != nil || seq != 1 || env.PageURL != v2.PageURL || len(skipped) != 0 {
		t.Fatalf("newestCheckpointEnvelope = %d %+v %v %v", seq, env, skipped, err)
	}
	// A legacy version-1 file remains readable (with empty new provenance).
	v1 := checkpointEnvelope{Version: 1, LeaseID: 7, TaskID: 3, Engine: ObscuraCDPEngine, Seq: 2, CreatedAt: time.Now().UTC(), StorageState: json.RawMessage(`{"cookies":[],"origins":[]}`)}
	if err := writeCheckpointFile(root, v1); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	legacy, err := readCheckpointFile(root, 2, prov)
	if err != nil || legacy.Version != 1 || legacy.PageURL != "" {
		t.Fatalf("v1 read = %+v, %v", legacy, err)
	}
	// Unsupported version is rejected, not silently restored.
	bad := v2
	bad.Version = 99
	bad.Seq = 3
	if err := writeCheckpointFile(root, bad); err != nil {
		t.Fatalf("write bad: %v", err)
	}
	if _, err := readCheckpointFile(root, 3, prov); err == nil {
		t.Fatal("unsupported checkpoint version was accepted")
	}
	// File permissions stay protected (0600) and content carries page URL.
	info, err := os.Stat(filepath.Join(checkpointDirPath(root), "1.json"))
	if err != nil {
		t.Fatalf("stat checkpoint: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("checkpoint mode = %v, want 0600", info.Mode().Perm())
	}
}
