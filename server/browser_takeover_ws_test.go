package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"obsidra/browser"
	pgdb "obsidra/db"
)

type takeoverFakeLive struct {
	mu      sync.Mutex
	actions []browser.ControlAction
	frames  int
	page    browser.PageInfo
}

type takeoverFakeStreamingLive struct {
	takeoverFakeLive
	streamErr error
	polled    atomic.Int32
	streamed  atomic.Int32
}

func (f *takeoverFakeStreamingLive) CaptureFrame(ctx context.Context) (browser.Frame, error) {
	f.polled.Add(1)
	return f.takeoverFakeLive.CaptureFrame(ctx)
}

func (f *takeoverFakeStreamingLive) StreamFrames(ctx context.Context, emit func(browser.Frame) error) error {
	if f.streamErr != nil {
		return f.streamErr
	}
	f.streamed.Add(1)
	frame := browser.Frame{
		Data: []byte("event-frame"), MIME: "image/jpeg", Width: 320, Height: 180,
		PageURL: f.page.URL, PageTitle: f.page.Title, CapturedAt: time.Now().UTC(),
	}
	if err := emit(frame); err != nil {
		return err
	}
	<-ctx.Done()
	return ctx.Err()
}

func (f *takeoverFakeLive) CaptureFrame(ctx context.Context) (browser.Frame, error) {
	f.mu.Lock()
	f.frames++
	f.mu.Unlock()
	return browser.Frame{Data: []byte("fake-png-frame"), MIME: "image/png", Width: 640, Height: 360, PageURL: f.page.URL, PageTitle: f.page.Title, CapturedAt: time.Now().UTC()}, nil
}

func (f *takeoverFakeLive) Control(ctx context.Context, action browser.ControlAction) error {
	if err := browser.ValidateControlAction(action); err != nil {
		return err
	}
	f.mu.Lock()
	f.actions = append(f.actions, action)
	f.mu.Unlock()
	return nil
}

func (f *takeoverFakeLive) PageInfo(ctx context.Context) (browser.PageInfo, error) {
	return f.page, nil
}

func (f *takeoverFakeLive) snapshot() []browser.ControlAction {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]browser.ControlAction(nil), f.actions...)
}

func readTakeoverWS(t *testing.T, conn *websocket.Conn, wantType string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		_ = conn.SetReadDeadline(deadline)
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read ws waiting for %s: %v", wantType, err)
		}
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatalf("decode ws message %q: %v", raw, err)
		}
		if msg["type"] == wantType {
			return msg
		}
	}
}

func readTakeoverAck(t *testing.T, conn *websocket.Conn, id string) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		_ = conn.SetReadDeadline(deadline)
		_, raw, err := conn.ReadMessage()
		if err != nil {
			t.Fatalf("read ack %s: %v", id, err)
		}
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatalf("decode ack: %v", err)
		}
		if msg["type"] == "ack" && msg["id"] == id {
			return msg
		}
	}
}

func TestBrowserTakeoverEventFramesAvoidPolling(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 0
	fake := &takeoverFakeStreamingLive{}
	fake.page = browser.PageInfo{URL: "https://scope.test/live", Title: "Event stream"}
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.mu.Unlock()

	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	defer conn.Close()
	_ = readTakeoverWS(t, conn, "state", 3*time.Second)
	frame := readTakeoverWS(t, conn, "frame", 3*time.Second)
	if frame["mime"] != "image/jpeg" || frame["width"] != float64(320) || frame["height"] != float64(180) {
		t.Fatalf("event frame = %#v", frame)
	}
	if fake.streamed.Load() != 1 || fake.polled.Load() != 0 {
		t.Fatalf("streamed=%d polled=%d, want event stream with no polling", fake.streamed.Load(), fake.polled.Load())
	}
}

func TestBrowserTakeoverEventFrameFailureFallsBackToPolling(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 0
	fake := &takeoverFakeStreamingLive{streamErr: browser.ErrLiveFrameUnavailable}
	fake.page = browser.PageInfo{URL: "https://scope.test/fallback", Title: "Fallback"}
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.mu.Unlock()

	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial stream: %v", err)
	}
	defer conn.Close()
	_ = readTakeoverWS(t, conn, "state", 3*time.Second)
	frame := readTakeoverWS(t, conn, "frame", 3*time.Second)
	if frame["mime"] != "image/png" || frame["width"] != float64(640) || frame["height"] != float64(360) {
		t.Fatalf("fallback frame = %#v", frame)
	}
	if fake.polled.Load() == 0 {
		t.Fatal("event stream failure did not fall back to CaptureFrame polling")
	}
}

func TestBrowserTakeoverLiveControlEndToEndAndCheckpointRelease(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 0
	rt.mu.Unlock()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/login", Title: "Sign in"}}
	var checkpoints []browser.CheckpointMeta
	var checkpointErr error
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) {
		if checkpointErr != nil {
			return 0, checkpointErr
		}
		checkpoints = append(checkpoints, meta)
		return 7, nil
	}
	rt.mu.Unlock()

	// Start control through the authenticated HTTP API.
	rr := f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("takeover start status = %d body=%s", rr.Code, rr.Body.String())
	}
	started := decodeTakeoverResponse(t, rr)
	startedTK, _ := started["takeover"].(map[string]any)
	if startedTK["state"] != pgdb.BrowserTakeoverControlled || startedTK["controller"] != "obsidra" {
		t.Fatalf("started takeover = %#v", started)
	}
	// A pause while controlled is a state conflict, not a silent downgrade.
	if rr := f.request(t, http.MethodPost, f.leasePath("/pause"), f.token, `{}`); rr.Code != http.StatusConflict {
		t.Fatalf("pause while controlled status = %d, want 409", rr.Code)
	}

	// Open the live WebSocket using the existing bearer auth (no query token).
	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	hdr := http.Header{"Authorization": []string{"Bearer " + f.token}}
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("dial takeover stream: %v", err)
	}
	state := readTakeoverWS(t, conn, "state", 3*time.Second)
	if tk, _ := state["takeover"].(map[string]any); tk["state"] != pgdb.BrowserTakeoverControlled {
		t.Fatalf("initial state event = %#v", state)
	}
	frame := readTakeoverWS(t, conn, "frame", 3*time.Second)
	if frame["mime"] != "image/png" || frame["width"] != float64(640) || frame["height"] != float64(360) || frame["data"] == "" {
		t.Fatalf("frame event = %#v", frame)
	}

	// Controls are accepted only from the controller and are acknowledged without echoing text.
	if err := conn.WriteJSON(map[string]any{"type": "control", "id": "c1", "action": "click", "x": 12, "y": 34}); err != nil {
		t.Fatalf("write click: %v", err)
	}
	if ack := readTakeoverAck(t, conn, "c1"); ack["ok"] != true {
		t.Fatalf("click ack = %#v", ack)
	}
	const canary = "CANARY-OPERATOR-OTP-42"
	if err := conn.WriteJSON(map[string]any{"type": "control", "id": "c2", "action": "type", "text": canary}); err != nil {
		t.Fatalf("write type: %v", err)
	}
	if ack := readTakeoverAck(t, conn, "c2"); ack["ok"] != true {
		t.Fatalf("type ack = %#v", ack)
	}
	// Out-of-scope navigation is refused before reaching the engine.
	if err := conn.WriteJSON(map[string]any{"type": "control", "id": "c3", "action": "navigate", "url": "https://outside.invalid/login"}); err != nil {
		t.Fatalf("write navigate: %v", err)
	}
	navAck := readTakeoverAck(t, conn, "c3")
	if navAck["ok"] != false || navAck["code"] != "out_of_scope" {
		t.Fatalf("out-of-scope navigate ack = %#v", navAck)
	}
	actions := fake.snapshot()
	if len(actions) != 2 || actions[0].Kind != "click" || actions[1].Kind != "type" || actions[1].Text != canary {
		t.Fatalf("fake engine actions = %#v", actions)
	}
	_ = conn.Close()

	// Release-and-resume captures a checkpoint with takeover provenance and
	// only then returns to agent-active.
	rr = f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":true}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("release status = %d body=%s", rr.Code, rr.Body.String())
	}
	released := decodeTakeoverResponse(t, rr)
	releasedTK, _ := released["takeover"].(map[string]any)
	if releasedTK["state"] != pgdb.BrowserTakeoverReleased || released["agent_active"] != true || released["checkpoint_seq"] != float64(7) {
		t.Fatalf("released response = %#v", released)
	}
	if len(checkpoints) != 1 || checkpoints[0].TakeoverID == 0 || checkpoints[0].Operator != "obsidra" {
		t.Fatalf("checkpoint calls = %#v", checkpoints)
	}
	// Audit events never contain the typed canary.
	rr = f.request(t, http.MethodGet, f.leasePath("/takeover/events?limit=200"), f.token, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("events status = %d", rr.Code)
	}
	if strings.Contains(rr.Body.String(), canary) {
		t.Fatalf("audit events leaked canary: %s", rr.Body.String())
	}
	if !strings.Contains(rr.Body.String(), "checkpoint_verified") || !strings.Contains(rr.Body.String(), "control_action") {
		t.Fatalf("audit events missing expected entries: %s", rr.Body.String())
	}
}

func TestBrowserTakeoverPauseReleaseResumeRecoveryAndTimeout(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()
	rt := f.server.takeoverRuntime()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/", Title: "Fixture"}}
	var mu sync.Mutex
	var checkpoints int
	var checkpointErr error
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if checkpointErr != nil {
			return 0, checkpointErr
		}
		checkpoints++
		return checkpoints, nil
	}
	rt.mu.Unlock()

	// Agent-active -> paused -> controlled -> release-only (paused) -> resume (released).
	rr := f.request(t, http.MethodPost, f.leasePath("/pause"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("pause status = %d body=%s", rr.Code, rr.Body.String())
	}
	if tk := decodeTakeoverResponse(t, rr)["takeover"].(map[string]any); tk["state"] != pgdb.BrowserTakeoverPaused {
		t.Fatalf("pause state = %#v", tk)
	}
	rr = f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("takeover from paused status = %d body=%s", rr.Code, rr.Body.String())
	}
	rr = f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":false}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("release-only status = %d body=%s", rr.Code, rr.Body.String())
	}
	rel := decodeTakeoverResponse(t, rr)
	if rel["agent_active"] != false || rel["takeover"].(map[string]any)["state"] != pgdb.BrowserTakeoverPaused {
		t.Fatalf("release-only response = %#v", rel)
	}
	rr = f.request(t, http.MethodPost, f.leasePath("/resume"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("resume status = %d body=%s", rr.Code, rr.Body.String())
	}
	if res := decodeTakeoverResponse(t, rr); res["agent_active"] != true || res["takeover"].(map[string]any)["state"] != pgdb.BrowserTakeoverReleased {
		t.Fatalf("resume response = %#v", res)
	}

	// Checkpoint failure blocks; recovery with a successful checkpoint releases.
	rr = f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("start for failure test = %d body=%s", rr.Code, rr.Body.String())
	}
	mu.Lock()
	checkpointErr = errors.New("simulated checkpoint failure")
	mu.Unlock()
	rr = f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":true}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("release with checkpoint failure = %d body=%s, want 409", rr.Code, rr.Body.String())
	}
	if res := decodeTakeoverResponse(t, rr); res["takeover"].(map[string]any)["state"] != pgdb.BrowserTakeoverBlocked {
		t.Fatalf("blocked response = %#v", res)
	}
	// Normal resume cannot bypass explicit recovery.
	if rr := f.request(t, http.MethodPost, f.leasePath("/resume"), f.token, `{}`); rr.Code != http.StatusConflict {
		t.Fatalf("resume on blocked status = %d, want 409", rr.Code)
	}
	mu.Lock()
	checkpointErr = nil
	mu.Unlock()
	rr = f.request(t, http.MethodPost, f.leasePath("/recover"), f.token, `{"action":"resume"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("recover resume status = %d body=%s", rr.Code, rr.Body.String())
	}
	if res := decodeTakeoverResponse(t, rr); res["agent_active"] != true {
		t.Fatalf("recover response = %#v", res)
	}

	// Timeout sweep checkpoints and leaves the handoff paused (agent blocked).
	rr = f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("start for timeout test = %d body=%s", rr.Code, rr.Body.String())
	}
	active, err := f.m.pg.BrowserTakeovers().ActiveForLease(ctx, f.lease)
	if err != nil || active == nil {
		t.Fatalf("active before timeout = %#v, %v", active, err)
	}
	if _, err := f.m.pg.Exec(`UPDATE browser_takeovers SET idle_deadline_at=now()-interval '1 minute' WHERE id=$1`, active.ID); err != nil {
		t.Fatalf("age takeover: %v", err)
	}
	f.server.browserTakeoverSweep(ctx)
	after, err := f.m.pg.BrowserTakeovers().ActiveForLease(ctx, f.lease)
	if err != nil || after == nil || after.State != pgdb.BrowserTakeoverPaused {
		t.Fatalf("active after timeout sweep = %#v, %v, want operator_paused", after, err)
	}
}

var _ = fmt.Sprintf

func TestBrowserTakeoverPausedStreamIsViewOnly(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 0
	rt.mu.Unlock()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/", Title: "View only"}}
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.mu.Unlock()
	rr := f.request(t, http.MethodPost, f.leasePath("/pause"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("pause status = %d body=%s", rr.Code, rr.Body.String())
	}
	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial paused stream: %v", err)
	}
	defer conn.Close()
	state := readTakeoverWS(t, conn, "state", 3*time.Second)
	if tk, _ := state["takeover"].(map[string]any); tk["state"] != pgdb.BrowserTakeoverPaused {
		t.Fatalf("paused state event = %#v", state)
	}
	if err := conn.WriteJSON(map[string]any{"type": "control", "id": "view1", "action": "click", "x": 1, "y": 1}); err != nil {
		t.Fatalf("write control: %v", err)
	}
	ack := readTakeoverAck(t, conn, "view1")
	if ack["ok"] != false || ack["code"] != "invalid_state" {
		t.Fatalf("paused control ack = %#v", ack)
	}
	if len(fake.snapshot()) != 0 {
		t.Fatalf("paused view-only connection reached engine: %#v", fake.snapshot())
	}
}

func waitForTakeoverState(t *testing.T, f *browserTakeoverFixture, want string, timeout time.Duration) *pgdb.BrowserTakeover {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		active, err := f.m.pg.BrowserTakeovers().ActiveForLease(context.Background(), f.lease)
		if err == nil && active != nil && active.State == want {
			return active
		}
		time.Sleep(15 * time.Millisecond)
	}
	active, _ := f.m.pg.BrowserTakeovers().ActiveForLease(context.Background(), f.lease)
	t.Fatalf("takeover did not reach %s; active=%#v", want, active)
	return nil
}

func TestBrowserTakeoverDisconnectAndEngineFailureFailClosed(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 30 * time.Millisecond
	rt.mu.Unlock()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/", Title: "Disconnect"}}
	var mu sync.Mutex
	checkpointErr := error(nil)
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if checkpointErr != nil {
			return 0, checkpointErr
		}
		return 1, nil
	}
	rt.mu.Unlock()

	// Start control, open the stream, then close it; after the grace period the
	// handoff auto-releases through the checkpoint path to operator_paused.
	if rr := f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`); rr.Code != http.StatusOK {
		t.Fatalf("start status = %d body=%s", rr.Code, rr.Body.String())
	}
	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = readTakeoverWS(t, conn, "state", 3*time.Second)
	_ = conn.Close()
	waitForTakeoverState(t, f, pgdb.BrowserTakeoverPaused, 3*time.Second)
	events, err := f.m.pg.BrowserTakeovers().Events(context.Background(), f.taskID, f.lease, 200)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	foundDisconnect := false
	for _, ev := range events {
		if ev.Event == "disconnected" && ev.Reason == "disconnect" && ev.Actor == "system" {
			foundDisconnect = true
		}
	}
	if !foundDisconnect {
		t.Fatalf("disconnect audit event missing: %#v", events)
	}

	// Escalate paused -> controlled, then make frame capture fail and the
	// checkpoint fail: control ends as blocked, never agent-active.
	if rr := f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`); rr.Code != http.StatusOK {
		t.Fatalf("re-takeover status = %d body=%s", rr.Code, rr.Body.String())
	}
	mu.Lock()
	checkpointErr = errors.New("engine unavailable")
	mu.Unlock()
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) {
		return &takeoverFailingLive{}, nil
	}
	rt.mu.Unlock()
	conn, _, err = websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial failing engine: %v", err)
	}
	defer conn.Close()
	errEvent := readTakeoverWS(t, conn, "error", 3*time.Second)
	if errEvent["code"] != "frame_unavailable" {
		t.Fatalf("engine failure event = %#v", errEvent)
	}
	blocked := waitForTakeoverState(t, f, pgdb.BrowserTakeoverBlocked, 3*time.Second)
	if blocked.CheckpointStatus != pgdb.BrowserTakeoverCheckpointFailed {
		t.Fatalf("blocked takeover = %#v", blocked)
	}
}

type takeoverFailingLive struct{}

func (f *takeoverFailingLive) CaptureFrame(ctx context.Context) (browser.Frame, error) {
	return browser.Frame{}, browser.ErrLiveFrameUnavailable
}
func (f *takeoverFailingLive) Control(ctx context.Context, action browser.ControlAction) error {
	return browser.ErrLiveControlInvalid
}
func (f *takeoverFailingLive) PageInfo(ctx context.Context) (browser.PageInfo, error) {
	return browser.PageInfo{URL: "https://scope.test/", Title: "Failing"}, nil
}

func TestBrowserTakeoverCloseLeaseRequiresCheckpoint(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()
	rt := f.server.takeoverRuntime()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/", Title: "Close lease"}}
	var mu sync.Mutex
	checkpointErr := error(nil)
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) {
		mu.Lock()
		defer mu.Unlock()
		if checkpointErr != nil {
			return 0, checkpointErr
		}
		return 9, nil
	}
	rt.mu.Unlock()
	if rr := f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`); rr.Code != http.StatusOK {
		t.Fatalf("takeover start = %d body=%s", rr.Code, rr.Body.String())
	}
	// A failed checkpoint must not close/release the lease.
	mu.Lock()
	checkpointErr = errors.New("checkpoint unavailable")
	mu.Unlock()
	rr := f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":false,"close_lease":true}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("close_lease with failed checkpoint = %d body=%s, want 409", rr.Code, rr.Body.String())
	}
	row, found, err := f.server.browserTakeoverRow(ctx, f.taskID, f.lease)
	if err != nil || !found || row.status != pgdb.BrowserLeaseStatusActive {
		t.Fatalf("lease after failed close = %+v, %v, %v; want active", row, found, err)
	}
	// Explicit recovery resumes the handoff, then close_lease succeeds.
	mu.Lock()
	checkpointErr = nil
	mu.Unlock()
	if rr := f.request(t, http.MethodPost, f.leasePath("/recover"), f.token, `{"action":"release"}`); rr.Code != http.StatusOK {
		t.Fatalf("recover release = %d body=%s", rr.Code, rr.Body.String())
	}
	rr = f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":false,"close_lease":true}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("close_lease = %d body=%s", rr.Code, rr.Body.String())
	}
	res := decodeTakeoverResponse(t, rr)
	if res["agent_active"] != false || res["takeover"].(map[string]any)["state"] != pgdb.BrowserTakeoverReleased {
		t.Fatalf("close_lease response = %#v", res)
	}
	row, found, err = f.server.browserTakeoverRow(ctx, f.taskID, f.lease)
	if err != nil || !found || row.status != pgdb.BrowserLeaseStatusReleased {
		t.Fatalf("lease after close = %+v, %v, %v; want released", row, found, err)
	}
}

func TestBrowserTakeoverLeaseExpiryAttemptsCheckpointAndBlocksAgent(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()
	rt := f.server.takeoverRuntime()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/", Title: "Expiry"}}
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) { return 11, nil }
	rt.mu.Unlock()
	if rr := f.request(t, http.MethodPost, f.leasePath("/takeover"), f.token, `{}`); rr.Code != http.StatusOK {
		t.Fatalf("takeover start = %d body=%s", rr.Code, rr.Body.String())
	}
	if _, err := f.m.pg.Exec(`UPDATE browser_leases SET expires_at=now()-interval '1 minute' WHERE id=$1`, f.lease); err != nil {
		t.Fatalf("expire lease: %v", err)
	}
	f.server.browserTakeoverSweep(ctx)
	if active, err := f.m.pg.BrowserTakeovers().ActiveForLease(ctx, f.lease); err != nil || active != nil {
		t.Fatalf("active takeover after lease expiry = %#v, %v, want nil", active, err)
	}
	events, err := f.m.pg.BrowserTakeovers().Events(ctx, f.taskID, f.lease, 200)
	if err != nil {
		t.Fatalf("events: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Reason == "lease_expired" {
			found = true
		}
	}
	if !found {
		t.Fatalf("lease expiry audit missing: %#v", events)
	}
	// The lease itself is expired, so the agent gate refuses even though the
	// takeover row is terminal/released.
	row, foundRow, err := f.server.browserTakeoverRow(ctx, f.taskID, f.lease)
	if err != nil || !foundRow {
		t.Fatalf("lease row: %+v %v %v", row, foundRow, err)
	}
	if res, ok := browserSessionTrafficGate("navigate", row, &browserSessionStack{pg: f.m.pg}); ok || !res.IsError {
		t.Fatalf("expired lease agent gate = ok %v res %+v, want refusal", ok, res)
	}
}

func TestBrowserTakeoverAgentActiveStreamIsReadOnly(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.frameInterval = 15 * time.Millisecond
	rt.disconnectWait = 0
	rt.mu.Unlock()
	fake := &takeoverFakeLive{page: browser.PageInfo{URL: "https://scope.test/agent", Title: "Agent working"}}
	rt.mu.Lock()
	rt.testLive = func(ctx context.Context, leaseID int64) (browser.LiveController, error) { return fake, nil }
	rt.mu.Unlock()
	clock := pinBrowserCleanupClock(t)
	httpSrv := httptest.NewServer(f.server.Handler())
	defer httpSrv.Close()
	wsURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http") + f.leasePath("/takeover/stream")
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, http.Header{"Authorization": []string{"Bearer " + f.token}})
	if err != nil {
		t.Fatalf("dial agent-active stream: %v", err)
	}
	defer conn.Close()
	state := readTakeoverWS(t, conn, "state", 3*time.Second)
	if state["takeover"] != nil {
		t.Fatalf("agent-active state event has takeover = %#v, want nil", state["takeover"])
	}
	frame := readTakeoverWS(t, conn, "frame", 3*time.Second)
	if frame["mime"] != "image/png" || frame["width"] != float64(640) || frame["data"] == "" {
		t.Fatalf("agent-active frame = %#v", frame)
	}
	if last, ok := rt.leaseLastActive(f.lease); !ok || !last.Equal(*clock) {
		t.Fatalf("agent-active stream open did not refresh lease activity: last=%v ok=%v want=%v", last, ok, *clock)
	}
	if err := conn.WriteJSON(map[string]any{"type": "control", "id": "ro1", "action": "click", "x": 5, "y": 6}); err != nil {
		t.Fatalf("write control: %v", err)
	}
	ack := readTakeoverAck(t, conn, "ro1")
	if ack["ok"] != false || ack["code"] != "invalid_state" {
		t.Fatalf("agent-active control ack = %#v, want invalid_state refusal", ack)
	}
	if actions := fake.snapshot(); len(actions) != 0 {
		t.Fatalf("agent-active read-only stream reached engine controls: %#v", actions)
	}
}

func TestBrowserTakeoverReleaseRefreshesActivityClock(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()
	rt := f.server.takeoverRuntime()
	rt.mu.Lock()
	rt.testCheckpoint = func(ctx context.Context, leaseID int64, meta browser.CheckpointMeta) (int, error) {
		return 7, nil
	}
	rt.mu.Unlock()
	clock := pinBrowserCleanupClock(t)
	if _, err := f.m.pg.BrowserTakeovers().Start(
		ctx, f.lease, f.taskID, "obsidra", pgdb.BrowserTakeoverPaused, 15*time.Minute, time.Hour,
	); err != nil {
		t.Fatalf("start paused takeover: %v", err)
	}
	*clock = clock.Add(30 * time.Minute)
	rr := f.request(t, http.MethodPost, f.leasePath("/resume"), f.token, `{}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("resume takeover status=%d body=%s", rr.Code, rr.Body.String())
	}
	last, ok := rt.leaseLastActive(f.lease)
	if !ok || !last.Equal(*clock) {
		t.Fatalf("released takeover did not refresh activity: last=%v ok=%v want=%v", last, ok, *clock)
	}
	if cleaned := f.server.sweepBrowserCleanup(); len(cleaned) != 0 {
		t.Fatalf("cleanup immediately after takeover release = %v, want fresh-activity skip", cleaned)
	}
	if status, _, _ := fixtureLeaseStatus(t, f.m, f.lease); status != "active" {
		t.Fatalf("lease status after takeover release and sweep = %q, want active", status)
	}
}
