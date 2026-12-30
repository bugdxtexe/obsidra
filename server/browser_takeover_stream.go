package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"obsidra/browser"
	pgdb "obsidra/db"
)

const (
	browserTakeoverMaxControlBytes = 64 << 10
	browserTakeoverHeartbeat       = 20 * time.Second
)

type browserTakeoverWSMessage struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	Action    string `json:"action,omitempty"`
	X         int    `json:"x,omitempty"`
	Y         int    `json:"y,omitempty"`
	Button    string `json:"button,omitempty"`
	Text      string `json:"text,omitempty"`
	Key       string `json:"key,omitempty"`
	DX        int    `json:"dx,omitempty"`
	DY        int    `json:"dy,omitempty"`
	URL       string `json:"url,omitempty"`
	Modifiers int    `json:"modifiers,omitempty"`
}

type browserTakeoverWSWriter struct {
	mu sync.Mutex
	ws *websocket.Conn
}

func (w *browserTakeoverWSWriter) send(v any) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_ = w.ws.SetWriteDeadline(time.Now().Add(10 * time.Second))
	return w.ws.WriteJSON(v)
}

var browserTakeoverUpgrader = websocket.Upgrader{
	HandshakeTimeout: 10 * time.Second,
	ReadBufferSize:   4096,
	WriteBufferSize:  16384,
	CheckOrigin: func(r *http.Request) bool {
		origin := strings.TrimSpace(r.Header.Get("Origin"))
		if origin == "" {
			return true // non-browser client; auth already verified
		}
		u, err := url.Parse(origin)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Host, r.Host)
	},
}

func (s *Server) browserTakeoverStateEvent(ctx context.Context, taskID, leaseID int64) map[string]any {
	row, found, err := s.browserTakeoverRow(ctx, taskID, leaseID)
	if err != nil || !found {
		return map[string]any{"type": "state", "takeover": nil, "lease": nil}
	}
	active, _ := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID)
	view := s.browserTakeoverLeaseView(row, active, browserTakeoverActor)
	lease := map[string]any{"id": row.id, "task_id": row.taskID, "engine": row.engine, "status": row.status}
	ev := map[string]any{"type": "state", "takeover": view["takeover"], "lease": lease}
	if lc, oerr := s.browserTakeoverOpenLive(ctx, leaseID); oerr == nil {
		if info, perr := lc.PageInfo(ctx); perr == nil {
			ev["page"] = map[string]any{"url": info.URL, "title": info.Title}
		}
	}
	return ev
}

// browserTakeoverStream is the authenticated operator live view/control
// WebSocket. It sends bounded transient frames and state events; it accepts
// control commands only from the current controller in operator_controlled.
func (s *Server) browserTakeoverStream(w http.ResponseWriter, r *http.Request) {
	taskID, leaseID, ok := browserTakeoverPathIDs(r)
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid task or lease id")
		return
	}
	rt := s.takeoverRuntime()
	lock := rt.leaseLock(leaseID)
	lock.Lock()
	locked := true
	defer func() {
		if locked {
			lock.Unlock()
		}
	}()
	row, found, err := s.browserTakeoverRow(r.Context(), taskID, leaseID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser lease lookup failed")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "browser lease not found")
		return
	}
	active, err := s.m.pg.BrowserTakeovers().ActiveForLease(r.Context(), leaseID)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "browser takeover state is unavailable")
		return
	}
	if active == nil {
		// Read-only live view while the agent works: no takeover row is
		// required, but only an active/degraded, unexpired lease may stream.
		if !browserTakeoverLeaseStreamable(row) {
			writeErr(w, http.StatusConflict, "browser lease is not active for live view")
			return
		}
	} else {
		if active.State != pgdb.BrowserTakeoverPaused && active.State != pgdb.BrowserTakeoverControlled {
			writeErr(w, http.StatusConflict, "no live operator takeover for this lease")
			return
		}
		if active.Operator != browserTakeoverActor {
			writeErr(w, http.StatusConflict, "lease is held by another operator")
			return
		}
	}
	lc, err := s.browserTakeoverOpenLive(r.Context(), leaseID)
	if err != nil {
		if errors.Is(err, browser.ErrLiveControlUnsupported) {
			writeErr(w, http.StatusConflict, "browser engine does not support live control")
		} else {
			writeErr(w, http.StatusConflict, "browser engine is not live")
		}
		return
	}
	ws, err := browserTakeoverUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	writer := &browserTakeoverWSWriter{ws: ws}
	defer func() { _ = ws.Close() }()
	rt.streamOpened(leaseID)
	lock.Unlock()
	locked = false
	defer func() {
		rt.streamClosed(leaseID)
		operator := ""
		if active != nil {
			operator = active.Operator
		}
		s.scheduleTakeoverDisconnectRelease(taskID, leaseID, operator)
	}()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	_ = writer.send(s.browserTakeoverStateEvent(ctx, taskID, leaseID))

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		s.browserTakeoverFrameLoop(ctx, writer, taskID, leaseID, lc)
	}()
	defer func() { cancel(); wg.Wait() }()

	ws.SetReadLimit(browserTakeoverMaxControlBytes)
	for {
		_, raw, rerr := ws.ReadMessage()
		if rerr != nil {
			return
		}
		var msg browserTakeoverWSMessage
		if err := json.Unmarshal(raw, &msg); err != nil || strings.TrimSpace(msg.Type) != "control" {
			_ = writer.send(map[string]any{"type": "ack", "id": msg.ID, "ok": false, "code": "invalid_message", "message": "control message is malformed"})
			continue
		}
		action := browser.ControlAction{Kind: strings.ToLower(strings.TrimSpace(msg.Action)), X: msg.X, Y: msg.Y, Button: msg.Button, Text: msg.Text, Key: msg.Key, DX: msg.DX, DY: msg.DY, URL: msg.URL, Modifiers: msg.Modifiers}
		if err := browser.ValidateControlAction(action); err != nil {
			_ = writer.send(map[string]any{"type": "ack", "id": msg.ID, "ok": false, "code": "invalid_action", "message": "control action is invalid"})
			continue
		}
		s.browserTakeoverHandleControl(ctx, writer, taskID, leaseID, lc, msg.ID, action)
	}
}

func (s *Server) browserTakeoverFrameLoop(ctx context.Context, writer *browserTakeoverWSWriter, taskID, leaseID int64, lc browser.LiveController) {
	interval := s.takeoverRuntime().frameInterval
	if interval <= 0 {
		interval = browserTakeoverFrameInterval
	}
	ticker := time.NewTicker(interval)
	defer func() { ticker.Stop() }()
	heartbeat := time.NewTicker(browserTakeoverHeartbeat)
	defer heartbeat.Stop()

	var frameCh <-chan browser.Frame
	var streamErrCh <-chan error
	var streamDone chan struct{}
	var cancelStream context.CancelFunc
	if streamer, ok := lc.(browser.LiveFrameStreamer); ok {
		frames := make(chan browser.Frame, 1)
		errs := make(chan error, 1)
		streamCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		cancelStream = cancel
		streamDone = done
		frameCh = frames
		streamErrCh = errs
		go func() {
			defer close(done)
			errs <- streamer.StreamFrames(streamCtx, func(frame browser.Frame) error {
				select {
				case frames <- frame:
				default:
					select {
					case <-frames:
					default:
					}
					select {
					case frames <- frame:
					default:
					}
				}
				return nil
			})
		}()
	}
	stopStream := func() {
		if cancelStream != nil {
			cancelStream()
		}
		if streamDone != nil {
			select {
			case <-streamDone:
			case <-time.After(time.Second):
			}
		}
		cancelStream = nil
		streamDone = nil
		frameCh = nil
		streamErrCh = nil
	}
	defer stopStream()

	var seq int64
	lastState := ""
	framesAllowed := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-heartbeat.C:
			if err := writer.send(map[string]any{"type": "heartbeat", "ts": time.Now().UTC()}); err != nil {
				return
			}
		case err := <-streamErrCh:
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				log.Printf("[browser-takeover] lease=%d event frames unavailable, falling back to polling: %v", leaseID, err)
			}
			stopStream()
			continue
		case frame := <-frameCh:
			if !framesAllowed {
				continue
			}
			seq++
			if err := writer.send(browserTakeoverFrameMessage(frame, seq)); err != nil {
				return
			}
			continue
		case <-ticker.C:
		}
		active, err := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID)
		if err != nil {
			_ = writer.send(map[string]any{"type": "error", "code": "state_unavailable", "message": "browser takeover state is unavailable"})
			return
		}
		state := "agent_active"
		if active != nil {
			state = active.State
		}
		if state != lastState {
			lastState = state
			if err := writer.send(s.browserTakeoverStateEvent(ctx, taskID, leaseID)); err != nil {
				return
			}
		}
		framesAllowed = active == nil || active.State == pgdb.BrowserTakeoverPaused || active.State == pgdb.BrowserTakeoverControlled
		if active == nil {
			// Agent-active read-only view: keep streaming only while the lease
			// remains active/degraded and unexpired.
			row, found, rerr := s.browserTakeoverRow(ctx, taskID, leaseID)
			if rerr != nil || !found || !browserTakeoverLeaseStreamable(row) {
				_ = writer.send(map[string]any{"type": "error", "code": "lease_not_streamable", "message": "browser lease is no longer active for live view"})
				return
			}
		} else if active.State != pgdb.BrowserTakeoverPaused && active.State != pgdb.BrowserTakeoverControlled {
			continue
		}
		if frameCh != nil {
			// Event-driven frames are already flowing; the ticker only checks
			// state, lease validity and heartbeat while a stream is active.
			continue
		}
		lock := s.takeoverRuntime().leaseLock(leaseID)
		lock.Lock()
		frame, ferr := lc.CaptureFrame(ctx)
		lock.Unlock()
		if ferr != nil {
			code := "frame_unavailable"
			if errors.Is(ferr, browser.ErrLiveFrameTooLarge) {
				code = "frame_too_large"
			} else if errors.Is(ferr, browser.ErrLiveControlUnsupported) {
				code = "live_control_unsupported"
			}
			_ = writer.send(map[string]any{"type": "error", "code": code, "message": "live frame is unavailable"})
			if !errors.Is(ferr, browser.ErrLiveFrameTooLarge) {
				if active != nil {
					// A live engine that cannot capture frames is an engine failure
					// during takeover: end control through the same checkpoint and
					// fail-closed path as a release (checkpoint failure -> blocked).
					go s.browserTakeoverAutoRelease(context.Background(), taskID, leaseID, active.Operator, "engine_failure")
				}
				return
			}
			continue
		}
		seq++
		if err := writer.send(browserTakeoverFrameMessage(frame, seq)); err != nil {
			return
		}
	}
}

func browserTakeoverFrameMessage(frame browser.Frame, seq int64) map[string]any {
	return map[string]any{
		"type": "frame", "seq": seq, "mime": frame.MIME, "width": frame.Width, "height": frame.Height,
		"data":        base64.StdEncoding.EncodeToString(frame.Data),
		"page":        map[string]any{"url": frame.PageURL, "title": frame.PageTitle},
		"captured_at": frame.CapturedAt,
	}
}

func (s *Server) browserTakeoverHandleControl(ctx context.Context, writer *browserTakeoverWSWriter, taskID, leaseID int64, lc browser.LiveController, cmdID string, action browser.ControlAction) {
	lock := s.takeoverRuntime().leaseLock(leaseID)
	lock.Lock()
	defer lock.Unlock()
	active, err := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID)
	if err != nil {
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "state_unavailable", "message": "browser takeover state is unavailable"})
		return
	}
	if active == nil {
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "invalid_state", "message": "no active operator takeover"})
		return
	}
	if active.Operator != browserTakeoverActor {
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "not_controller", "message": "another operator controls this lease"})
		return
	}
	if active.State != pgdb.BrowserTakeoverControlled {
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "invalid_state", "message": "operator control is not active"})
		return
	}
	meta := browserTakeoverActionMetadata(action)
	if action.Kind == "navigate" {
		gate := s.m.BrowserNavigationGate(taskID)
		if allowed, code := browserTakeoverActionAllowedByScope(ctx, gate, action); !allowed {
			_ = s.m.pg.BrowserTakeovers().AppendEvent(ctx, active.ID, browserTakeoverActor, "control_action", active.State, active.State, code, "denied", meta)
			_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": code, "message": "operator navigation is outside the task scope"})
			return
		}
	}
	if err := lc.Control(ctx, action); err != nil {
		_ = s.m.pg.BrowserTakeovers().AppendEvent(ctx, active.ID, browserTakeoverActor, "control_action", active.State, active.State, "control_failed", "failed", meta)
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "control_failed", "message": "the browser action failed"})
		return
	}
	if _, uerr := s.m.pg.BrowserTakeovers().UpdateActivity(ctx, active.ID, browserTakeoverActor, browserTakeoverIdleTimeout); uerr != nil {
		_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": false, "code": "invalid_state", "message": "operator takeover is no longer active"})
		return
	}
	_ = s.m.pg.BrowserTakeovers().AppendEvent(ctx, active.ID, browserTakeoverActor, "control_action", active.State, active.State, "", "allowed", meta)
	_ = writer.send(map[string]any{"type": "ack", "id": cmdID, "ok": true})
}

func (s *Server) scheduleTakeoverDisconnectRelease(taskID, leaseID int64, operator string) {
	rt := s.takeoverRuntime()
	rt.mu.Lock()
	grace := rt.disconnectWait
	rt.mu.Unlock()
	if grace <= 0 {
		return
	}
	go func() {
		time.Sleep(grace)
		if rt.hasStream(leaseID) {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		active, err := s.m.pg.BrowserTakeovers().ActiveForLease(ctx, leaseID)
		if err != nil || active == nil {
			return
		}
		// A stream that opened while agent-active has no operator at open time;
		// if takeover started while it was open, the current row owner is the
		// disconnect owner. An explicit operator from a paused/controlled open
		// still has to match the current row.
		if operator == "" {
			operator = active.Operator
		}
		if active.Operator != operator {
			return
		}
		if active.State != pgdb.BrowserTakeoverPaused && active.State != pgdb.BrowserTakeoverControlled {
			return
		}
		s.browserTakeoverAutoRelease(ctx, taskID, leaseID, operator, "disconnect")
	}()
}

func (s *Server) browserTakeoverEngineUnavailableError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("browser engine unavailable: %w", err)
}

// Keep log imported for future stream diagnostics without noisy per-frame logs.
var _ = log.Printf
