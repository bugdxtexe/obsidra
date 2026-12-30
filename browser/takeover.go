package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"
)

// Live-control errors are fixed text; operator input (text/key/URL) is never
// interpolated into an error.
var (
	ErrLiveControlUnsupported = errors.New("browser live control: engine does not support live control")
	ErrLiveControlInvalid     = errors.New("browser live control: invalid control action")
	ErrLiveFrameUnavailable   = errors.New("browser live control: frame capture unavailable")
	ErrLiveFrameTooLarge      = errors.New("browser live control: frame exceeds size limit")
	ErrLiveControlRateLimited = errors.New("browser live control: rate limit exceeded")
)

const (
	// MaxLiveFrameBytes bounds one base64-encoded frame delivered over the
	// operator WebSocket. Frames are transient and never persisted as evidence.
	MaxLiveFrameBytes  = 1500 * 1024
	maxLiveControlText = 8192
	maxLiveControlKey  = 64
	maxLiveScroll      = 10000
)

// ControlAction is one bounded operator input delivered to the live browser
// session. Text and raw key values must never be written to audit/logs/acks.
type ControlAction struct {
	Kind      string `json:"action"`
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

// Frame is one bounded live viewport image plus page identity.
type Frame struct {
	Data       []byte    `json:"-"`
	MIME       string    `json:"mime"`
	Width      int       `json:"width"`
	Height     int       `json:"height"`
	PageURL    string    `json:"-"`
	PageTitle  string    `json:"-"`
	CapturedAt time.Time `json:"captured_at"`
}

// PageInfo is the current page URL/title reported by a live controller.
type PageInfo struct {
	URL   string `json:"url"`
	Title string `json:"title"`
}

// LiveController is the optional capability implemented by browser engines
// that can capture live frames and accept operator control actions. Engines
// that do not implement it are ineligible for operator takeover.
type LiveController interface {
	CaptureFrame(ctx context.Context) (Frame, error)
	Control(ctx context.Context, action ControlAction) error
	PageInfo(ctx context.Context) (PageInfo, error)
}

// LiveFrameStreamer is the optional event-driven frame capability. Engines
// that can push frames (for example Obscura CDP via Page.startScreencast) implement
// it; the server uses it when present and otherwise falls back to CaptureFrame
// polling.
type LiveFrameStreamer interface {
	StreamFrames(ctx context.Context, emit func(Frame) error) error
}

// ValidateControlAction exposes the bounded action validation to server
// adapters without exposing operator input in errors.
func ValidateControlAction(action ControlAction) error { return validateControlAction(action) }

func validateControlAction(action ControlAction) error {
	if action.Modifiers < 0 || action.Modifiers > 15 {
		return ErrLiveControlInvalid
	}
	switch action.Kind {
	case "click":
		if action.X < 0 || action.Y < 0 || action.X > 100000 || action.Y > 100000 {
			return ErrLiveControlInvalid
		}
		switch action.Button {
		case "", "left", "right", "middle":
		default:
			return ErrLiveControlInvalid
		}
	case "type":
		if action.Text == "" || utf8.RuneCountInString(action.Text) > maxLiveControlText {
			return ErrLiveControlInvalid
		}
	case "key":
		if strings.TrimSpace(action.Key) == "" || len(action.Key) > maxLiveControlKey {
			return ErrLiveControlInvalid
		}
	case "scroll":
		if action.DX < -maxLiveScroll || action.DX > maxLiveScroll || action.DY < -maxLiveScroll || action.DY > maxLiveScroll {
			return ErrLiveControlInvalid
		}
	case "back", "forward", "reload":
		// Browser navigation buttons carry no operator input.
	case "navigate":
		u, err := url.Parse(strings.TrimSpace(action.URL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			return ErrLiveControlInvalid
		}
	default:
		return ErrLiveControlInvalid
	}
	return nil
}

// CaptureFrame captures a bounded JPEG viewport frame through CDP. JPEG keeps
// the higher-rate live stream small; it never writes the frame to the
// artifact/evidence tree, so live frames stay transient.
func (s *cdpSession) CaptureFrame(ctx context.Context) (Frame, error) {
	var res struct {
		Data string `json:"data"`
	}
	if err := s.conn.call(ctx, s.sessionID, "Page.captureScreenshot", map[string]any{
		"format": "jpeg", "quality": 65, "fromSurface": true,
	}, &res); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrLiveFrameUnavailable, err)
	}
	data, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil {
		return Frame{}, fmt.Errorf("%w: invalid frame encoding", ErrLiveFrameUnavailable)
	}
	if len(data) > MaxLiveFrameBytes {
		return Frame{}, ErrLiveFrameTooLarge
	}
	width, height, err := jpegDimensions(data)
	if err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrLiveFrameUnavailable, err)
	}
	info, _ := s.PageInfo(ctx)
	return Frame{
		Data: data, MIME: "image/jpeg", Width: int(width), Height: int(height),
		PageURL: info.URL, PageTitle: info.Title, CapturedAt: time.Now().UTC(),
	}, nil
}

// PageInfo returns the current page URL and title through the CDP session.
func (s *cdpSession) PageInfo(ctx context.Context) (PageInfo, error) {
	raw, err := s.Evaluate(ctx, `({url:location.href,title:document.title})`)
	if err != nil {
		return PageInfo{}, err
	}
	var info PageInfo
	if err := json.Unmarshal(raw, &info); err != nil {
		return PageInfo{}, ErrLiveControlInvalid
	}
	return info, nil
}

// Control validates and dispatches one bounded operator action to the CDP
// page. Error text is fixed and never contains operator text/key/URL input.
func (s *cdpSession) Control(ctx context.Context, action ControlAction) error {
	if err := validateControlAction(action); err != nil {
		return err
	}
	switch action.Kind {
	case "click":
		button := action.Button
		if button == "" {
			button = "left"
		}
		params := map[string]any{
			"x": action.X, "y": action.Y, "button": button, "clickCount": 1, "modifiers": action.Modifiers,
		}
		if err := s.conn.call(ctx, s.sessionID, "Input.dispatchMouseEvent", map[string]any{
			"type": "mousePressed", "x": action.X, "y": action.Y, "button": button, "clickCount": 1,
			"modifiers": action.Modifiers,
		}, nil); err != nil {
			return fmt.Errorf("%w: mouse press", ErrLiveControlInvalid)
		}
		params["type"] = "mouseReleased"
		if err := s.conn.call(ctx, s.sessionID, "Input.dispatchMouseEvent", params, nil); err != nil {
			return fmt.Errorf("%w: mouse release", ErrLiveControlInvalid)
		}
		return nil
	case "type":
		if err := s.conn.call(ctx, s.sessionID, "Input.insertText", map[string]any{"text": action.Text}, nil); err != nil {
			return fmt.Errorf("%w: text input", ErrLiveControlInvalid)
		}
		return nil
	case "key":
		key := strings.TrimSpace(action.Key)
		down := map[string]any{"type": "keyDown", "key": key, "modifiers": action.Modifiers}
		up := map[string]any{"type": "keyUp", "key": key, "modifiers": action.Modifiers}
		if code, vk, ok := cdpKeyIdentity(key); ok {
			down["code"] = code
			down["windowsVirtualKeyCode"] = vk
			up["code"] = code
			up["windowsVirtualKeyCode"] = vk
		}
		if err := s.conn.call(ctx, s.sessionID, "Input.dispatchKeyEvent", down, nil); err != nil {
			return fmt.Errorf("%w: key down", ErrLiveControlInvalid)
		}
		if err := s.conn.call(ctx, s.sessionID, "Input.dispatchKeyEvent", up, nil); err != nil {
			return fmt.Errorf("%w: key up", ErrLiveControlInvalid)
		}
		return nil
	case "scroll":
		expr := fmt.Sprintf("window.scrollBy(%d,%d)", action.DX, action.DY)
		if _, err := s.Evaluate(ctx, expr); err != nil {
			return fmt.Errorf("%w: scroll", ErrLiveControlInvalid)
		}
		return nil
	case "back":
		if _, err := s.Evaluate(ctx, "history.back()"); err != nil {
			return fmt.Errorf("%w: back", ErrLiveControlInvalid)
		}
		return nil
	case "forward":
		if _, err := s.Evaluate(ctx, "history.forward()"); err != nil {
			return fmt.Errorf("%w: forward", ErrLiveControlInvalid)
		}
		return nil
	case "reload":
		if err := s.conn.call(ctx, s.sessionID, "Page.reload", map[string]any{}, nil); err != nil {
			return fmt.Errorf("%w: reload", ErrLiveControlInvalid)
		}
		return nil
	case "navigate":
		if err := s.Navigate(ctx, strings.TrimSpace(action.URL)); err != nil {
			return fmt.Errorf("%w: navigation failed", ErrLiveControlInvalid)
		}
		return nil
	}
	return ErrLiveControlInvalid
}

func cdpKeyIdentity(key string) (code string, vk int, ok bool) {
	if len(key) == 1 {
		switch {
		case key[0] >= 'a' && key[0] <= 'z':
			return "Key" + strings.ToUpper(key), int(key[0] - 'a' + 'A'), true
		case key[0] >= 'A' && key[0] <= 'Z':
			return "Key" + key, int(key[0]), true
		case key[0] >= '0' && key[0] <= '9':
			return "Digit" + key, int(key[0]), true
		}
	}
	switch key {
	case "Enter":
		return "Enter", 13, true
	case "Tab":
		return "Tab", 9, true
	case "Backspace":
		return "Backspace", 8, true
	case "Escape", "Esc":
		return "Escape", 27, true
	case "Delete":
		return "Delete", 46, true
	case "ArrowUp":
		return "ArrowUp", 38, true
	case "ArrowDown":
		return "ArrowDown", 40, true
	case "ArrowLeft":
		return "ArrowLeft", 37, true
	case "ArrowRight":
		return "ArrowRight", 39, true
	case "Home":
		return "Home", 36, true
	case "End":
		return "End", 35, true
	case "PageUp":
		return "PageUp", 33, true
	case "PageDown":
		return "PageDown", 34, true
	}
	return "", 0, false
}
