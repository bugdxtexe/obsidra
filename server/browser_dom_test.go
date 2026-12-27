package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra/browser"
)

type fakeDOMSession struct {
	controls []browser.ControlAction
}

func (s *fakeDOMSession) Capabilities() browser.Capabilities {
	return browser.Capabilities{StorageState: true, LiveControl: true}
}
func (s *fakeDOMSession) PID() int                               { return 1 }
func (s *fakeDOMSession) Done() <-chan struct{}                  { ch := make(chan struct{}); return ch }
func (s *fakeDOMSession) Navigate(context.Context, string) error { return nil }
func (s *fakeDOMSession) Evaluate(_ context.Context, expr string) (json.RawMessage, error) {
	switch {
	case strings.Contains(expr, "querySelectorAll"):
		return json.RawMessage(`{"url":"https://app.test/","title":"Test","elements":[{"ref":"r1","tag":"input","label":"Email"},{"ref":"r2","tag":"button","text":"Submit"}]}`), nil
	case strings.Contains(expr, "getBoundingClientRect"):
		return json.RawMessage(`{"ok":true,"x":10,"y":20,"tag":"button"}`), nil
	case strings.Contains(expr, "el.focus"):
		return json.RawMessage(`{"ok":true,"tag":"input"}`), nil
	case expr == "location.href":
		return json.RawMessage(`"https://app.test/"`), nil
	default:
		return json.RawMessage(`{"hello":"world"}`), nil
	}
}
func (s *fakeDOMSession) Screenshot(context.Context, browser.ScreenshotOptions) (browser.Artifact, error) {
	return browser.Artifact{}, nil
}
func (s *fakeDOMSession) StorageState(context.Context) ([]byte, error)  { return nil, nil }
func (s *fakeDOMSession) SetStorageState(context.Context, []byte) error { return nil }
func (s *fakeDOMSession) Close(context.Context) error                   { return nil }
func (s *fakeDOMSession) CaptureFrame(context.Context) (browser.Frame, error) {
	return browser.Frame{}, nil
}
func (s *fakeDOMSession) Control(_ context.Context, action browser.ControlAction) error {
	s.controls = append(s.controls, action)
	return nil
}
func (s *fakeDOMSession) PageInfo(context.Context) (browser.PageInfo, error) {
	return browser.PageInfo{}, nil
}

func TestBrowserSessionDOMSnapshotAndClickRef(t *testing.T) {
	session := &fakeDOMSession{}
	row := browserLeaseRow{id: 7}
	result, err := browserSessionSnapshot(context.Background(), row, session)
	if err != nil || result.IsError {
		t.Fatalf("snapshot failed: err=%v result=%s", err, result.Flatten())
	}
	if !strings.Contains(result.Flatten(), `"elements"`) || !strings.Contains(result.Flatten(), `"r1"`) {
		t.Fatalf("snapshot = %s", result.Flatten())
	}
	result, err = browserSessionClickRef(context.Background(), row, session, "r2")
	if err != nil || result.IsError {
		t.Fatalf("click failed: err=%v result=%s", err, result.Flatten())
	}
	if len(session.controls) != 1 || session.controls[0].Kind != "click" || session.controls[0].X != 10 || session.controls[0].Y != 20 {
		t.Fatalf("controls = %+v", session.controls)
	}
	if bad, _ := browserSessionClickRef(context.Background(), row, session, "x1"); !bad.IsError {
		t.Fatalf("invalid ref was accepted: %s", bad.Flatten())
	}
}

func TestBrowserSessionFillExpressionDispatchesInputEvents(t *testing.T) {
	expr := browserSessionFillExpression(map[string]string{"#email": "a@example.test"})
	if !strings.Contains(expr, "const approvedFill=") || !strings.Contains(expr, "dispatchEvent") || !strings.Contains(expr, "HTMLInputElement") {
		t.Fatalf("fill expression missing native input dispatch: %s", expr)
	}
}

func TestSnapshotLinksExtractsOnlyAnchors(t *testing.T) {
	links := snapshotLinks(map[string]any{
		"elements": []any{
			map[string]any{"tag": "a", "href": "https://app.test/a"},
			map[string]any{"tag": "button", "text": "Submit"},
			map[string]any{"tag": "a", "href": "https://app.test/b"},
			map[string]any{"tag": "a"},
		},
	})
	if len(links) != 2 || links[0] != "https://app.test/a" || links[1] != "https://app.test/b" {
		t.Fatalf("links = %v", links)
	}
}
