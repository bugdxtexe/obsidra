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

func TestCollectWalkMapAggregatesRoutesEndpointsJSFilesAndForms(t *testing.T) {
	pages := []map[string]any{
		{
			"url": "https://app.test/",
			"elements": []any{
				map[string]any{"ref": "r1", "tag": "a", "href": "https://app.test/orders"},
				map[string]any{"ref": "r2", "tag": "button", "text": "New"},
			},
			"scripts": []any{"https://app.test/_next/main.js", "https://cdn.test/vendor.js"},
			"forms": []any{map[string]any{
				"action": "https://app.test/search", "method": "get",
				"fields": []any{map[string]any{"name": "q", "type": "text"}},
			}},
		},
		{
			"url": "https://app.test/orders",
			"elements": []any{
				map[string]any{"ref": "r1", "tag": "a", "href": "https://app.test/orders"},
				map[string]any{"ref": "r2", "tag": "a", "href": "https://app.test/orders/1"},
			},
			"scripts": []any{"https://app.test/_next/main.js"},
		},
	}
	resources := []walkResource{
		{URL: "https://app.test/api/orders", Type: "fetch"},
		{URL: "https://app.test/api/me", Type: "xmlhttprequest"},
		{URL: "https://app.test/api/orders", Type: "fetch"},
		{URL: "https://app.test/_next/main.js", Type: "script"},
		{URL: "https://app.test/_next/chunk.js", Type: "script"},
		{URL: "https://app.test/logo.png", Type: "img"},
	}
	routes, endpoints, jsFiles, forms := collectWalkMap(pages, resources)
	if len(routes) != 2 || routes[0] != "https://app.test/orders" || routes[1] != "https://app.test/orders/1" {
		t.Fatalf("routes = %v", routes)
	}
	if len(endpoints) != 2 || endpoints[0] != "https://app.test/api/orders" || endpoints[1] != "https://app.test/api/me" {
		t.Fatalf("endpoints = %v", endpoints)
	}
	if len(jsFiles) != 3 {
		t.Fatalf("jsFiles = %v", jsFiles)
	}
	if len(forms) != 1 {
		t.Fatalf("forms = %v", forms)
	}
	// img resources are neither endpoints nor JS files.
	for _, e := range endpoints {
		if strings.Contains(e, "logo.png") {
			t.Fatalf("image leaked into endpoints: %v", endpoints)
		}
	}
}

func TestFilterExistingOrphanEngineIDsOnlyTouchesExistingContainers(t *testing.T) {
	existing := map[string]struct{}{
		"obsidra-engine-12": {},
		"obsidra-engine-99": {},
		"obsidra-obsidra-1": {},
	}
	got := filterExistingOrphanEngineIDs([]int64{1, 12, 13, 99}, existing)
	if len(got) != 2 || got[0] != 12 || got[1] != 99 {
		t.Fatalf("filtered ids = %v, want [12 99]", got)
	}
	if got := filterExistingOrphanEngineIDs([]int64{1, 2}, nil); len(got) != 0 {
		t.Fatalf("nil existing set must not select ids: %v", got)
	}
	if got := filterExistingOrphanEngineIDs(nil, existing); len(got) != 0 {
		t.Fatalf("empty input must stay empty: %v", got)
	}
}

func TestDiffWalkMapsFindsIdentityBoundary(t *testing.T) {
	unauth := walkMap{
		Routes:    []string{"https://app.test/", "https://app.test/login", "https://app.test/pricing"},
		Endpoints: []string{"https://app.test/api/session", "https://app.test/api/public/plans"},
		JSFiles:   []string{"https://app.test/main.js", "https://app.test/public.js"},
	}
	auth := walkMap{
		Routes:    []string{"https://app.test/", "https://app.test/orders", "https://app.test/admin/users"},
		Endpoints: []string{"https://app.test/api/session", "https://app.test/api/orders", "https://app.test/api/admin/users"},
		JSFiles:   []string{"https://app.test/main.js", "https://app.test/private.js"},
	}
	d := diffWalkMaps(unauth, auth)
	if len(d.AuthOnlyRoutes) != 2 || d.AuthOnlyRoutes[0] != "https://app.test/orders" || d.AuthOnlyRoutes[1] != "https://app.test/admin/users" {
		t.Fatalf("auth-only routes = %v", d.AuthOnlyRoutes)
	}
	if len(d.UnauthOnlyRoutes) != 2 || d.UnauthOnlyRoutes[0] != "https://app.test/login" || d.UnauthOnlyRoutes[1] != "https://app.test/pricing" {
		t.Fatalf("unauth-only routes = %v", d.UnauthOnlyRoutes)
	}
	if len(d.SharedRoutes) != 1 || d.SharedRoutes[0] != "https://app.test/" {
		t.Fatalf("shared routes = %v", d.SharedRoutes)
	}
	if len(d.AuthOnlyEndpoints) != 2 || d.UnauthOnlyEndpoints[0] != "https://app.test/api/public/plans" || d.SharedEndpoints[0] != "https://app.test/api/session" {
		t.Fatalf("endpoint diff = auth:%v unauth:%v shared:%v", d.AuthOnlyEndpoints, d.UnauthOnlyEndpoints, d.SharedEndpoints)
	}
	if len(d.AuthOnlyJSFiles) != 1 || d.AuthOnlyJSFiles[0] != "https://app.test/private.js" || len(d.UnauthOnlyJSFiles) != 1 {
		t.Fatalf("js diff = %v / %v", d.AuthOnlyJSFiles, d.UnauthOnlyJSFiles)
	}
}
