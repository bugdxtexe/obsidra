package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"obsidra/browser"
	pgdb "obsidra/db"
)

type browserTakeoverFixture struct {
	server *Server
	m      *Manager
	taskID int64
	lease  int64
	token  string
}

func newBrowserTakeoverFixture(t *testing.T) *browserTakeoverFixture {
	t.Helper()
	if strings.TrimSpace(os.Getenv("OBSIDRA_PG_DSN")) == "" {
		t.Skip("OBSIDRA_PG_DSN not set; browser takeover HTTP tests use a disposable PostgreSQL database")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx := context.Background()
	var expID int64
	if err := m.pg.QueryRowContext(ctx, `INSERT INTO explorations (description, goal) VALUES ('takeover HTTP', 'takeover HTTP') RETURNING id`).Scan(&expID); err != nil {
		t.Fatalf("insert exploration: %v", err)
	}
	var taskID int64
	if err := m.pg.QueryRowContext(ctx, `INSERT INTO tasks (description, goal, exploration_id) VALUES ('takeover HTTP', 'takeover HTTP', $1) RETURNING id`, expID).Scan(&taskID); err != nil {
		t.Fatalf("insert task: %v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM tasks WHERE id=$1`, taskID)
		_, _ = m.pg.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	})
	s := newQuietServer(t, m, t.TempDir(), t.TempDir(), t.TempDir())
	// Insert the lease after startup reconciliation, which expires leases left
	// behind by a previous backend process.
	if _, err := m.pg.ExecContext(ctx, `INSERT INTO task_scope(task_id,kind,domain,source) VALUES($1,'root_domain','scope.test','manual')`, taskID); err != nil {
		t.Fatalf("insert task scope: %v", err)
	}
	if _, err := m.pg.ExecContext(ctx, `INSERT INTO task_intercept_rules(task_id,enabled,action,kind,pattern,note) VALUES($1,true,'block','exact_domain','outside.invalid','takeover test scope')`, taskID); err != nil {
		t.Fatalf("insert task intercept rule: %v", err)
	}
	var leaseID int64
	if err := m.pg.QueryRowContext(ctx, `INSERT INTO browser_leases (task_id, engine, profile_path, owner, status, expires_at, artifact_root)
VALUES ($1, 'obscura-cdp', $2, 'browser_session', 'active', $3, $4) RETURNING id`,
		taskID, fmt.Sprintf("/tmp/takeover-http-profile-%d", time.Now().UnixNano()), time.Now().Add(time.Hour), t.TempDir()).Scan(&leaseID); err != nil {
		t.Fatalf("insert lease: %v", err)
	}
	tok, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatalf("signJWT: %v", err)
	}
	// Replace the browser stack with a stub that has no manager: list/get and
	// fail-closed checkpoint paths can then be exercised without launching an
	// engine. It is never used for a successful openSession call.
	m.browserMu.Lock()
	m.browser = &browserSessionStack{pg: m.pg}
	m.browserMu.Unlock()
	return &browserTakeoverFixture{server: s, m: m, taskID: taskID, lease: leaseID, token: tok}
}

func (f *browserTakeoverFixture) request(t *testing.T, method, path, token string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rr := httptest.NewRecorder()
	f.server.Handler().ServeHTTP(rr, req)
	return rr
}

func (f *browserTakeoverFixture) leasePath(suffix string) string {
	return fmt.Sprintf("/api/tasks/%d/browser/leases/%d%s", f.taskID, f.lease, suffix)
}

func decodeTakeoverResponse(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response %q: %v", rr.Body.String(), err)
	}
	return out
}

func TestBrowserTakeoverHTTPAuthListStatusEventsAndFailurePaths(t *testing.T) {
	f := newBrowserTakeoverFixture(t)
	ctx := context.Background()

	// Unauthenticated requests are refused before any state read/mutation.
	if rr := f.request(t, http.MethodGet, fmt.Sprintf("/api/tasks/%d/browser/leases", f.taskID), "", ""); rr.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated list status = %d, want 401", rr.Code)
	}

	// Lease list includes eligibility and no takeover while agent-active.
	rr := f.request(t, http.MethodGet, fmt.Sprintf("/api/tasks/%d/browser/leases", f.taskID), f.token, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("list status = %d body=%s", rr.Code, rr.Body.String())
	}
	list := decodeTakeoverResponse(t, rr)
	leases, _ := list["leases"].([]any)
	if len(leases) != 1 {
		t.Fatalf("leases = %#v, want one", list["leases"])
	}
	first, _ := leases[0].(map[string]any)
	if first["takeover"] != nil || first["takeover_eligible"] != true {
		t.Fatalf("agent-active lease view = %#v", first)
	}
	caps, _ := first["capabilities"].(map[string]any)
	if caps["storage_state"] != true || caps["live_control"] != true {
		t.Fatalf("capabilities = %#v", caps)
	}

	// Cross-task lookup is refused (404), not leaked.
	otherPath := fmt.Sprintf("/api/tasks/%d/browser/leases/%d/takeover", f.taskID+999999, f.lease)
	if rr := f.request(t, http.MethodGet, otherPath, f.token, ""); rr.Code != http.StatusNotFound {
		t.Fatalf("cross-task status = %d, want 404", rr.Code)
	}

	// Pause state is reflected by GET and list.
	paused, err := f.m.pg.BrowserTakeovers().Start(ctx, f.lease, f.taskID, "obsidra", pgdb.BrowserTakeoverPaused, 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("store.Start paused: %v", err)
	}
	rr = f.request(t, http.MethodGet, f.leasePath("/takeover"), f.token, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("get status = %d body=%s", rr.Code, rr.Body.String())
	}
	got := decodeTakeoverResponse(t, rr)
	tk, _ := got["takeover"].(map[string]any)
	if tk["state"] != pgdb.BrowserTakeoverPaused || tk["controller"] != "" {
		t.Fatalf("paused view = %#v", got)
	}
	if got["takeover_eligible"] != true {
		t.Fatalf("paused lease should be takeover-eligible for the same operator: %#v", got)
	}

	// Events endpoint returns chronological audit rows and never leaks raw input.
	if err := f.m.pg.BrowserTakeovers().AppendEvent(ctx, paused.ID, "obsidra", "control_action", "", "", "", "allowed", json.RawMessage(`{"action":"type","length":8,"text":"CANARY-OTP-8"}`)); err != nil {
		t.Fatalf("AppendEvent: %v", err)
	}
	rr = f.request(t, http.MethodGet, f.leasePath("/takeover/events?limit=50"), f.token, "")
	if rr.Code != http.StatusOK {
		t.Fatalf("events status = %d body=%s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "CANARY-OTP-8") {
		t.Fatalf("events response leaked control text: %s", rr.Body.String())
	}
	ev := decodeTakeoverResponse(t, rr)
	events, _ := ev["events"].([]any)
	if len(events) < 2 {
		t.Fatalf("events = %#v, want pause + control_action", events)
	}

	// Release without a live checkpoint manager fails closed to blocked and
	// never resumes the agent.
	rr = f.request(t, http.MethodPost, f.leasePath("/release"), f.token, `{"resume_agent":true}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("release without manager status = %d body=%s, want 409", rr.Code, rr.Body.String())
	}
	res := decodeTakeoverResponse(t, rr)
	resTK, _ := res["takeover"].(map[string]any)
	if resTK["state"] != pgdb.BrowserTakeoverBlocked || resTK["checkpoint_status"] != pgdb.BrowserTakeoverCheckpointFailed {
		t.Fatalf("checkpoint-failure response = %#v", res)
	}
	if res["agent_active"] != false {
		t.Fatalf("agent_active after checkpoint failure = %v, want false", res["agent_active"])
	}
	active, err := f.m.pg.BrowserTakeovers().ActiveForLease(ctx, f.lease)
	if err != nil || active == nil || active.State != pgdb.BrowserTakeoverBlocked {
		t.Fatalf("active after checkpoint failure = %#v, %v", active, err)
	}
	// A second operator cannot take the blocked lease.
	if _, err := f.m.pg.BrowserTakeovers().Start(ctx, f.lease, f.taskID, "other-operator", pgdb.BrowserTakeoverControlled, time.Minute, time.Hour); err == nil {
		t.Fatal("another operator took a blocked takeover")
	}

	// The stream endpoint refuses to upgrade without a live paused/controlled takeover.
	rr = f.request(t, http.MethodGet, f.leasePath("/takeover/stream"), f.token, "")
	if rr.Code != http.StatusConflict {
		t.Fatalf("stream on blocked takeover status = %d, want 409", rr.Code)
	}

	// Non-live-capable engine is ineligible before any session launch.
	var pwLease int64
	if err := f.m.pg.QueryRowContext(ctx, `INSERT INTO browser_leases (task_id, engine, profile_path, owner, status, expires_at, artifact_root)
VALUES ($1, 'playwright-mcp', $2, 'browser_session', 'active', $3, $4) RETURNING id`,
		f.taskID, fmt.Sprintf("/tmp/takeover-http-pw-%d", time.Now().UnixNano()), time.Now().Add(time.Hour), t.TempDir()).Scan(&pwLease); err != nil {
		t.Fatalf("insert playwright lease: %v", err)
	}
	rr = f.request(t, http.MethodPost, fmt.Sprintf("/api/tasks/%d/browser/leases/%d/pause", f.taskID, pwLease), f.token, `{}`)
	if rr.Code != http.StatusConflict {
		t.Fatalf("playwright pause status = %d body=%s, want 409", rr.Code, rr.Body.String())
	}
}

func TestBrowserTakeoverActionMetadataAndScopeHelper(t *testing.T) {
	secret := "CANARY-OTP-12345"
	meta := string(browserTakeoverActionMetadata(browser.ControlAction{Kind: "type", Text: secret}))
	if strings.Contains(meta, secret) {
		t.Fatalf("type metadata leaked text: %s", meta)
	}
	if !strings.Contains(meta, `"length":16`) || !strings.Contains(meta, `"action":"type"`) {
		t.Fatalf("type metadata = %s", meta)
	}
	nav := string(browserTakeoverActionMetadata(browser.ControlAction{Kind: "navigate", URL: "https://scope.test/login?token=" + secret + "#frag"}))
	if strings.Contains(nav, secret) || strings.Contains(nav, "#frag") {
		t.Fatalf("navigate metadata leaked query/fragment: %s", nav)
	}
	if !strings.Contains(nav, "https://scope.test/login") {
		t.Fatalf("navigate metadata missing safe URL: %s", nav)
	}
	click := string(browserTakeoverActionMetadata(browser.ControlAction{Kind: "click", X: 10, Y: 20, Button: "left"}))
	if !strings.Contains(click, `"x":10`) || !strings.Contains(click, `"y":20`) {
		t.Fatalf("click metadata = %s", click)
	}

	allowed := takeoverTestGate{decision: browser.Decision{Allowed: true, Outcome: browser.OutcomeAllowed}}
	if ok, code := browserTakeoverActionAllowedByScope(context.Background(), allowed, browser.ControlAction{Kind: "click", X: 1, Y: 1}); !ok || code != "" {
		t.Fatalf("click scope = %v %q, want allowed", ok, code)
	}
	refused := takeoverTestGate{decision: browser.Decision{Allowed: false, Outcome: browser.OutcomeOutOfScope, Host: "evil.test"}}
	if ok, code := browserTakeoverActionAllowedByScope(context.Background(), refused, browser.ControlAction{Kind: "navigate", URL: "https://evil.test/"}); ok || code != "out_of_scope" {
		t.Fatalf("out-of-scope navigate = %v %q, want out_of_scope", ok, code)
	}
	if ok, code := browserTakeoverActionAllowedByScope(context.Background(), refused, browser.ControlAction{Kind: "navigate", URL: "javascript:alert(1)"}); ok || code != "invalid_url" {
		t.Fatalf("invalid navigate = %v %q, want invalid_url", ok, code)
	}
}

type takeoverTestGate struct{ decision browser.Decision }

func (g takeoverTestGate) Check(ctx context.Context, target *url.URL, kind string) (browser.Decision, error) {
	return g.decision, nil
}

// Compile-time check that the action type used by the server metadata helper
// stays aligned with the browser package.
var _ = browser.ControlAction{}
