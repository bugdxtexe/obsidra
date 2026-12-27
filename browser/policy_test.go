package browser

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// --- NavigationGate flow rules ---

// policyScopeFake records every host it was asked about and answers from a
// fixed allow set, standing in for the task's asset gate.
type policyScopeFake struct {
	mu      sync.Mutex
	asked   []string
	allowed map[string]bool
}

func (s *policyScopeFake) allows(target *url.URL) bool {
	host := ""
	if target != nil {
		host = target.Hostname()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, host)
	return s.allowed[strings.ToLower(host)]
}

func (s *policyScopeFake) askedHosts() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string{}, s.asked...)
}

// staticSettings is a SettingsReader over fixed values.
type staticSettings struct {
	settings FlowSettings
	err      error
}

func (r staticSettings) FlowSettings(context.Context) (FlowSettings, error) {
	return r.settings, r.err
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil {
		t.Fatalf("parse %q: %v", raw, err)
	}
	return parsed
}

func newTestGate(scope *policyScopeFake, settings SettingsReader) *PolicyGate {
	var scopeFn func(*url.URL) bool
	if scope != nil {
		scopeFn = scope.allows
	}
	return NewPolicyGate(PolicyGateDeps{Scope: scopeFn, Settings: settings})
}

func gateCheck(t *testing.T, gate *PolicyGate, target *url.URL, kind string) Decision {
	t.Helper()
	decision, err := gate.Check(t.Context(), target, kind)
	if err != nil {
		t.Fatalf("gate.Check(%s): %v", kind, err)
	}
	return decision
}

func TestNavigationGateAgentInitiatedNavigationIsScopeEnforcedPreRequest(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	allowed := gateCheck(t, gate, mustURL(t, "https://target.example/login"), KindNavigation)
	if !allowed.Allowed || allowed.Outcome != OutcomeAllowed || allowed.Host != "target.example" {
		t.Fatalf("in-scope navigation = %+v, want allowed", allowed)
	}

	refused := gateCheck(t, gate, mustURL(t, "https://other.example/admin"), KindNavigation)
	if refused.Allowed || refused.Outcome != OutcomeOutOfScope || refused.Host != "other.example" {
		t.Fatalf("cross-host navigation = %+v, want typed out_of_scope naming the host", refused)
	}
	// Pre-request refusal is structural: the gate decides from the URL alone
	// and the scope check ran exactly once per decision with the target host.
	if got := scope.askedHosts(); len(got) != 2 || got[0] != "target.example" || got[1] != "other.example" {
		t.Fatalf("scope consulted with %v, want exactly the two navigation hosts", got)
	}
}

func TestNavigationGateOpenRedirectToUndeclaredHostIsNotFollowedAndNamesHost(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	decision := gateCheck(t, gate, mustURL(t, "https://evil.example/landing"), KindRedirect)
	if decision.Allowed || decision.Outcome != OutcomeRedirectOutOfScope || decision.Host != "evil.example" {
		t.Fatalf("redirect to undeclared host = %+v, want not-followed typed redirect_out_of_scope naming the host", decision)
	}
}

func TestNavigationGateRedirectInScopeIsFollowed(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	decision := gateCheck(t, gate, mustURL(t, "https://target.example/deep/link"), KindRedirect)
	if !decision.Allowed || decision.Outcome != OutcomeAllowed || decision.Host != "target.example" {
		t.Fatalf("in-scope redirect = %+v, want followed", decision)
	}
}

func TestNavigationGateRedirectToFlowHostFollowedAndObservedWithoutScopePromotion(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	settings := staticSettings{settings: FlowSettings{FlowHosts: []string{"sso.provider.example"}}}
	gate := newTestGate(scope, settings)

	followed := gateCheck(t, gate, mustURL(t, "https://sso.provider.example/oauth"), KindRedirect)
	if !followed.Allowed || followed.Outcome != OutcomeAllowed || followed.Host != "sso.provider.example" {
		t.Fatalf("redirect to declared flow host = %+v, want followed and observed", followed)
	}

	// NEVER promoted into asset scope: an agent-initiated navigation to the
	// same host is still refused by the asset gate.
	if promoted := gateCheck(t, gate, mustURL(t, "https://sso.provider.example/home"), KindNavigation); promoted.Allowed || promoted.Outcome != OutcomeOutOfScope {
		t.Fatalf("flow host was promoted into asset scope: %+v", promoted)
	}
}

func TestNavigationGateRedirectToCollaboratorHostFromSettingsWithoutPerTaskRules(t *testing.T) {
	// The task scope covers only its own target; the collaborator host is
	// reachable purely from the global settings declaration, with no per-task
	// allow rule, and is never promoted.
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	settings := staticSettings{settings: FlowSettings{CollaboratorHost: "partner.example"}}
	gate := newTestGate(scope, settings)

	followed := gateCheck(t, gate, mustURL(t, "https://partner.example/joint"), KindRedirect)
	if !followed.Allowed || followed.Outcome != OutcomeAllowed || followed.Host != "partner.example" {
		t.Fatalf("redirect to collaborator host = %+v, want followed and observed", followed)
	}
	if promoted := gateCheck(t, gate, mustURL(t, "https://partner.example/anything"), KindNavigation); promoted.Allowed || promoted.Outcome != OutcomeOutOfScope {
		t.Fatalf("collaborator host was promoted into asset scope: %+v", promoted)
	}
}

func TestNavigationGateSubresourceProceedsWithoutScopePromotion(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	// A CDN subresource outside the task scope still proceeds and is only
	// observed; the scope function is not even consulted for it.
	proceed := gateCheck(t, gate, mustURL(t, "https://cdn.example/framework.js"), KindSubresource)
	if !proceed.Allowed || proceed.Outcome != OutcomeAllowed || proceed.Host != "cdn.example" {
		t.Fatalf("subresource = %+v, want proceed and observe", proceed)
	}
	if got := scope.askedHosts(); len(got) != 0 {
		t.Fatalf("subresource consulted the asset scope with %v; subresources are never scope-gated or promoted", got)
	}
	if promoted := gateCheck(t, gate, mustURL(t, "https://cdn.example/admin"), KindNavigation); promoted.Allowed || promoted.Outcome != OutcomeOutOfScope {
		t.Fatalf("subresource host was promoted into asset scope: %+v", promoted)
	}
}

func TestNavigationGateDownloadAlwaysRequiresExplicitAuthorization(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	decision := gateCheck(t, gate, mustURL(t, "https://target.example/report.pdf"), KindDownload)
	if decision.Allowed || decision.Outcome != OutcomeApprovalRequired || decision.Host != "target.example" {
		t.Fatalf("download = %+v, want approval_required even in scope", decision)
	}
}

func TestNavigationGateDownloadOutOfScopeRefusedPreRequest(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{})

	decision := gateCheck(t, gate, mustURL(t, "https://evil.example/payload.bin"), KindDownload)
	if decision.Allowed || decision.Outcome != OutcomeOutOfScope || decision.Host != "evil.example" {
		t.Fatalf("out-of-scope download = %+v, want typed out_of_scope naming the host", decision)
	}
}

func TestNavigationGateInvalidInputFailsClosed(t *testing.T) {
	gate := newTestGate(&policyScopeFake{allowed: map[string]bool{"target.example": true}}, staticSettings{})

	if _, err := gate.Check(t.Context(), nil, KindNavigation); err == nil {
		t.Fatal("nil target must be an error")
	}
	if _, err := gate.Check(t.Context(), mustURL(t, "https://target.example/"), "stylesheet"); err == nil {
		t.Fatal("unknown request kind must be an error")
	}
	// A host-less scheme can never be inside asset scope: typed denial.
	hostless := gateCheck(t, gate, mustURL(t, "javascript:alert(1)"), KindNavigation)
	if hostless.Allowed || hostless.Outcome != OutcomeDenied {
		t.Fatalf("host-less navigation = %+v, want typed denied", hostless)
	}
}

func TestNavigationGateSettingsFailureFailsClosedOnRedirects(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	gate := newTestGate(scope, staticSettings{err: fmt.Errorf("settings store unavailable")})

	decision := gateCheck(t, gate, mustURL(t, "https://sso.provider.example/oauth"), KindRedirect)
	if decision.Allowed || decision.Outcome != OutcomeRedirectOutOfScope {
		t.Fatalf("redirect with unreadable settings = %+v, want not followed (fail closed)", decision)
	}
	// Scope-only decisions never need the settings reader.
	if nav := gateCheck(t, gate, mustURL(t, "https://target.example/"), KindNavigation); !nav.Allowed {
		t.Fatalf("navigation = %+v, want unaffected by settings failures", nav)
	}
}

func TestNavigationGateNilScopeFailsClosed(t *testing.T) {
	gate := NewPolicyGate(PolicyGateDeps{})
	if decision := gateCheck(t, gate, mustURL(t, "https://target.example/"), KindNavigation); decision.Allowed || decision.Outcome != OutcomeOutOfScope {
		t.Fatalf("nil scope = %+v, want every navigation refused", decision)
	}
}

func TestNavigationGateFlowHostMatchingIsCaseInsensitiveAndDotTrimmed(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"target.example": true}}
	settings := staticSettings{settings: FlowSettings{FlowHosts: []string{"SSO.Provider.Example."}, CollaboratorHost: "Partner.Example."}}
	gate := newTestGate(scope, settings)

	for _, target := range []string{"https://sso.provider.example/x", "https://partner.example/y"} {
		if decision := gateCheck(t, gate, mustURL(t, target), KindRedirect); !decision.Allowed {
			t.Fatalf("redirect to %q = %+v, want followed (host matching is case-insensitive and trims the root dot)", target, decision)
		}
	}
}

// --- Sensitive-action ledger (verified @playwright/mcp@0.0.83 lists) ---

// verifiedPlaywright083Vocabulary is the complete tool name set captured live
// from the Dockerfile-pinned @playwright/mcp@0.0.83 (default list of 25 plus
// the 17 --caps storage additions; re-verified for this task by running the
// pinned server and issuing initialize + notifications/initialized +
// tools/list). The sensitive mapping must partition exactly this vocabulary.
var verifiedPlaywright083Vocabulary = []string{
	// default capability list (25)
	"browser_close", "browser_resize", "browser_console_messages",
	"browser_handle_dialog", "browser_emulate_media", "browser_evaluate",
	"browser_file_upload", "browser_drop", "browser_find", "browser_fill_form",
	"browser_press_key", "browser_type", "browser_navigate", "browser_navigate_back",
	"browser_network_requests", "browser_network_request", "browser_run_code_unsafe",
	"browser_take_screenshot", "browser_snapshot", "browser_click", "browser_drag",
	"browser_hover", "browser_select_option", "browser_tabs", "browser_wait_for",
	// --caps storage additions (17)
	"browser_cookie_list", "browser_cookie_get", "browser_cookie_set",
	"browser_cookie_delete", "browser_cookie_clear", "browser_storage_state",
	"browser_set_storage_state", "browser_localstorage_list", "browser_localstorage_get",
	"browser_localstorage_set", "browser_localstorage_delete", "browser_localstorage_clear",
	"browser_sessionstorage_list", "browser_sessionstorage_get", "browser_sessionstorage_set",
	"browser_sessionstorage_delete", "browser_sessionstorage_clear",
}

func TestSensitiveBrowserActionsMatchVerifiedPlaywright083List(t *testing.T) {
	wantSensitive := []string{
		// code execution (evaluate class)
		"browser_evaluate", "browser_run_code_unsafe",
		// form/type/press/select interaction classes
		"browser_click",
		"browser_fill_form", "browser_type", "browser_press_key", "browser_select_option",
		// file transfer in either direction (the 0.0.83 download class)
		"browser_file_upload", "browser_drop",
		// browser-state mutation (auth-relevant storage vocabulary)
		"browser_cookie_set", "browser_cookie_delete", "browser_cookie_clear",
		"browser_set_storage_state",
		"browser_localstorage_set", "browser_localstorage_delete", "browser_localstorage_clear",
		"browser_sessionstorage_set", "browser_sessionstorage_delete", "browser_sessionstorage_clear",
	}
	vocabulary := map[string]bool{}
	for _, name := range verifiedPlaywright083Vocabulary {
		vocabulary[name] = true
	}
	for _, name := range wantSensitive {
		if !vocabulary[name] {
			t.Fatalf("sensitive name %q is not in the verified 0.0.83 tool list — do not invent names", name)
		}
		if !SensitiveAction(name) {
			t.Fatalf("verified tool %q must be classified sensitive", name)
		}
	}
	// The mapping partitions the whole vocabulary: every verified name is
	// either sensitive or ordinary, and nothing outside it is sensitive.
	for _, name := range verifiedPlaywright083Vocabulary {
		if SensitiveAction(name) && !contains(wantSensitive, name) {
			t.Fatalf("verified tool %q is sensitive but not in the expected set; update the ledger deliberately", name)
		}
	}
	if SensitiveAction("browser_navigate_hypothetical") {
		t.Fatal("unknown tool name must never be sensitive")
	}
}

func TestOrdinaryBrowserActionsPerPlanRuling(t *testing.T) {
	// navigation/click/screenshot/tabs stay ordinary (landing is covered by
	// the navigation gate); read-only observation and session management are
	// ordinary too. Borderline calls are ledger-recorded in the task report.
	ordinary := []string{
		ToolNavigate, "browser_navigate_back",
		"browser_drag", "browser_hover", "browser_handle_dialog",
		ToolScreenshot, "browser_snapshot", "browser_tabs",
		"browser_resize", "browser_close", "browser_console_messages", "browser_find",
		"browser_emulate_media", "browser_wait_for",
		"browser_network_requests", "browser_network_request",
		"browser_cookie_list", "browser_cookie_get", ToolStorageState,
		"browser_localstorage_list", "browser_localstorage_get",
		"browser_sessionstorage_list", "browser_sessionstorage_get",
	}
	for _, name := range ordinary {
		if !contains(verifiedPlaywright083Vocabulary, name) {
			t.Fatalf("ordinary name %q is not in the verified 0.0.83 tool list", name)
		}
		if SensitiveAction(name) {
			t.Fatalf("tool %q is ordinary per the plan ruling (landing covered by the navigation gate)", name)
		}
	}
}

func contains(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}

// --- One-use signed invocation tokens ---

// tokenFingerprint stands in for the approved request fingerprint.
const tokenFingerprint = "fingerprint-of-the-approved-request"

func TestInvocationTokenRoundTripAndBinding(t *testing.T) {
	key := []byte("test-hmac-key-material-32-bytes-xx")
	expires := time.Unix(2000000000, 0)
	token, err := MintInvocationToken(key, 7, "op-123", "browser_evaluate", tokenFingerprint, expires)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	operation, ok := VerifyInvocationToken(key, token, 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
	if !ok || operation != "op-123" {
		t.Fatalf("verify = (%q, %v), want op-123 true", operation, ok)
	}
}

func TestInvocationTokenVerificationFailsClosed(t *testing.T) {
	key := []byte("test-hmac-key-material-32-bytes-xx")
	otherKey := []byte("another-hmac-key-material-32-bytes")
	expires := time.Unix(2000000000, 0)
	token, err := MintInvocationToken(key, 7, "op-123", "browser_evaluate", tokenFingerprint, expires)
	if err != nil {
		t.Fatalf("mint: %v", err)
	}
	cases := []struct {
		name   string
		verify func() (string, bool)
	}{
		{"expired", func() (string, bool) {
			return VerifyInvocationToken(key, token, 7, "browser_evaluate", tokenFingerprint, expires.Add(time.Second))
		}},
		{"other lease", func() (string, bool) {
			return VerifyInvocationToken(key, token, 8, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"other action", func() (string, bool) {
			return VerifyInvocationToken(key, token, 7, "browser_type", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"other signing key", func() (string, bool) {
			return VerifyInvocationToken(otherKey, token, 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"tampered payload", func() (string, bool) {
			parts := strings.Split(token, ".")
			parts[0] = parts[0][:len(parts[0])-2] + "AA"
			return VerifyInvocationToken(key, strings.Join(parts, "."), 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"tampered signature", func() (string, bool) {
			parts := strings.Split(token, ".")
			parts[1] = parts[1][:len(parts[1])-2] + "AA"
			return VerifyInvocationToken(key, strings.Join(parts, "."), 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"malformed", func() (string, bool) {
			return VerifyInvocationToken(key, "not-a-token", 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
		{"empty", func() (string, bool) {
			return VerifyInvocationToken(key, "", 7, "browser_evaluate", tokenFingerprint, expires.Add(-time.Minute))
		}},
	}
	for _, testCase := range cases {
		if operation, ok := testCase.verify(); ok {
			t.Fatalf("%s: verification unexpectedly accepted the token (operation %q)", testCase.name, operation)
		}
	}
}

func TestMintInvocationTokenRequiresKeyAndInputs(t *testing.T) {
	if _, err := MintInvocationToken(nil, 7, "op", "browser_evaluate", tokenFingerprint, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("mint without a key must fail")
	}
	if _, err := MintInvocationToken([]byte("k"), 7, "", "browser_evaluate", tokenFingerprint, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("mint without an operation id must fail")
	}
	if _, err := MintInvocationToken([]byte("k"), 7, "op", "", tokenFingerprint, time.Now().Add(time.Minute)); err == nil {
		t.Fatal("mint without an action must fail")
	}
}

// --- Non-blocking approval flow ---

// fakeApprovalDeps records every side effect the flow triggers, mirroring the
// real surfaces: the lease store transitions, the intercept approval queue and
// the pending-row status.
type fakeApprovalDeps struct {
	mu sync.Mutex

	leases map[int64]fakeLeaseRow

	awaitCalls   []string // "id:op"
	clearCalls   []string // "id:detail"
	blockCalls   []string // "id:detail"
	consumeCalls []string // "id:op"
	consumeErr   map[string]error

	enqueued []fakeEnqueue
	status   map[int64]string
	// statusReads counts how often the flow read a pending row's status.
	statusReads int
	// statusErr, when set, is returned instead of the recorded status.
	statusErr error

	now    time.Time
	loadFn func(leaseID int64) (LeaseState, error)

	pendingSeq int64
}

type fakeLeaseRow struct {
	status   string
	awaiting string
}

type fakeEnqueue struct {
	operationID string
	action      string
	metadata    string
}

func newFakeApprovalDeps() *fakeApprovalDeps {
	return &fakeApprovalDeps{
		leases:     map[int64]fakeLeaseRow{7: {status: "active"}},
		status:     map[int64]string{},
		consumeErr: map[string]error{},
		now:        time.Unix(1000000, 0),
	}
}

func (f *fakeApprovalDeps) load(leaseID int64) (LeaseState, error) {
	if f.loadFn != nil {
		return f.loadFn(leaseID)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	row, ok := f.leases[leaseID]
	if !ok {
		return LeaseState{}, nil
	}
	return LeaseState{Found: true, Status: row.status, AwaitingOperation: row.awaiting}, nil
}

func (f *fakeApprovalDeps) await(leaseID int64, operationID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.leases[leaseID]
	row.status = "awaiting_approval"
	row.awaiting = operationID
	f.leases[leaseID] = row
	f.awaitCalls = append(f.awaitCalls, fmt.Sprintf("%d:%s", leaseID, operationID))
	return nil
}

func (f *fakeApprovalDeps) clear(leaseID int64, detail string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.leases[leaseID]
	row.status = "active"
	row.awaiting = ""
	f.leases[leaseID] = row
	f.clearCalls = append(f.clearCalls, fmt.Sprintf("%d:%s", leaseID, detail))
	return nil
}

func (f *fakeApprovalDeps) block(leaseID int64, detail string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	row := f.leases[leaseID]
	row.status = "blocked"
	row.awaiting = ""
	f.leases[leaseID] = row
	f.blockCalls = append(f.blockCalls, fmt.Sprintf("%d:%s", leaseID, detail))
	return nil
}

func (f *fakeApprovalDeps) consume(leaseID int64, operationID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.consumeCalls = append(f.consumeCalls, fmt.Sprintf("%d:%s", leaseID, operationID))
	if err := f.consumeErr[fmt.Sprintf("%d:%s", leaseID, operationID)]; err != nil {
		return err
	}
	// Mirror the real single-use SQL guard: the lease must still be
	// awaiting this exact operation.
	row := f.leases[leaseID]
	if row.status != "awaiting_approval" || row.awaiting != operationID {
		return ErrApprovalConsumed
	}
	row.status = "active"
	row.awaiting = ""
	f.leases[leaseID] = row
	return nil
}

func (f *fakeApprovalDeps) enqueue(ctx context.Context, operationID, action string, metadata json.RawMessage) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingSeq++
	id := f.pendingSeq
	f.status[id] = "pending"
	f.enqueued = append(f.enqueued, fakeEnqueue{operationID: operationID, action: action, metadata: string(metadata)})
	return id, nil
}

func (f *fakeApprovalDeps) approvalStatus(pendingID int64) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.statusReads++
	if f.statusErr != nil {
		return "", f.statusErr
	}
	status, ok := f.status[pendingID]
	if !ok {
		return "", fmt.Errorf("approval record %d is missing", pendingID)
	}
	return status, nil
}

func (f *fakeApprovalDeps) approvalStatusReads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statusReads
}

func (f *fakeApprovalDeps) snapshotLease(leaseID int64) fakeLeaseRow {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.leases[leaseID]
}

func (f *fakeApprovalDeps) deps() ApprovalFlowDeps {
	return ApprovalFlowDeps{
		LoadLease:       f.load,
		AwaitApproval:   f.await,
		ClearApproval:   f.clear,
		BlockLease:      f.block,
		ConsumeApproval: f.consume,
		EnqueueApproval: f.enqueue,
		ApprovalStatus:  f.approvalStatus,
		Now:             func() time.Time { return f.now },
		ApprovalWindow:  time.Hour,
		TokenTTL:        10 * time.Minute,
		Key:             []byte("flow-test-hmac-key-material-xxxx"),
	}
}

func newTestFlow(t *testing.T, fake *fakeApprovalDeps) *ApprovalFlow {
	t.Helper()
	flow, err := NewApprovalFlow(fake.deps())
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}
	return flow
}

func TestApprovalFlowAskReturnsImmediatelyWithOperationAndAwaitingLease(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{"function":"1+1"}`))
	if decision.Allowed || decision.Outcome != OutcomeApprovalRequired || decision.OperationID == "" {
		t.Fatalf("ask = %+v, want APPROVAL_REQUIRED with an operation id", decision)
	}
	// Non-blocking by construction: the flow never consults the approval
	// status on the ask path and returns before any human decision exists.
	if got := fake.approvalStatusReads(); got != 0 {
		t.Fatalf("ask path read the approval status %d times; it must return without waiting", got)
	}
	lease := fake.snapshotLease(7)
	if lease.status != "awaiting_approval" || lease.awaiting != decision.OperationID {
		t.Fatalf("lease = %+v, want awaiting_approval carrying the operation id", lease)
	}
	if len(fake.enqueued) != 1 || fake.enqueued[0].action != "browser_evaluate" || fake.enqueued[0].operationID != decision.OperationID {
		t.Fatalf("enqueued = %+v, want exactly one real approval request for the action", fake.enqueued)
	}
	if fake.enqueued[0].metadata != `{"function":"1+1"}` {
		t.Fatalf("approval metadata = %q, want the tool input passed through for human review", fake.enqueued[0].metadata)
	}
}

func TestApprovalFlowReAskWithinWindowReusesOperationWithoutRequeue(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	first := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	fake.now = fake.now.Add(10 * time.Minute) // inside the one-hour window
	second := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))

	if second.Outcome != OutcomeApprovalRequired || second.OperationID != first.OperationID {
		t.Fatalf("re-ask = %+v, want the same pending operation %q", second, first.OperationID)
	}
	if len(fake.enqueued) != 1 || len(fake.awaitCalls) != 1 {
		t.Fatalf("re-ask re-enqueued or re-await: enqueued=%d await=%d, want 1/1", len(fake.enqueued), len(fake.awaitCalls))
	}
}

func TestApprovalFlowApprovalMintsOneUseTokenConsumedExactlyOnce(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	ask := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if ask.Outcome != OutcomeApprovalRequired {
		t.Fatalf("ask = %+v", ask)
	}
	// The human approves the enqueued pending row.
	fake.mu.Lock()
	fake.status[1] = "allowed"
	fake.mu.Unlock()

	allowed := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if !allowed.Allowed || allowed.Outcome != OutcomeAllowed || allowed.Token == "" {
		t.Fatalf("approved re-invocation = %+v, want allowed carrying a signed invocation token", allowed)
	}
	if operation, ok := VerifyInvocationToken([]byte("flow-test-hmac-key-material-xxxx"), allowed.Token, 7, "browser_evaluate", ApprovalRequestFingerprint("browser_evaluate", json.RawMessage(`{}`)), fake.now.Add(time.Minute)); !ok || operation != ask.OperationID {
		t.Fatalf("minted token does not verify for its lease/action binding: (%q, %v)", operation, ok)
	}
	if len(fake.consumeCalls) != 1 || fake.consumeCalls[0] != fmt.Sprintf("7:%s", ask.OperationID) {
		t.Fatalf("consume calls = %v, want exactly one consumption of the approval", fake.consumeCalls)
	}
	if lease := fake.snapshotLease(7); lease.status != "active" || lease.awaiting != "" {
		t.Fatalf("lease after consumption = %+v, want active with the pending operation cleared", lease)
	}

	// Single use: the spent approval cannot authorize a second invocation.
	// The next ask starts a fresh operation instead.
	fake.mu.Lock()
	fake.status[1] = "allowed"
	fake.mu.Unlock()
	next := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if next.Outcome != OutcomeApprovalRequired || next.OperationID == ask.OperationID {
		t.Fatalf("post-consumption ask = %+v, want a fresh APPROVAL_REQUIRED operation (the approval was one-use)", next)
	}
}

func TestApprovalFlowRejectionFailsClosedAndClearsPendingOperation(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	ask := flow.Authorize(t.Context(), 7, "browser_type", json.RawMessage(`{}`))
	fake.mu.Lock()
	fake.status[1] = "denied"
	fake.mu.Unlock()

	rejected := flow.Authorize(t.Context(), 7, "browser_type", json.RawMessage(`{}`))
	if rejected.Allowed || rejected.Outcome != OutcomeDenied {
		t.Fatalf("rejection = %+v, want fail-closed denial", rejected)
	}
	if lease := fake.snapshotLease(7); lease.status != "active" || lease.awaiting != "" {
		t.Fatalf("lease after rejection = %+v, want active with the stale operation cleared", lease)
	}
	// The lease stays usable: a different action can ask again.
	fresh := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if fresh.Outcome != OutcomeApprovalRequired || fresh.OperationID == ask.OperationID {
		t.Fatalf("ask after rejection = %+v, want a fresh pending operation", fresh)
	}
}

func TestApprovalFlowTimeoutBlocksTheLeaseNeverDisproves(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	fake.now = fake.now.Add(2 * time.Hour) // beyond the one-hour window, still pending

	timedOut := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if timedOut.Allowed || timedOut.Outcome != OutcomeDenied {
		t.Fatalf("timeout = %+v, want denial", timedOut)
	}
	if len(fake.blockCalls) != 1 {
		t.Fatalf("block calls = %v, want the lease moved to blocked on timeout", fake.blockCalls)
	}
	lease := fake.snapshotLease(7)
	if lease.status != "blocked" {
		t.Fatalf("lease after timeout = %+v, want blocked (held, never disproved)", lease)
	}
	if lease.status == "failed" || lease.status == "released" {
		t.Fatalf("timeout must never disprove or release the lease: %+v", lease)
	}
	// blocked holds the lease and can ask again.
	again := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if again.Outcome != OutcomeApprovalRequired {
		t.Fatalf("re-ask after timeout = %+v, want the lease able to ask again", again)
	}
}

func TestApprovalFlowReAskAfterCrashClearedAwaitingReEntersApproval(t *testing.T) {
	fake := newFakeApprovalDeps()
	first := newTestFlow(t, fake)

	crashed := first.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if crashed.Outcome != OutcomeApprovalRequired {
		t.Fatalf("ask = %+v", crashed)
	}
	// A supervisor crash cleared the in-process registry (Task 3 finding),
	// but the lease row still carries the stale awaiting operation. The
	// pending operation is invalidated; a re-request after restart re-enters
	// awaiting_approval with a fresh operation id.
	second := newTestFlow(t, fake)
	reask := second.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if reask.Outcome != OutcomeApprovalRequired || reask.OperationID == crashed.OperationID {
		t.Fatalf("re-ask after crash = %+v, want a fresh operation (the stale one is invalidated)", reask)
	}
	lease := fake.snapshotLease(7)
	if lease.status != "awaiting_approval" || lease.awaiting != reask.OperationID {
		t.Fatalf("lease = %+v, want awaiting_approval with the fresh operation", lease)
	}
	if len(fake.enqueued) != 2 {
		t.Fatalf("enqueued = %d, want a second real approval request after restart", len(fake.enqueued))
	}
}

func TestApprovalFlowSecondSensitiveActionWhilePendingFailsClosed(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	other := flow.Authorize(t.Context(), 7, "browser_file_upload", json.RawMessage(`{}`))
	if other.Allowed || other.Outcome != OutcomeDenied {
		t.Fatalf("concurrent second action = %+v, want fail-closed denial while another approval is pending", other)
	}
	if len(fake.enqueued) != 1 {
		t.Fatalf("enqueued = %d, want the second action not to enqueue behind the first", len(fake.enqueued))
	}
}

func TestApprovalFlowFailsClosedOnMissingLeaseAndDependencyErrors(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)
	if decision := flow.Authorize(t.Context(), 0, "browser_evaluate", json.RawMessage(`{}`)); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("no lease id: %+v, want fail-closed denial", decision)
	}

	fake = newFakeApprovalDeps()
	fake.leases = map[int64]fakeLeaseRow{}
	flow = newTestFlow(t, fake)
	if decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`)); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("lease not found: %+v, want fail-closed denial", decision)
	}

	fake = newFakeApprovalDeps()
	fake.loadFn = func(int64) (LeaseState, error) { return LeaseState{}, fmt.Errorf("store unavailable") }
	flow = newTestFlow(t, fake)
	if decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`)); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("lease read error: %+v, want fail-closed denial", decision)
	}

	// An enqueue failure rolls the lease back out of awaiting so no stale
	// operation survives a request the queue never accepted.
	fake = newFakeApprovalDeps()
	deps := fake.deps()
	deps.EnqueueApproval = func(context.Context, string, string, json.RawMessage) (int64, error) {
		return 0, fmt.Errorf("approval queue unavailable")
	}
	flow, err := NewApprovalFlow(deps)
	if err != nil {
		t.Fatalf("NewApprovalFlow: %v", err)
	}
	if decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`)); decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("enqueue failure: %+v, want fail-closed denial", decision)
	}
	if lease := fake.snapshotLease(7); lease.status != "active" {
		t.Fatalf("enqueue failure left the lease %q; the stale awaiting must be rolled back", lease.status)
	}
}

func TestApprovalFlowStatusReadFailureFailsClosedOnReCheck(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	fake.mu.Lock()
	fake.statusErr = fmt.Errorf("approval store unavailable")
	fake.mu.Unlock()

	decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("status read failure = %+v, want fail-closed denial", decision)
	}
}

func TestApprovalFlowConsumeFailureFailsClosed(t *testing.T) {
	fake := newFakeApprovalDeps()
	flow := newTestFlow(t, fake)

	ask := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	fake.mu.Lock()
	fake.status[1] = "allowed"
	fake.consumeErr[fmt.Sprintf("7:%s", ask.OperationID)] = ErrApprovalConsumed
	fake.mu.Unlock()

	decision := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if decision.Allowed || decision.Outcome != OutcomeDenied {
		t.Fatalf("consume failure = %+v, want fail-closed denial (single-use guard)", decision)
	}
	// The failed consumption is spent: the next ask is fresh.
	next := flow.Authorize(t.Context(), 7, "browser_evaluate", json.RawMessage(`{}`))
	if next.Outcome != OutcomeApprovalRequired || next.OperationID == ask.OperationID {
		t.Fatalf("ask after consume failure = %+v, want a fresh operation", next)
	}
}

func TestNewApprovalFlowValidatesDependencies(t *testing.T) {
	base := newFakeApprovalDeps().deps()
	if _, err := NewApprovalFlow(ApprovalFlowDeps{}); err == nil {
		t.Fatal("empty deps must fail construction")
	}
	keyless := base
	keyless.Key = nil
	if _, err := NewApprovalFlow(keyless); err == nil {
		t.Fatal("missing signing key must fail construction")
	}
	noEnqueue := base
	noEnqueue.EnqueueApproval = nil
	if _, err := NewApprovalFlow(noEnqueue); err == nil {
		t.Fatal("missing enqueue surface must fail construction")
	}
	if _, err := NewApprovalFlow(base); err != nil {
		t.Fatalf("complete deps: %v", err)
	}
}

// Review finding p3-policy-09(b): the gate read only the host, so ws://example.com and
// chrome://settings were judged as ordinary web targets. The caller checks http/https
// today; the gate is what a future caller inherits.
func TestPolicyGateRefusesNonWebSchemes(t *testing.T) {
	scope := &policyScopeFake{allowed: map[string]bool{"example.com": true, "settings": true}}
	gate := newTestGate(scope, staticSettings{})
	for _, raw := range []string{
		"ws://example.com/socket",
		"wss://example.com/socket",
		"chrome://settings",
		"file:///etc/passwd",
		"about:blank",
	} {
		decision, err := gate.Check(context.Background(), mustURL(t, raw), KindNavigation)
		if err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		if decision.Allowed {
			t.Fatalf("%s must not be navigable even when its host is in scope", raw)
		}
	}
	// http and https still work.
	for _, raw := range []string{"http://example.com/", "https://EXAMPLE.com/x"} {
		decision, err := gate.Check(context.Background(), mustURL(t, raw), KindNavigation)
		if err != nil || !decision.Allowed {
			t.Fatalf("%s must be allowed: %+v %v", raw, decision, err)
		}
	}
}

// The scope receives the whole URL, so a URL-shaped block rule can match navigation.
// Passing only the host meant exact_url/fuzzy_url rules never applied to it.
func TestPolicyGateHandsTheURLToScope(t *testing.T) {
	var seen []string
	gate := NewPolicyGate(PolicyGateDeps{Scope: func(target *url.URL) bool {
		seen = append(seen, target.String())
		return false
	}})
	decision, err := gate.Check(context.Background(), mustURL(t, "https://example.com/admin/delete?x=1"), KindNavigation)
	if err != nil {
		t.Fatal(err)
	}
	if decision.Allowed {
		t.Fatal("the scope refused, so the gate must refuse")
	}
	if len(seen) != 1 || seen[0] != "https://example.com/admin/delete?x=1" {
		t.Fatalf("scope saw %v, want the full URL", seen)
	}
}
