// Scope gate, sensitive-action classification and the non-blocking approval
// flow for browser actions.
//
// The navigation gate is pure: it decides from the URL, the task's asset
// scope and the set-once global flow settings, never from network state, so
// an agent-initiated navigation is refused before any request leaves. The
// approval flow is non-blocking (spec §4): an ask enqueues the real human
// approval and returns APPROVAL_REQUIRED with an operation id at once, the
// lease enters awaiting_approval, and no worker thread ever waits.
package browser

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Decision outcomes. Every refusal is typed so the caller can distinguish an
// out-of-scope navigation from an out-of-scope redirect from a download that
// needs authorization from a plain denial.
const (
	OutcomeAllowed            = "allowed"
	OutcomeOutOfScope         = "out_of_scope"
	OutcomeRedirectOutOfScope = "redirect_out_of_scope"
	OutcomeApprovalRequired   = "approval_required"
	OutcomeDenied             = "denied"
)

// Request kinds the gate distinguishes. The kind decides which flow rule
// applies, not just the label.
const (
	// KindNavigation is an agent-initiated top-level navigation. It is
	// asset-gate enforced and refused pre-request when out of scope.
	KindNavigation = "navigation"
	// KindRedirect is a server-issued redirect of a request already in
	// flight. In-scope and declared flow hosts are followed and observed;
	// anything else is not followed — the Location header is captured in
	// traffic and the refusal names the host.
	KindRedirect = "redirect"
	// KindSubresource is a page-initiated subresource (CDN, fonts, SSO
	// widgets). It proceeds and is recorded as an observation, never
	// promoted into asset scope.
	KindSubresource = "subresource"
	// KindDownload is a file download. It always requires explicit
	// authorization.
	KindDownload = "download"
)

// Decision is the verdict of one navigation-gate check.
type Decision struct {
	Allowed bool
	Outcome string
	Host    string
}

// NavigationGate checks one target for one request kind before the request
// leaves. Implementations must be safe for concurrent use.
type NavigationGate interface {
	Check(ctx context.Context, target *url.URL, kind string) (Decision, error)
}

// FlowSettings are the set-once global browser policy settings: the identity
// flow-host list and the collaborator host. They are declared once per
// deployment, are never per-task allow rules, and never widen the asset gate
// for agent-initiated wandering — a flow host may be followed on a redirect
// but an agent-initiated navigation to it is still refused.
type FlowSettings struct {
	FlowHosts        []string
	CollaboratorHost string
}

// SettingsReader reads the set-once global flow settings. The server wires
// this over its settings store; tests fake it.
type SettingsReader interface {
	FlowSettings(ctx context.Context) (FlowSettings, error)
}

// PolicyGateDeps wires the gate's two narrow surfaces. Both are optional;
// missing surfaces fail closed.
type PolicyGateDeps struct {
	// Scope reports whether an agent-initiated navigation to one host is
	// inside the task's asset scope (the block-first-then-allow asset
	// gate). Nil means every navigation is out of scope.
	// Scope answers whether a navigation target is inside the task's asset scope.
	// It receives the whole URL so a URL-shaped block rule (exact_url/fuzzy_url) can
	// match: passing only the host meant those rules never applied to navigation.
	Scope func(target *url.URL) bool
	// Settings reads the set-once global flow-host list and collaborator
	// host. Nil means neither is declared.
	Settings SettingsReader
	// AllowPrivateNetwork mirrors the lease's AllowPrivateNetwork decision
	// (IN-8): when false (the default), subresource requests to
	// private/link-local/unspecified literal IPs are denied at the gate —
	// engine containers sit on the DB network, so a page that can pull a
	// subresource from 10.x/169.254.x is a browser-as-SSRF primitive. When
	// true (an explicitly private-network lease), they proceed.
	AllowPrivateNetwork bool
}

// PolicyGate is the production NavigationGate over a task's asset scope and
// the global flow settings.
type PolicyGate struct {
	deps PolicyGateDeps
}

// NewPolicyGate builds a gate from its narrow dependencies.
func NewPolicyGate(deps PolicyGateDeps) *PolicyGate {
	return &PolicyGate{deps: deps}
}

// Check applies the flow rules for one request kind:
//
//   - navigation: asset-gate enforced; out of scope is refused pre-request
//     with a typed out_of_scope decision naming the host.
//   - redirect: an in-scope target is followed; a host in the global
//     identity/flow-host list or the collaborator-host setting is followed
//     and observed and is NEVER promoted into asset scope; anything else is
//     not followed — the Location header is already captured in traffic, and
//     the typed redirect_out_of_scope decision names the host so the
//     open-redirect proof is complete at the header.
//   - subresource: proceeds and is recorded as an observation by the caller;
//     never promoted into scope.
//   - download: asset-gate enforced like a navigation (an out-of-scope host is
//     refused pre-request), then always requires explicit authorization; the
//     caller must run the approval flow before performing it.
func (g *PolicyGate) Check(ctx context.Context, target *url.URL, kind string) (Decision, error) {
	if target == nil {
		return Decision{}, errors.New("browser policy: navigation target is required")
	}
	// Only http and https are navigable targets. The caller checks this today, but the
	// gate is the boundary a future caller inherits: without this, `ws://example.com`
	// and `chrome://settings` reached the policy with host `example.com` / `settings`
	// and were judged as ordinary web targets.
	if scheme := strings.ToLower(target.Scheme); scheme != "http" && scheme != "https" {
		return Decision{Allowed: false, Outcome: OutcomeDenied}, nil
	}
	host := normalizePolicyHost(target.Hostname())
	if host == "" {
		// A host-less scheme (javascript:, data:, about:) can never be
		// inside asset scope; fail closed with a typed denial.
		return Decision{Allowed: false, Outcome: OutcomeDenied}, nil
	}
	switch kind {
	case KindNavigation:
		if !g.inScope(target) {
			return Decision{Allowed: false, Outcome: OutcomeOutOfScope, Host: host}, nil
		}
		return Decision{Allowed: true, Outcome: OutcomeAllowed, Host: host}, nil
	case KindRedirect:
		if g.inScope(target) {
			return Decision{Allowed: true, Outcome: OutcomeAllowed, Host: host}, nil
		}
		if g.followHost(ctx, host) {
			// Followed and observed. The decision deliberately does not
			// widen scope: only Scope decides in-scope, so a later
			// agent-initiated navigation to this host is still refused.
			return Decision{Allowed: true, Outcome: OutcomeAllowed, Host: host}, nil
		}
		return Decision{Allowed: false, Outcome: OutcomeRedirectOutOfScope, Host: host}, nil
	case KindSubresource:
		// IN-8: a page-initiated subresource may be OBSERVED, but it must not
		// become a read primitive into the container network. Private,
		// link-local and unspecified literal targets are denied unless this
		// lease explicitly allows private network access. (Hostname targets
		// are not resolved here — the gate is pure — so this covers literal
		// IPs, which is the shape an SSRF probe from page JS takes.)
		if !g.deps.AllowPrivateNetwork && isBlockedSubresourceHost(host) {
			return Decision{Allowed: false, Outcome: OutcomeDenied, Host: host}, nil
		}
		return Decision{Allowed: true, Outcome: OutcomeAllowed, Host: host}, nil
	case KindDownload:
		// A download is still a request the engine sends, so the asset gate
		// decides first: an out-of-scope host is refused pre-request exactly
		// like a navigation, never merely "approved". Only an in-scope target
		// reaches the explicit-authorization step.
		if !g.inScope(target) {
			return Decision{Allowed: false, Outcome: OutcomeOutOfScope, Host: host}, nil
		}
		return Decision{Allowed: false, Outcome: OutcomeApprovalRequired, Host: host}, nil
	default:
		return Decision{}, fmt.Errorf("browser policy: unknown request kind %q", kind)
	}
}

// isBlockedSubresourceHost reports whether a (normalized) host is a literal
// IP in a private, loopback, link-local, unspecified or multicast range.
func isBlockedSubresourceHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false // a hostname: the pure gate does not resolve it
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() ||
		addr.IsUnspecified() || addr.IsMulticast() || addr.IsPrivate() {
		return true
	}
	// CGNAT shared address space 100.64.0.0/10.
	if addr.Is4() {
		b := addr.As4()
		if b[0] == 100 && b[1] >= 64 && b[1] <= 127 {
			return true
		}
	}
	return false
}

func (g *PolicyGate) inScope(target *url.URL) bool {
	if g.deps.Scope == nil || target == nil {
		return false
	}
	return g.deps.Scope(target)
}

// followHost reports whether a redirect to host may be followed and observed
// under the global flow rules. Settings that cannot be read fail closed: the
// redirect is not followed.
func (g *PolicyGate) followHost(ctx context.Context, host string) bool {
	if g.deps.Settings == nil {
		return false
	}
	settings, err := g.deps.Settings.FlowSettings(ctx)
	if err != nil {
		return false
	}
	for _, declared := range settings.FlowHosts {
		if normalizePolicyHost(declared) == host {
			return true
		}
	}
	return normalizePolicyHost(settings.CollaboratorHost) == host
}

// normalizePolicyHost canonicalizes one host for scope and flow matching:
// case-folded, root-dot trimmed. IP literals are compared in their bare
// canonical form, matching how url.URL.Hostname reports them.
func normalizePolicyHost(host string) string {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(host), ".")))
	if host == "" {
		return ""
	}
	if address, err := netip.ParseAddr(host); err == nil {
		return address.Unmap().String()
	}
	return host
}

// --- Sensitive browser actions -------------------------------------------
//
// The mapping is derived from the Dockerfile-pinned @playwright/mcp@0.0.83
// tool lists (default 25 tools; 42 with --caps storage), re-verified live
// for this task by running the pinned server and issuing initialize +
// notifications/initialized + tools/list. Sensitive classes per the plan:
// form/type/press/select interaction, code evaluation, file transfer in
// either direction (the 0.0.83 download class — the server has no explicit
// download tool, downloads are gated as the download request kind), and
// browser-state mutation from the storage vocabulary. Navigation, click,
// pointer interaction, screenshots, snapshots and tabs stay ordinary: their
// landing is covered by the navigation gate. Borderline rulings are recorded
// in the task-5 ledger (handle_dialog is click-class; emulate_media and
// resize change client-side emulation only; storage/cookie READS are
// observation; network_requests/console/find/wait_for are read-only).

var sensitiveBrowserActions = map[string]bool{
	// code execution (evaluate class)
	"browser_evaluate":        true,
	"browser_run_code_unsafe": true,
	// form/type/press/select interaction classes
	// browser_click is included because a click can navigate or submit with no
	// URL in its arguments, so the scope gate cannot pre-check its destination.
	"browser_click":         true,
	"browser_fill_form":     true,
	"browser_type":          true,
	"browser_press_key":     true,
	"browser_select_option": true,
	// file transfer in either direction (the 0.0.83 download class)
	"browser_file_upload": true,
	"browser_drop":        true,
	// browser-state mutation (auth-relevant storage vocabulary)
	"browser_cookie_set":            true,
	"browser_cookie_delete":         true,
	"browser_cookie_clear":          true,
	"browser_set_storage_state":     true,
	"browser_localstorage_set":      true,
	"browser_localstorage_delete":   true,
	"browser_localstorage_clear":    true,
	"browser_sessionstorage_set":    true,
	"browser_sessionstorage_delete": true,
	"browser_sessionstorage_clear":  true,
}

// SensitiveAction reports whether one MCP browser tool name is a sensitive
// action that requires explicit authorization before it runs. Unknown names
// are never sensitive; they are refused by the surfaces that enumerate tools.
func SensitiveAction(tool string) bool {
	return sensitiveBrowserActions[tool]
}

// autoApproveExcludedActions are sensitive actions browser_auto_approve must
// NEVER mint tokens for (IN-9): file upload is session-takeover-shaped and
// run_code executes arbitrary code in the Playwright driver process, so one
// operator flag (plus a prompt injection) must not turn either into an
// unattended capability. Both always take the human APPROVAL_REQUIRED path.
var autoApproveExcludedActions = map[string]bool{
	"browser_file_upload":     true,
	"browser_run_code_unsafe": true,
}

// NOTE: browser_evaluate is deliberately NOT in the exclusion set above and is
// not classifier-gated: under browser_auto_approve any evaluate payload
// auto-mints (operator directive: unattended workers must not stall on eval
// approvals). browser_run_code_unsafe executes arbitrary code in the
// Playwright driver process, so no token heuristic may auto-mint it: it is
// excluded from browser_auto_approve and always takes the human path below.
// RunCodeReadOnlyShape remains defence-in-depth and fail-closed.

// AutoApproveExcluded reports whether action is excluded from auto-approve.
func AutoApproveExcluded(action string) bool { return autoApproveExcludedActions[action] }

// --- Action authorization decisions --------------------------------------

// ActionDecision is the authorization verdict for one sensitive browser
// action. The ask outcome carries the pending operation id; the allowed
// outcome carries the one-use signed invocation token.
type ActionDecision struct {
	Allowed     bool
	Outcome     string // approval_required | allowed | denied
	OperationID string
	Token       string
	Message     string
}

// ActionApprovalRequired builds the non-blocking ask verdict: the caller
// returns to the agent with APPROVAL_REQUIRED and the operation id, and the
// lease is awaiting_approval.
func ActionApprovalRequired(operationID, message string) ActionDecision {
	return ActionDecision{Outcome: OutcomeApprovalRequired, OperationID: operationID, Message: message}
}

// ActionAllowedWithToken builds the authorized verdict carrying the one-use
// signed invocation token minted for exactly this approval.
func ActionAllowedWithToken(token string) ActionDecision {
	return ActionDecision{Allowed: true, Outcome: OutcomeAllowed, Token: token}
}

// ActionDenied builds a fail-closed verdict.
func ActionDenied(message string) ActionDecision {
	return ActionDecision{Outcome: OutcomeDenied, Message: message}
}

// --- One-use signed invocation tokens ------------------------------------

const invocationTokenVersion = 1

// invocationTokenPayload is the signed body of a browser invocation token.
// It is not a bearer: it authorizes exactly one sensitive action on one
// lease, expires, and is consumed with the approval it was minted from.
type invocationTokenPayload struct {
	Version     int    `json:"v"`
	LeaseID     int64  `json:"lease"`
	OperationID string `json:"op"`
	Action      string `json:"action"`
	ExpiresAt   int64  `json:"exp"`
	// Fingerprint is the exact request the human approved (see
	// ApprovalRequestFingerprint). A token without it backs no invocation:
	// approving "navigate with these arguments" must not authorise a
	// different request under the same action name.
	Fingerprint string `json:"fp,omitempty"`
}

// ApprovalRequestFingerprint is the canonical identity of ONE requested
// browser action: the action name plus the exact arguments the human is shown.
// The approval binds this fingerprint, not just the action name, so approving
// a harmless form fill cannot authorise a different fill, a different URL or
// arbitrary JavaScript under the same action.
//
// The metadata is canonicalised through encoding/json (which sorts object
// keys) so the same request always fingerprints the same way regardless of how
// the caller built its JSON.
func ApprovalRequestFingerprint(action string, metadata json.RawMessage) string {
	canonical := metadata
	var decoded any
	if len(metadata) > 0 && json.Unmarshal(metadata, &decoded) == nil {
		if reencoded, err := json.Marshal(decoded); err == nil {
			canonical = reencoded
		}
	}
	sum := sha256.Sum256(append(append([]byte(strings.TrimSpace(action)), 0), canonical...))
	return hex.EncodeToString(sum[:16])
}

// MintInvocationToken signs one invocation token binding a lease, the
// approved operation, the action and the exact approved request, expiring at
// the given time. The key is held by the server and never persisted.
func MintInvocationToken(key []byte, leaseID int64, operationID, action, fingerprint string, expires time.Time) (string, error) {
	if len(key) == 0 {
		return "", errors.New("browser policy: invocation token key is required")
	}
	if leaseID <= 0 {
		return "", errors.New("browser policy: invocation token lease is required")
	}
	operationID = strings.TrimSpace(operationID)
	if operationID == "" {
		return "", errors.New("browser policy: invocation token operation is required")
	}
	action = strings.TrimSpace(action)
	if action == "" {
		return "", errors.New("browser policy: invocation token action is required")
	}
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return "", errors.New("browser policy: invocation token request fingerprint is required")
	}
	payload, err := json.Marshal(invocationTokenPayload{
		Version: invocationTokenVersion, LeaseID: leaseID,
		OperationID: operationID, Action: action, ExpiresAt: expires.Unix(),
		Fingerprint: fingerprint,
	})
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), nil
}

// VerifyInvocationToken checks the signature, expiry, lease/action binding and
// the exact approved request (fingerprint) of one invocation token and returns
// its operation id. Single use is not a property of the token itself: the
// approval it was minted from is consumed exactly once (see ApprovalFlow), so a
// token can only ever back one invocation.
func VerifyInvocationToken(key []byte, token string, leaseID int64, action, fingerprint string, now time.Time) (string, bool) {
	if len(key) == 0 || token == "" {
		return "", false
	}
	encodedPayload, encodedMAC, ok := strings.Cut(token, ".")
	if !ok {
		return "", false
	}
	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return "", false
	}
	mac, err := base64.RawURLEncoding.DecodeString(encodedMAC)
	if err != nil {
		return "", false
	}
	expected := hmac.New(sha256.New, key)
	expected.Write(payload)
	if !hmac.Equal(expected.Sum(nil), mac) {
		return "", false
	}
	var parsed invocationTokenPayload
	if err := json.Unmarshal(payload, &parsed); err != nil {
		return "", false
	}
	if parsed.Version != invocationTokenVersion {
		return "", false
	}
	if parsed.LeaseID != leaseID || parsed.Action != action {
		return "", false
	}
	// The token authorises exactly the request the human approved. A token
	// minted for one request never backs a different one under the same action.
	if fingerprint == "" || parsed.Fingerprint != strings.TrimSpace(fingerprint) {
		return "", false
	}
	if parsed.ExpiresAt <= 0 || now.Unix() > parsed.ExpiresAt {
		return "", false
	}
	return parsed.OperationID, true
}

// --- Non-blocking approval flow -------------------------------------------

// Approval flow defaults. The approval window mirrors the interceptor's
// default ask window (300s); an invocation token is minted for immediate
// use, so its TTL only needs to cover one agent turn.
const (
	DefaultApprovalWindow     = 300 * time.Second
	DefaultInvocationTokenTTL = 300 * time.Second
)

// ErrApprovalConsumed marks a consumption attempt against an approval that
// is no longer pending for this exact operation (already used, replaced, or
// cleared). It fails closed.
var ErrApprovalConsumed = errors.New("browser approval: the pending approval was already consumed or replaced")

// LeaseState is the approval-relevant slice of one lease row.
type LeaseState struct {
	Found             bool
	Status            string
	AwaitingOperation string
}

// ApprovalFlowDeps are the narrow surfaces the approval flow needs. The
// server wires them over the lease store, the intercept approval queue and
// the pending-row reader; tests fake them. Every surface must fail closed
// on error.
type ApprovalFlowDeps struct {
	// LoadLease reads the approval-relevant state of one lease,
	// owner-neutral (the approval flow, not the lease owner, asks).
	LoadLease func(leaseID int64) (LeaseState, error)
	// AwaitApproval moves the lease to awaiting_approval carrying the
	// pending operation id (lease-store SetStatus).
	AwaitApproval func(leaseID int64, operationID string) error
	// ClearApproval returns the lease to active, clearing a stale or spent
	// pending operation.
	ClearApproval func(leaseID int64, detail string) error
	// BlockLease marks the lease blocked — the approval-timeout outcome:
	// held, can ask again, never disproved.
	BlockLease func(leaseID int64, detail string) error
	// ConsumeApproval clears one pending approval and returns the lease to
	// active, single-use for the exact operation id.
	ConsumeApproval func(leaseID int64, operationID string) error
	// EnqueueApproval creates the real human approval request (an
	// intercept pending row) WITHOUT blocking anyone.
	EnqueueApproval func(ctx context.Context, operationID, action string, metadata json.RawMessage) (pendingID int64, err error)
	// ApprovalStatus reads the human decision for one enqueued approval:
	// "pending", "allowed" or "denied".
	ApprovalStatus func(pendingID int64) (string, error)
	// AutoApprove, when non-nil and returning true, pre-authorizes a sensitive
	// browser action on an already-validated held lease without blocking on a
	// human intercept click (parallels account_auto_approve / vision_auto_approve).
	// Lease ownership and navigation scope gates remain enforced; a genuine signed
	// invocation token is still minted for the exact request fingerprint.
	AutoApprove func(action string, metadata json.RawMessage) bool
	// AuditAutoApprove, when non-nil, is called whenever the flow mints a
	// token without a human decision (IN-9), so auto-mints leave an audit
	// trail. Optional: wiring may leave it nil.
	AuditAutoApprove func(action string, leaseID int64, operationID string)
	// Now is the flow clock.
	Now func() time.Time
	// ApprovalWindow is how long an approval may stay pending before the
	// lease blocks.
	ApprovalWindow time.Duration
	// TokenTTL is the lifetime of a minted invocation token.
	TokenTTL time.Duration
	// Key is the server-held HMAC key for invocation tokens. Never
	// persisted; a restart invalidates every outstanding token, which
	// matches the crash-cleared re-ask semantics.
	Key []byte
}

// pendingApproval is the in-process state of one enqueued ask. It is
// deliberately RAM-only: a crash clears it, which invalidates the pending
// operation (the re-ask after restart mints a fresh one).
type pendingApproval struct {
	operationID string
	leaseID     int64
	action      string
	// fingerprint is the exact request the human is deciding on. A later call
	// for the same action with different arguments is a different request and
	// must be re-asked, not silently approved.
	fingerprint string
	pendingID   int64
	enqueuedAt  time.Time
}

// ApprovalFlow runs the non-blocking authorization flow for sensitive
// browser actions. One instance serializes asks PER LEASE (IN-30: 32 lock
// stripes); an ask never waits for a human decision, and a slow lease-store
// call for one lease no longer stalls authorization for every other lease.
type ApprovalFlow struct {
	deps ApprovalFlowDeps
	// mu guards ONLY the pending map and is held for map operations, never
	// across DB calls (IN-30).
	mu      sync.RWMutex
	pending map[string]*pendingApproval // operation id -> state
	// stripes serialize Authorize calls per lease (leaseID % len). DB calls
	// run under the lease's stripe, so same-lease asks stay serialized
	// (the re-checks inside rely on it) while other leases proceed.
	stripes [32]sync.Mutex
}

func (f *ApprovalFlow) leaseStripe(leaseID int64) *sync.Mutex {
	return &f.stripes[uint64(leaseID)%uint64(len(f.stripes))]
}

// NewApprovalFlow validates the required surfaces and builds the flow.
func NewApprovalFlow(deps ApprovalFlowDeps) (*ApprovalFlow, error) {
	switch {
	case deps.LoadLease == nil:
		return nil, errors.New("browser approval: lease reader is required")
	case deps.AwaitApproval == nil:
		return nil, errors.New("browser approval: awaiting transition is required")
	case deps.ClearApproval == nil:
		return nil, errors.New("browser approval: clear transition is required")
	case deps.BlockLease == nil:
		return nil, errors.New("browser approval: block transition is required")
	case deps.ConsumeApproval == nil:
		return nil, errors.New("browser approval: approval consumption is required")
	case deps.EnqueueApproval == nil:
		return nil, errors.New("browser approval: approval enqueue is required")
	case deps.ApprovalStatus == nil:
		return nil, errors.New("browser approval: approval status reader is required")
	case len(deps.Key) == 0:
		return nil, errors.New("browser approval: signing key is required")
	}
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.ApprovalWindow <= 0 {
		deps.ApprovalWindow = DefaultApprovalWindow
	}
	if deps.TokenTTL <= 0 {
		deps.TokenTTL = DefaultInvocationTokenTTL
	}
	return &ApprovalFlow{deps: deps, pending: map[string]*pendingApproval{}}, nil
}

// Authorize decides one sensitive action on one lease:
//
//   - ask: mint an operation id, move the lease to awaiting_approval,
//     enqueue the real human approval and return APPROVAL_REQUIRED with the
//     operation id at once. No worker is blocked.
//   - re-ask while pending (same action, inside the window): the same
//     operation is reported; nothing is re-enqueued.
//   - approved: mint the one-use signed invocation token, consume the
//     approval (single use, exact operation) and return allowed.
//   - rejected: fail closed; the stale operation is cleared so other
//     actions can still ask.
//   - timeout (window elapsed, still pending): the lease moves to blocked —
//     held, can ask again, never disproved — and the action is denied.
//   - a lease row awaiting an operation this process never enqueued (a
//     crashed predecessor) invalidates that operation: the re-request
//     re-enters awaiting_approval with a fresh operation id.
func (f *ApprovalFlow) Authorize(ctx context.Context, leaseID int64, action string, metadata json.RawMessage) ActionDecision {
	if leaseID <= 0 {
		return ActionDenied("browser action has no lease; sensitive browser actions are only available through a held lease")
	}
	// IN-30: serialize per lease, not globally. The stripe is held across
	// this lease's DB calls (same-lease asks must not interleave), but other
	// leases' authorizations proceed concurrently on their own stripes.
	stripe := f.leaseStripe(leaseID)
	stripe.Lock()
	defer stripe.Unlock()

	fingerprint := ApprovalRequestFingerprint(action, metadata)

	// IN-9: excluded actions never auto-mint, whatever the setting says.
	// browser_evaluate auto-mints under browser_auto_approve regardless of
	// payload shape; browser_run_code_unsafe is excluded because arbitrary
	// run-code payloads cannot be proven read-only, so it falls through to
	// the ask.
	if f.deps.AutoApprove != nil && !AutoApproveExcluded(action) && f.deps.AutoApprove(action, metadata) {
		state, err := f.deps.LoadLease(leaseID)
		if err != nil || !state.Found {
			return ActionDenied("browser lease is unavailable")
		}
		if live := f.livePending(leaseID); live != nil {
			f.forget(live)
		}
		if state.Status == "awaiting_approval" || state.AwaitingOperation != "" {
			_ = f.deps.ClearApproval(leaseID, "pre-authorized by browser_auto_approve")
		}
		operationID, err := newApprovalOperationID()
		if err != nil {
			return ActionDenied("browser approval operation could not be minted")
		}
		token, err := MintInvocationToken(f.deps.Key, leaseID, operationID, action, fingerprint, f.deps.Now().Add(f.deps.TokenTTL))
		if err != nil {
			return ActionDenied("browser approval token could not be minted")
		}
		// IN-9: every token minted without a human decision is auditable.
		if f.deps.AuditAutoApprove != nil {
			f.deps.AuditAutoApprove(action, leaseID, operationID)
		}
		return ActionAllowedWithToken(token)
	}

	if live := f.livePending(leaseID); live != nil {
		if live.action != action {
			return ActionDenied("another browser approval is pending for this lease; wait for it to be decided first")
		}
		// Same action, different request: the human approved one specific
		// action with specific arguments. Reusing that approval for a different
		// request is exactly the gap this binding closes.
		if live.fingerprint != fingerprint {
			return ActionDenied("the pending approval is for a different request (its arguments differ), so this one needs its own approval; wait for the pending decision and ask again")
		}
		return f.decidePending(live, leaseID, action)
	}

	// No live ask from this process. A lease row still awaiting an
	// operation means the predecessor crashed (or the flow was rebuilt):
	// that pending operation is invalidated and the re-request re-enters
	// awaiting_approval with a fresh operation.
	state, err := f.deps.LoadLease(leaseID)
	if err != nil {
		return ActionDenied("browser lease state is unavailable")
	}
	if !state.Found {
		return ActionDenied("browser lease is unavailable")
	}

	operationID, err := newApprovalOperationID()
	if err != nil {
		return ActionDenied("browser approval operation could not be minted")
	}
	if err := f.deps.AwaitApproval(leaseID, operationID); err != nil {
		return ActionDenied("browser lease could not enter awaiting approval")
	}
	pendingID, err := f.deps.EnqueueApproval(ctx, operationID, action, metadata)
	if err != nil {
		// Roll the lease back so no stale awaiting operation survives a
		// request the queue never accepted.
		_ = f.deps.ClearApproval(leaseID, "browser approval request could not be enqueued")
		return ActionDenied("browser approval request could not be enqueued")
	}
	f.mu.Lock()
	f.pending[operationID] = &pendingApproval{
		operationID: operationID, leaseID: leaseID, action: action,
		fingerprint: fingerprint, pendingID: pendingID, enqueuedAt: f.deps.Now(),
	}
	f.mu.Unlock()
	return ActionApprovalRequired(operationID, "browser action requires explicit approval; the lease is awaiting approval")
}

// livePending returns the one ask this process holds for the lease, or nil.
// It takes the map lock itself and never holds it across IO (IN-30); the
// returned pendingApproval is immutable after publication.
func (f *ApprovalFlow) livePending(leaseID int64) *pendingApproval {
	f.mu.RLock()
	defer f.mu.RUnlock()
	for _, live := range f.pending {
		if live.leaseID == leaseID {
			return live
		}
	}
	return nil
}

// forget drops one live ask from the registry.
func (f *ApprovalFlow) forget(live *pendingApproval) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.pending, live.operationID)
}

// decidePending resolves one live ask against the human decision recorded
// for its enqueued approval row.
func (f *ApprovalFlow) decidePending(live *pendingApproval, leaseID int64, action string) ActionDecision {
	status, err := f.deps.ApprovalStatus(live.pendingID)
	if err != nil {
		return ActionDenied("browser approval state is unavailable")
	}
	switch status {
	case "allowed":
		token, err := MintInvocationToken(f.deps.Key, leaseID, live.operationID, action, live.fingerprint, f.deps.Now().Add(f.deps.TokenTTL))
		if err != nil {
			f.forget(live)
			return ActionDenied("browser approval token could not be minted")
		}
		if err := f.deps.ConsumeApproval(leaseID, live.operationID); err != nil {
			// The approval is spent or no longer matches: single use,
			// fail closed. The next ask starts fresh.
			f.forget(live)
			return ActionDenied("browser approval was already consumed or replaced")
		}
		f.forget(live)
		return ActionAllowedWithToken(token)
	case "denied":
		f.forget(live)
		// The rejection denies this action; the lease itself returns to
		// active so unrelated actions can still ask.
		_ = f.deps.ClearApproval(leaseID, "browser approval was rejected")
		return ActionDenied("browser action was rejected")
	default:
		// Still pending. Past the window the lease blocks — held, never
		// disproved — and the action is denied.
		if f.deps.Now().Sub(live.enqueuedAt) > f.deps.ApprovalWindow {
			f.forget(live)
			// Best-effort: the denial stands either way and the lease TTL
			// reaper is the backstop when the row cannot be blocked.
			_ = f.deps.BlockLease(leaseID, "browser approval timed out")
			return ActionDenied("browser approval timed out; the lease is blocked and can ask again")
		}
		return ActionApprovalRequired(live.operationID, "browser action requires explicit approval; the lease is awaiting approval")
	}
}

// newApprovalOperationID mints a random operation id. Operation ids are
// opaque handles, never secrets.
func newApprovalOperationID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}
