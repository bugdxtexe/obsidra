package browser

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"obsidra/db"
	"obsidra/requestpolicy"
)

// ObscuraCDPBackend drives one Obscura browser lease over the real Chrome
// DevTools protocol: HTTP /json/version for endpoint discovery, then a
// browser-level WebSocket that speaks the DevTools JSON framing
// (Target.createTarget, Target.attachToTarget with flatten, and the page's
// Runtime/Page/Emulation/Storage/DOMStorage domains scoped by sessionId).
// The bearer authorizing the endpoint is a session secret (RAM only).
type ObscuraCDPBackend struct {
	endpoint *url.URL
}

// NewObscuraCDP creates the backend for one Obscura CDP control endpoint
// (for example http://127.0.0.1:9222).
func NewObscuraCDP(endpoint string) (*ObscuraCDPBackend, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("browser cdp: parse endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("browser cdp: endpoint scheme must be http or https, got %q", parsed.Scheme)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("browser cdp: endpoint needs a host")
	}
	return &ObscuraCDPBackend{endpoint: parsed}, nil
}

// Name implements Backend; it matches the engine stored on the lease.
func (b *ObscuraCDPBackend) Name() string { return "obscura-cdp" }

// cdpVersionInfo is the real /json/version payload shape.
type cdpVersionInfo struct {
	Browser              string `json:"Browser"`
	ProtocolVersion      string `json:"Protocol-Version"`
	UserAgent            string `json:"User-Agent"`
	WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
}

// cdpHTTPClient bounds the /json/version discovery call.
var cdpHTTPClient = &http.Client{Timeout: 15 * time.Second}

// Start connects to the endpoint, opens a fresh page target and applies the
// session's user-agent policy before the session is handed back. The wire
// user agent is resolved through requestpolicy so the browser follows the
// same UA policy as the HTTP assessment surface, and the client hints are
// derived from the resolved UA: a Chrome-family UA gets matching hints,
// while a deliberate non-Chrome override gets none.
func (b *ObscuraCDPBackend) Start(ctx context.Context, cfg SessionConfig) (Session, error) {
	if err := validateSessionConfig(cfg, sessionConfigRequirements{cdpBearer: true}); err != nil {
		return nil, err
	}
	version, err := b.fetchVersionWithRetry(ctx, b.endpointFor(cfg), cfg.BearerCDP, cfg.HostOverride)
	if err != nil {
		return nil, err
	}
	wsURL := version.WebSocketDebuggerURL
	if strings.TrimSpace(cfg.HostOverride) != "" {
		// The engine advertises the name IT knows (its container name). A client
		// reaching it through a published port must dial the address it actually
		// has and present the advertised name in Host instead, so the WebSocket
		// URL is rewritten to the dialed endpoint and the handshake carries the
		// override.
		if rewritten, rewriteErr := rewriteDialAddress(wsURL, b.endpointFor(cfg)); rewriteErr == nil {
			wsURL = rewritten
		}
	}
	conn, err := dialCDP(ctx, wsURL, cfg.BearerCDP, cfg.HostOverride)
	if err != nil {
		return nil, err
	}
	session := &cdpSession{conn: conn, lease: cfg.Lease}

	var created struct {
		TargetID string `json:"targetId"`
	}
	if err := conn.call(ctx, "", "Target.createTarget", map[string]any{"url": "about:blank"}, &created); err != nil {
		conn.Close()
		return nil, err
	}
	session.targetID = created.TargetID

	var attached struct {
		SessionID string `json:"sessionId"`
	}
	if err := conn.call(ctx, "", "Target.attachToTarget", map[string]any{"targetId": session.targetID, "flatten": true}, &attached); err != nil {
		conn.Close()
		return nil, err
	}
	session.sessionID = attached.SessionID

	// The engine's serve path does not honor SSL_CERT_FILE the way its CLI fetch
	// path does, so trust the capture proxy's MITM certificate at the session
	// level. Best-effort: an engine without the Security domain keeps working
	// against real certificates.
	_ = conn.call(ctx, session.sessionID, "Security.setIgnoreCertificateErrors", map[string]any{"ignore": true}, nil)

	ua := requestpolicy.ResolveAssessmentUserAgent(cfg.UA)
	session.ua = ua
	override := map[string]any{"userAgent": ua, "platform": userAgentPlatformProfile(ua).Navigator}
	if metadata := chromeUserAgentMetadata(ua); metadata != nil {
		override["userAgentMetadata"] = metadata
	}
	if err := conn.call(ctx, session.sessionID, "Emulation.setUserAgentOverride", override, nil); err != nil {
		conn.Close()
		return nil, err
	}
	return session, nil
}

// endpointFor resolves the control endpoint for one session: the lease's own
// endpoint when the supervisor allocated one, else the constructor's.
func (b *ObscuraCDPBackend) endpointFor(cfg SessionConfig) *url.URL {
	if strings.TrimSpace(cfg.Endpoint) != "" {
		if parsed, err := url.Parse(strings.TrimSpace(cfg.Endpoint)); err == nil && parsed.Host != "" {
			return parsed
		}
	}
	return b.endpoint
}

// rewriteDialAddress replaces the host:port of a WebSocket URL with the address
// the client can actually reach, keeping path, query and scheme. The engine
// advertises the name it knows; a client on a published port has to dial the
// loopback address instead and claim the advertised name in Host.
func rewriteDialAddress(wsURL string, dialed *url.URL) (string, error) {
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return "", err
	}
	if dialed == nil || dialed.Host == "" {
		return "", errors.New("no dialed endpoint to rewrite to")
	}
	parsed.Host = dialed.Host
	return parsed.String(), nil
}

// fetchVersionWithRetry retries transient discovery failures for up to ~15s.
// The published-port launch path has no launcher readiness wait (only the
// shared-network path polls waitReady), so the engine can still be starting
// — socket accepting/EOF/503 — when the first probe lands; a single-shot
// probe raced that window and failed otherwise healthy launches. Auth
// failures are never retried.
func (b *ObscuraCDPBackend) fetchVersionWithRetry(ctx context.Context, base *url.URL, bearer, hostOverride string) (cdpVersionInfo, error) {
	deadline := time.Now().Add(15 * time.Second)
	backoff := 200 * time.Millisecond
	var lastErr error
	for {
		info, err := b.fetchVersion(ctx, base, bearer, hostOverride)
		if err == nil {
			return info, nil
		}
		if errors.Is(err, ErrCDPUnauthorized) {
			return cdpVersionInfo{}, err
		}
		lastErr = err
		if time.Now().After(deadline) {
			return cdpVersionInfo{}, lastErr
		}
		select {
		case <-ctx.Done():
			return cdpVersionInfo{}, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < time.Second {
			backoff *= 2
		}
	}
}

// fetchVersion performs the bearer-authenticated /json/version discovery.
func (b *ObscuraCDPBackend) fetchVersion(ctx context.Context, base *url.URL, bearer, hostOverride string) (cdpVersionInfo, error) {
	endpoint := base.JoinPath("json/version").String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return cdpVersionInfo{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	if strings.TrimSpace(hostOverride) != "" {
		req.Host = strings.TrimSpace(hostOverride)
	}
	resp, err := cdpHTTPClient.Do(req)
	if err != nil {
		return cdpVersionInfo{}, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return cdpVersionInfo{}, ErrCDPUnauthorized
	case resp.StatusCode < 200 || resp.StatusCode >= 300:
		return cdpVersionInfo{}, fmt.Errorf("%w: /json/version answered status %d", ErrBackendUnavailable, resp.StatusCode)
	}
	var info cdpVersionInfo
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return cdpVersionInfo{}, fmt.Errorf("%w: decode /json/version: %v", ErrBackendUnavailable, err)
	}
	if info.WebSocketDebuggerURL == "" {
		return cdpVersionInfo{}, fmt.Errorf("%w: /json/version carries no webSocketDebuggerUrl", ErrBackendUnavailable)
	}
	return info, nil
}

// dialCDP opens the browser-level WebSocket with the session bearer on the
// upgrade request. A 401/403 handshake maps to the typed unauthorized error
// so callers can react without ever seeing the bearer in the error text.
func dialCDP(ctx context.Context, wsURL, bearer, hostOverride string) (*cdpConn, error) {
	header := http.Header{}
	header.Set("Authorization", "Bearer "+bearer)
	if strings.TrimSpace(hostOverride) != "" {
		// The WebSocket upgrade is validated the same way as the discovery call.
		header.Set("Host", strings.TrimSpace(hostOverride))
	}
	dialer := websocket.Dialer{HandshakeTimeout: 15 * time.Second}
	conn, resp, err := dialer.DialContext(ctx, wsURL, header)
	if err != nil {
		if resp != nil {
			status := resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if status == http.StatusUnauthorized || status == http.StatusForbidden {
				return nil, ErrCDPUnauthorized
			}
			return nil, fmt.Errorf("%w: websocket handshake answered status %d", ErrBackendUnavailable, status)
		}
		return nil, fmt.Errorf("%w: %v", ErrBackendUnavailable, err)
	}
	return newCDPConn(conn), nil
}

// --- DevTools protocol connection ---------------------------------------

// cdpFrame is one DevTools protocol JSON frame, used in both directions.
// Frames that carry a method but no id are protocol events: they answer no
// call this client is waiting on.
type cdpFrame struct {
	ID        int64           `json:"id,omitempty"`
	SessionID string          `json:"sessionId,omitempty"`
	Method    string          `json:"method,omitempty"`
	Params    any             `json:"params,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Error     *cdpMethodError `json:"error,omitempty"`
}

type cdpMethodError struct {
	Code    int64  `json:"code"`
	Message string `json:"message"`
}

type cdpCallResult struct {
	frame *cdpFrame
	err   error
}

// cdpConn multiplexes DevTools protocol calls over one WebSocket. Writes and
// the pending-call map are mutex-guarded so concurrent session calls are
// safe; a single read loop dispatches responses and skips events.
type cdpConn struct {
	ws      *websocket.Conn
	writeMu sync.Mutex

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan cdpCallResult
	subs    map[*cdpEventSub]struct{}
	done    chan struct{}

	closeOnce sync.Once
	closeErr  error
}

func newCDPConn(ws *websocket.Conn) *cdpConn {
	conn := &cdpConn{
		ws:      ws,
		pending: map[int64]chan cdpCallResult{},
		subs:    map[*cdpEventSub]struct{}{},
		done:    make(chan struct{}),
	}
	go conn.readLoop()
	return conn
}

func (c *cdpConn) readLoop() {
	defer func() {
		c.closeSubscribers()
		close(c.done)
	}()
	for {
		var frame cdpFrame
		if err := c.ws.ReadJSON(&frame); err != nil {
			c.failPending(err)
			return
		}
		if frame.Method != "" && frame.ID == 0 {
			c.dispatchEvent(&frame)
			continue
		}
		c.mu.Lock()
		ch := c.pending[frame.ID]
		delete(c.pending, frame.ID)
		c.mu.Unlock()
		if ch != nil {
			ch <- cdpCallResult{frame: &frame}
		}
	}
}

// cdpEventSub is one bounded subscription to a CDP protocol event for a
// flattened target session. Delivery is non-blocking: the read loop must never
// stall on a slow consumer, so a full subscription drops its oldest queued
// event and keeps the newest.
type cdpEventSub struct {
	sessionID string
	method    string
	ch        chan cdpFrame
}

func (c *cdpConn) subscribe(sessionID, method string, buffer int) (<-chan cdpFrame, func()) {
	if buffer < 1 {
		buffer = 1
	}
	sub := &cdpEventSub{sessionID: sessionID, method: method, ch: make(chan cdpFrame, buffer)}
	c.mu.Lock()
	if c.subs == nil {
		c.subs = map[*cdpEventSub]struct{}{}
	}
	c.subs[sub] = struct{}{}
	c.mu.Unlock()
	var once sync.Once
	unsubscribe := func() {
		once.Do(func() {
			c.mu.Lock()
			if _, ok := c.subs[sub]; ok {
				delete(c.subs, sub)
				close(sub.ch)
			}
			c.mu.Unlock()
		})
	}
	return sub.ch, unsubscribe
}

func (c *cdpConn) dispatchEvent(frame *cdpFrame) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for sub := range c.subs {
		if sub.sessionID != frame.SessionID || sub.method != frame.Method {
			continue
		}
		select {
		case sub.ch <- *frame:
		default:
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- *frame:
			default:
			}
		}
	}
}

func (c *cdpConn) closeSubscribers() {
	c.mu.Lock()
	for sub := range c.subs {
		delete(c.subs, sub)
		close(sub.ch)
	}
	c.mu.Unlock()
}

func (c *cdpConn) failPending(err error) {
	c.mu.Lock()
	pending := c.pending
	c.pending = map[int64]chan cdpCallResult{}
	c.mu.Unlock()
	for _, ch := range pending {
		ch <- cdpCallResult{err: fmt.Errorf("%w: %v", ErrCDPDisconnected, err)}
	}
}

// call sends one command, optionally scoped to a flattened session, and
// decodes its result. Error text names the method and the server's error
// message only; parameters (and therefore the user agent override or page
// content) are never echoed into errors.
func (c *cdpConn) call(ctx context.Context, sessionID, method string, params any, out any) error {
	c.mu.Lock()
	c.nextID++
	id := c.nextID
	ch := make(chan cdpCallResult, 1)
	c.pending[id] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, id)
		c.mu.Unlock()
	}()

	c.writeMu.Lock()
	err := c.ws.WriteJSON(cdpFrame{ID: id, SessionID: sessionID, Method: method, Params: params})
	c.writeMu.Unlock()
	if err != nil {
		return fmt.Errorf("browser cdp: send %s: %w", method, err)
	}

	select {
	case result := <-ch:
		if result.err != nil {
			return result.err
		}
		if result.frame.Error != nil {
			return fmt.Errorf("browser cdp: %s failed: %s", method, result.frame.Error.Message)
		}
		if out != nil && len(result.frame.Result) > 0 {
			if err := json.Unmarshal(result.frame.Result, out); err != nil {
				return fmt.Errorf("browser cdp: decode %s result: %w", method, err)
			}
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return ErrCDPDisconnected
	}
}

// Close closes the underlying WebSocket once; the read loop then drains any
// pending calls with the typed disconnected error.
func (c *cdpConn) Close() error {
	c.closeOnce.Do(func() {
		c.closeErr = c.ws.Close()
	})
	return c.closeErr
}

// --- session -------------------------------------------------------------

// cdpSession is one page inside the Obscura browser. Storage state is
// implemented with the real Storage and DOMStorage domains, so v1
// checkpoints are Obscura-backed.
type cdpSession struct {
	conn         *cdpConn
	targetID     string
	sessionID    string
	ua           string
	lease        db.BrowserLease
	closeOnce    sync.Once
	closeErr     error
	screencastMu sync.Mutex
	screencast   *screencastHub
	// domStorageUnsupported is set once the engine answers "Unknown domain:
	// DOMStorage" (the pinned Obscura build has no DOMStorage domain). The
	// checkpoint still exports cookies; skipping the unsupported domain after
	// the first failure stops every navigation from paying a failing CDP call.
	domStorageUnsupported bool
}

// Capabilities reports what the CDP surface really provides.
func (s *cdpSession) Capabilities() Capabilities {
	return Capabilities{StorageState: true, LiveControl: true}
}

// ConfiguredUA reports the wire user agent this session applied, which is
// the value the identity audit compares against navigator.userAgent.
func (s *cdpSession) ConfiguredUA() string { return s.ua }

// String renders the session without any session secret.
func (s *cdpSession) String() string {
	return fmt.Sprintf("cdpSession(lease=%d engine=%s ua=%q target=%s)", s.lease.ID, s.lease.Engine, s.ua, s.targetID)
}

// Navigate sends the page to a URL. A navigation the browser cannot perform
// (unresolvable host, refused connection) comes back as CDP errorText and is
// wrapped in the typed navigation error.
func (s *cdpSession) Navigate(ctx context.Context, target string) error {
	var res struct {
		ErrorText string `json:"errorText"`
	}
	if err := s.conn.call(ctx, s.sessionID, "Page.navigate", map[string]any{"url": target}, &res); err != nil {
		return err
	}
	if res.ErrorText != "" {
		return fmt.Errorf("%w: %s", ErrNavigationFailed, res.ErrorText)
	}
	return nil
}

// Evaluate runs one expression with returnByValue so the JSON value comes
// back inline; a raised exception surfaces as an error.
func (s *cdpSession) Evaluate(ctx context.Context, expr string) (json.RawMessage, error) {
	var res struct {
		Result struct {
			Type  string `json:"type"`
			Value any    `json:"value"`
		} `json:"result"`
		ExceptionDetails *struct {
			Text      string `json:"text"`
			Exception *struct {
				Description string `json:"description"`
			} `json:"exception"`
		} `json:"exceptionDetails"`
	}
	err := s.conn.call(ctx, s.sessionID, "Runtime.evaluate",
		map[string]any{"expression": expr, "returnByValue": true, "awaitPromise": true}, &res)
	if err != nil {
		return nil, err
	}
	if res.ExceptionDetails != nil {
		detail := res.ExceptionDetails.Text
		if res.ExceptionDetails.Exception != nil && res.ExceptionDetails.Exception.Description != "" {
			detail = res.ExceptionDetails.Exception.Description
		}
		return nil, fmt.Errorf("browser cdp: evaluate failed: %s", detail)
	}
	raw, err := json.Marshal(res.Result.Value)
	if err != nil {
		return nil, fmt.Errorf("browser cdp: encode evaluate value: %w", err)
	}
	return raw, nil
}

// Screenshot captures the page as a PNG through Page.captureScreenshot and
// stores it as a SHA-addressed artifact under the lease's evidence root.
func (s *cdpSession) Screenshot(ctx context.Context, opts ScreenshotOptions) (Artifact, error) {
	params := map[string]any{"format": "png"}
	if opts.FullPage {
		params["captureBeyondViewport"] = true
	}
	var res struct {
		Data string `json:"data"`
	}
	if err := s.conn.call(ctx, s.sessionID, "Page.captureScreenshot", params, &res); err != nil {
		return Artifact{}, err
	}
	data, err := base64.StdEncoding.DecodeString(res.Data)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: decode CDP screenshot: %v", ErrScreenshotFailed, err)
	}
	return s.storeScreenshot(data)
}

func (s *cdpSession) storeScreenshot(data []byte) (Artifact, error) {
	width, height, err := pngDimensions(data)
	if err != nil {
		return Artifact{}, fmt.Errorf("%w: %v", ErrScreenshotFailed, err)
	}
	sum := sha256Sum(data)
	name := fmt.Sprintf("screenshot-%d-%s.png", time.Now().UnixNano(), hex.EncodeToString(sum[:4]))
	path, sha, err := writeArtifactBytes(s.lease.ArtifactRoot, name, data)
	if err != nil {
		return Artifact{}, err
	}
	return screenshotArtifact(s.lease, "obscura-cdp", path, sha, width, height), nil
}

// pageOrigin resolves the page's current origin, which scopes DOM storage.
// A page still on about:blank has a null origin and cannot own storage, so
// storage state honestly refuses instead of exporting a bogus bucket.
func (s *cdpSession) pageOrigin(ctx context.Context) (string, error) {
	raw, err := s.Evaluate(ctx, "location.origin")
	if err != nil {
		return "", err
	}
	var origin string
	if err := json.Unmarshal(raw, &origin); err != nil {
		return "", fmt.Errorf("%w: location.origin did not return a string", ErrStorageStateUnavailable)
	}
	if origin == "" || origin == "null" {
		return "", fmt.Errorf("%w: navigate to an http(s) URL first", ErrStorageStateUnavailable)
	}
	return origin, nil
}

// StorageState exports cookies and the current origin's localStorage in the
// Playwright storage-state interchange shape.
func (s *cdpSession) StorageState(ctx context.Context) ([]byte, error) {
	origin, err := s.pageOrigin(ctx)
	if err != nil {
		return nil, err
	}
	var cookieRes struct {
		Cookies []map[string]any `json:"cookies"`
	}
	if err := s.conn.call(ctx, s.sessionID, "Storage.getCookies", map[string]any{}, &cookieRes); err != nil {
		return nil, err
	}
	var storageRes struct {
		Entries [][2]string `json:"entries"`
	}
	storageID := map[string]any{"securityOrigin": origin, "isLocalStorage": true}
	if !s.domStorageUnsupported {
		if err := s.conn.call(ctx, s.sessionID, "DOMStorage.getDOMStorageItems", map[string]any{"storageId": storageID}, &storageRes); err != nil {
			if !isDOMStorageUnsupported(err) {
				return nil, err
			}
			// The engine has no DOMStorage domain (Obsidra's pinned Obscura):
			// cookies are still the authentication state, so checkpoint the
			// cookies and record localStorage as empty instead of failing every
			// navigation and advertising a resume that never happens.
			s.domStorageUnsupported = true
		}
	}
	cookies := make([]map[string]any, 0, len(cookieRes.Cookies))
	for _, cookie := range cookieRes.Cookies {
		cookies = append(cookies, storageStateCookie(cookie))
	}
	state := storageStateFromParts(cookies, origin, storageRes.Entries)
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, fmt.Errorf("browser cdp: encode storage state: %w", err)
	}
	return raw, nil
}

// SetStorageState restores a previously exported state: cookies through
// Storage.setCookies and per-origin localStorage through
// DOMStorage.setDOMStorageItem.
func (s *cdpSession) SetStorageState(ctx context.Context, state []byte) error {
	parsed, err := parseStorageState(state)
	if err != nil {
		return err
	}
	if len(parsed.Cookies) > 0 {
		cookies := make([]map[string]any, 0, len(parsed.Cookies))
		for _, cookie := range parsed.Cookies {
			cookies = append(cookies, storageStateCookie(cookie))
		}
		if err := s.conn.call(ctx, s.sessionID, "Storage.setCookies", map[string]any{"cookies": cookies}, nil); err != nil {
			return err
		}
	}
	for _, origin := range parsed.Origins {
		if s.domStorageUnsupported {
			break
		}
		for _, item := range origin.LocalStorage {
			storageID := map[string]any{"securityOrigin": origin.Origin, "isLocalStorage": true}
			params := map[string]any{"storageId": storageID, "key": item.Name, "value": item.Value}
			if err := s.conn.call(ctx, s.sessionID, "DOMStorage.setDOMStorageItem", params, nil); err != nil {
				if isDOMStorageUnsupported(err) {
					s.domStorageUnsupported = true
					break
				}
				return err
			}
		}
	}
	return nil
}

// isDOMStorageUnsupported reports the pinned Obscura engine's missing DOMStorage
// domain; cookies remain exportable through Storage.getCookies.
func isDOMStorageUnsupported(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "domstorage") || strings.Contains(msg, "unknown domain")
}

// Close closes the page target and the control connection, once.
func (s *cdpSession) Close(ctx context.Context) error {
	s.closeOnce.Do(func() {
		var res struct {
			Success bool `json:"success"`
		}
		if err := s.conn.call(ctx, "", "Target.closeTarget", map[string]any{"targetId": s.targetID}, &res); err != nil {
			s.closeErr = err
		}
		if err := s.conn.Close(); err != nil && s.closeErr == nil {
			s.closeErr = err
		}
	})
	return s.closeErr
}

// --- user agent policy ---------------------------------------------------

// cdpBrandVersion is one sec-ch-ua brand entry of a UserAgentMetadata
// override.
type cdpBrandVersion struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// cdpUserAgentMetadata is the subset of Chrome's UserAgentMetadata the
// identity policy needs: the sec-ch-ua brand list, the platform behind
// sec-ch-ua-platform, and the mobile flag.
type cdpUserAgentMetadata struct {
	Brands   []cdpBrandVersion `json:"brands,omitempty"`
	Platform string            `json:"platform,omitempty"`
	Mobile   bool              `json:"mobile,omitempty"`
}

// chromeUserAgentMetadata derives client hints consistent with a
// Chrome-family user agent: brand versions follow the UA's Chrome major and
// the platform follows the UA's platform tokens. A deliberate non-Chrome
// override returns nil so it carries no Chrome hints at all — that absence
// is exactly what the identity audit then verifies on the page.
func chromeUserAgentMetadata(ua string) *cdpUserAgentMetadata {
	major, ok := chromeMajor(ua)
	if !ok {
		return nil
	}
	profile := userAgentPlatformProfile(ua)
	return &cdpUserAgentMetadata{
		Brands: []cdpBrandVersion{
			{Brand: "Chromium", Version: major},
			{Brand: "Google Chrome", Version: major},
			{Brand: "Not-A.Brand", Version: "99"},
		},
		Platform: profile.Hints,
		Mobile:   profile.Mobile,
	}
}

// obscuraCDPLaunchArgs renders the policy-relevant Obscura process arguments
// for one session. Every flag is explicit: Obscura never inherits HTTP_PROXY
// (--proxy appears only when a proxy is configured), and --allow-private-network
// is default deny — it appears only for explicitly authorized lab targets.
func obscuraCDPLaunchArgs(cfg SessionConfig) []string {
	args := []string{}
	profile := cfg.ProfilePath
	if profile == "" {
		profile = cfg.Lease.ProfilePath
	}
	if profile != "" {
		args = append(args, "--storage-dir", profile)
	}
	if cfg.UA != "" {
		args = append(args, "--user-agent", cfg.UA)
	}
	if cfg.Proxy != nil {
		args = append(args, "--proxy", cfg.Proxy.String())
		// Obscura SSRF-checks the proxy host too; a private capture proxy needs this.
		args = append(args, "--allow-private-network")
	}
	if cfg.AllowPrivateNetwork && cfg.Proxy == nil {
		args = append(args, "--allow-private-network")
	}
	return args
}
