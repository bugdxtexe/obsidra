package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"obsidra/requestpolicy"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets decides whether messages may be delivered to loopback /
// link-local addresses.
//
// Refused by default. Those ranges are not where IM robots or public mail servers live,
// and what they reach is sensitive: the admin port of another service on the same host,
// and the metadata endpoint of a cloud environment (169.254.169.254, which hands out
// instance credentials). The delivery address is configured by an administrator, but an
// admin session borrowed through XSS/CSRF, or a second person sharing the same JWT, can
// read the response content back by editing the configuration -- doJSON writes the first
// 200 bytes of a 4xx/5xx body into last_error, and the delivery history endpoint echoes
// it, which makes a semi-blind read primitive.
//
// But a "local SMTP relay" (postfix on 127.0.0.1:25) is a common self-hosted mail setup,
// so a blanket ban would get in the way. Hence an explicit escape hatch instead of a
// hard-coded allowance: set OBSIDRA_NOTIFY_ALLOW_LOCAL=1 to allow it.
//
// It is exported as AllowLocalTargetsEnv so tests can turn it on explicitly -- this
// package and the server package make heavy use of httptest fake receivers on 127.0.0.1,
// and without it the guard would block all of them.
const AllowLocalTargetsEnv = "OBSIDRA_NOTIFY_ALLOW_LOCAL"

// AllowPrivateTargetsEnv opts back into the pre-IN-18 behaviour for private
// ranges ONLY (RFC1918, CGNAT 100.64/10, ULA, 0.0.0.0/8): legitimate
// self-hosted relays on a LAN. It does not unlock loopback/link-local —
// that remains AllowLocalTargetsEnv's separate opt-in.
const AllowPrivateTargetsEnv = "OBSIDRA_NOTIFY_ALLOW_PRIVATE"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

func allowPrivateTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowPrivateTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP reports whether the target IP belongs to a range that is
// blocked by default (IN-18): loopback, link-local (including cloud metadata
// 169.254.169.254), unspecified and multicast, PLUS private ranges — RFC1918,
// CGNAT (100.64/10), IPv6 ULA and the 0.0.0.0/8 "this host" block. Private
// targets are reachable again only via the explicit
// OBSIDRA_NOTIFY_ALLOW_PRIVATE=1 opt-in (see blockedDialIP); loopback &
// friends only via OBSIDRA_NOTIFY_ALLOW_LOCAL=1. The classification itself is
// env-free so it can be unit-tested directly.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return isAlwaysBlockedIP(ip) || isPrivateIP(ip)
}

// normalizeDialIP reduces IPv4-mapped IPv6 to IPv4 before classification.
func normalizeDialIP(ip net.IP) net.IP {
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

// isAlwaysBlockedIP is the hard set: blocked unless AllowLocalTargetsEnv.
func isAlwaysBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	ip = normalizeDialIP(ip)
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// isPrivateIP reports RFC1918 / CGNAT / ULA / 0.0.0.0/8 membership.
func isPrivateIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	ip = normalizeDialIP(ip)
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 {
			return true // 0.0.0.0/8 — "this network", never a real peer
		}
		// CGNAT shared address space 100.64.0.0/10: net.IP.IsPrivate does not
		// include it, so check it explicitly (IN-18).
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return true
		}
	}
	return ip.IsPrivate()
}

// blockedDialIP applies the env opt-ins on top of the classification and
// returns which env would unlock the target, for error messages.
func blockedDialIP(ip net.IP) (bool, string) {
	if ip == nil {
		return true, AllowLocalTargetsEnv
	}
	if allowLocalTargets() {
		return false, ""
	}
	if isAlwaysBlockedIP(ip) {
		return true, AllowLocalTargetsEnv
	}
	if isPrivateIP(ip) && !allowPrivateTargets() {
		return true, AllowPrivateTargetsEnv
	}
	return false, ""
}

// blockInternalDial is the http.Transport dialer's Control hook; it checks the target
// address **when the connection is established**.
//
// Why at dial time rather than only when saving configuration: this is the point where
// it finally takes effect. It also covers both ways of getting past configuration
// validation -- DNS rebinding (a public IP at validation time, an internal one at connect
// time) and redirects (cross-host hops are already refused, but a same-host hop can still
// point the path elsewhere).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("cannot resolve target address %q", host)
	}
	if blocked, env := blockedDialIP(ip); blocked {
		if env == AllowPrivateTargetsEnv {
			return fmt.Errorf("refusing to deliver to a private-network address %s (if delivering to an internal service is really intended, set %s=1)", ip, AllowPrivateTargetsEnv)
		}
		return fmt.Errorf("refusing to deliver to a loopback/link-local address %s (if delivering to a local service is really intended, set %s=1)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport is the default Transport plus one dial guard.
// Clone keeps all the default tuning (connection pool, HTTP/2, timeouts, proxy) so that
// adding one check does not change any other behaviour.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{}
	}
	clone := t.Clone()
	// IN-18: never honour HTTP(S)_PROXY from the environment. ProxyFromEnvironment
	// would hand the connection to a configured proxy whose own dialer never
	// runs blockInternalDial, silently bypassing the SSRF guard. Notifications
	// go direct (see httpClient comment).
	clone.Proxy = nil
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient is the client shared by every channel delivery.
//
// The project-wide egress proxy (GlobalProxy on the server side) is deliberately **not**
// reused: that proxy carries traffic to pentest targets, is often an unstable tunnel, and
// notification availability should not be hostage to jitter in the target network. IM
// pushes can go out directly. The timeout is 15 seconds -- a peer slower than that is in
// practice already broken.
//
// Cross-host redirects are refused: every delivery address in this feature is "one fixed
// endpoint" shaped and normally never redirects elsewhere, while these vendors'
// credentials (the DingTalk access_token, the WeCom key, the Telegram bot token) **are in
// the URL**, so following a cross-host hop hands the credential to the redirect target.
// Same-host hops (such as adding a trailing slash) are still allowed.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("refusing a cross-host redirect (%s -> %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit bounds how much of the response body is read. A misbehaving peer can
// return something huge, while all we need is the error code and a short error
// description to show in the delivery history.
const respBodyLimit = 8 << 10

// doJSON sends one request and returns the response body (already length-limited).
//
// A nil payload sends an empty body (for GET, or platforms that do not want a body). The
// header entries are attached verbatim, for generic webhook custom headers.
//
// Error classification is this function's core job: network failures and 5xx/408/429 are
// "retryable", the remaining 4xx are "permanent" -- retrying a 403 just writes the same
// error to the log three times.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// A serialisation failure is a local bug (wrong config field type); retrying
			// will not improve it.
			return nil, Permanent(fmt.Errorf("failed to build the request body: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// Invalid URL -- almost always a mistyped address, so a permanent failure.
		// Here too err must not be passed through: url.Parse's error text contains the
		// full address.
		return nil, Permanent(fmt.Errorf("invalid request address: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	requestpolicy.ApplyAssessmentUserAgent(req, "")
	resp, err := httpClient.Do(req)
	if err != nil {
		// Connection refused, DNS failure, timeout -- mostly transient, left to the
		// backoff retry.
		//
		// The error text must be redacted before going out. Why: http.Client.Do returns a
		// *url.Error whose Error() is `Op "full URL": underlying error`, and these
		// vendors' credentials **are in the URL** (DingTalk access_token, WeCom key,
		// Feishu hook id, Telegram /bot<token>/). Without redaction the credential flows
		// through this error string to four places: notification_deliveries.last_error
		// (stored in plaintext), the delivery history API response (**bypassing the
		// channel configuration masking**), the server log, and the 502 text the test-send
		// endpoint returns to the frontend.
		return nil, fmt.Errorf("request failed: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("failed to read the response: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429 (rate limited) and 408 (timeout) are worth retrying; the other 4xx are
	// configuration or permission problems where a retry is pointless.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("peer is rate limiting or timed out (HTTP %d): %s", resp.StatusCode, scrubSnippet(raw, url))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("peer service error (HTTP %d): %s", resp.StatusCode, scrubSnippet(raw, url))
	}
	return nil, Permanent(fmt.Errorf("peer rejected the request (HTTP %d): %s", resp.StatusCode, scrubSnippet(raw, url)))
}

// snippet squeezes the response body into one short line for error messages. A response
// may contain newlines and lots of whitespace, and dropping it into last_error as-is would
// wreck the delivery history layout. Any URL in the body is redacted to
// scheme://host/… first (IN-18): peer error bodies frequently echo the
// credential-bearing request URL back, and last_error is stored and served
// by the delivery-history API.
func snippet(raw []byte) string {
	return OneLine(redactURLsInText(string(raw)), 200)
}

// scrubSnippet is snippet() plus exact replacement of the destination URL's
// own credential values, for error paths in doJSON where the target is known.
func scrubSnippet(raw []byte, target string) string {
	s := snippet(raw)
	for _, secret := range urlCredentialValues(target) {
		if len(secret) >= 6 {
			s = strings.ReplaceAll(s, secret, Redacted)
		}
	}
	return s
}

// urlCredentialValues extracts the credential-shaped values from a delivery
// URL: userinfo password, sensitive query values, and hook/bot path segments.
func urlCredentialValues(raw string) []string {
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var out []string
	if u.User != nil {
		if pw, ok := u.User.Password(); ok && pw != "" {
			out = append(out, pw)
		}
	}
	for key, values := range u.Query() {
		switch strings.ToLower(key) {
		case "access_token", "key", "token", "secret", "sign", "signature", "password", "api_key", "apikey":
			out = append(out, values...)
		}
	}
	segments := strings.Split(u.Path, "/")
	for i, seg := range segments {
		if seg == "hook" && i+1 < len(segments) && len(segments[i+1]) >= 8 {
			out = append(out, segments[i+1])
		}
		if strings.HasPrefix(seg, "bot") && len(seg) > 12 {
			out = append(out, seg)
		}
	}
	return out
}

// urlHasCredentials reports whether a parsed URL carries credential material
// (userinfo, a sensitive query parameter, or a hook-id path segment).
func urlHasCredentials(u *url.URL) bool {
	if u.User != nil {
		return true
	}
	for key, values := range u.Query() {
		switch strings.ToLower(key) {
		case "access_token", "key", "token", "secret", "sign", "signature", "password", "api_key", "apikey":
			for _, v := range values {
				if v != "" {
					return true
				}
			}
		}
	}
	segments := strings.Split(u.Path, "/")
	for i, seg := range segments {
		if seg == "hook" && i+1 < len(segments) && segments[i+1] != "" {
			return true
		}
	}
	return false
}

// isLoopbackHost reports whether a hostname is loopback (localhost or a
// loopback IP literal). It is the IN-19 https exemption boundary.
func isLoopbackHost(hostname string) bool {
	if strings.EqualFold(hostname, "localhost") || strings.HasSuffix(strings.ToLower(hostname), ".localhost") {
		return true
	}
	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// requireHTTPSForNonLoopback rejects a cleartext http URL to a non-loopback
// host outright (IN-19), for callers whose credential travels outside the
// URL itself (Telegram's token in the path, webhook Authorization headers).
func requireHTTPSForNonLoopback(raw, what string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return fmt.Errorf("cannot parse %s (%s)", what, redactRequestTarget(raw))
	}
	if strings.EqualFold(u.Scheme, "http") && !isLoopbackHost(u.Hostname()) {
		return fmt.Errorf("%s over cleartext http to a non-loopback host would expose credentials; https is required", what)
	}
	return nil
}

// redactRequestTarget squeezes a delivery address into "scheme://host/…" for error
// messages.
//
// This is the package's single redaction rule and it is deliberately **blunt**: apart
// from scheme and host everything is dropped. The reason is that there is no "generic and
// safe" way to tell which part of a URL is a credential:
//
//	DingTalk  credential in query              /robot/send?access_token=xxx
//	WeCom     credential in query              /cgi-bin/webhook/send?key=xxx
//	Feishu    credential in the **last path segment**  /open-apis/bot/v2/hook/<hook_id>
//	Telegram  credential in a **middle path segment**  /bot<token>/sendMessage
//
// "Keeping only the useful part" would mean patching per channel, and missing any one of
// them is a credential leak. Keeping the host is already enough for troubleshooting (DNS
// failure, connection failure and a bad certificate are all locatable), and which bot it
// is can be recognised from the masked tail shown in the channel configuration.
//
// When parsing fails it returns a fixed placeholder -- the raw string is never echoed.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(address not parseable)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError strips the address out of a transport-level error, keeping only
// the underlying cause.
//
// *url.Error is {Op, URL, Err}, and Error() prints the URL as well. This takes the Err
// field explicitly instead of going through Error() -- more reliable than string
// replacement afterwards, because replacement has to handle every URL-encoded/escaped
// variant correctly and easily misses one.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: unknown error", uerr.Op, host)
	}
	// A non-*url.Error (such as an error returned by the redirect policy) can carry an
	// address too, so run it through the same redaction.
	return redactURLsInText(err.Error())
}

// NewGuardedClient returns an HTTP client with the same dial guard and
// cross-host-redirect refusal as the delivery client, but with the caller's
// timeout. The inbound chatbridge needs a longer window than a push: its
// Telegram long poll waits server-side, and a client timeout below that
// window would turn every idle poll into an error.
func NewGuardedClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: notifyTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if len(via) > 0 && req.URL.Host != via[0].URL.Host {
				return fmt.Errorf("refusing a cross-host redirect (%s -> %s)", via[0].URL.Host, req.URL.Host)
			}
			return nil
		},
	}
}

// ValidateEndpointURL checks that raw is a usable delivery endpoint URL.
func ValidateEndpointURL(raw string) error { return validateHTTPURL(raw) }

// RedactTransportError strips credential-bearing addresses out of a transport
// error so it is safe to log or to show in a UI.
func RedactTransportError(err error) string { return redactTransportError(err) }

// AllowLocalTargets reports whether loopback delivery targets are opted in
// (AllowLocalTargetsEnv=1), e.g. for a local Bot API test server.
func AllowLocalTargets() bool { return allowLocalTargets() }

// redactURLsInText replaces every http(s) address appearing in a piece of text with its
// redacted form.
//
// A backstop for errors where no structured field is available (redirect policy errors,
// third-party custom errors). Only the http/https prefixes are recognised, split on
// whitespace and quotes -- addresses contain neither.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
