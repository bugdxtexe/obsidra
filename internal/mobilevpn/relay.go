package mobilevpn

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"obsidra/netguard"
)

// Session is one authenticated companion capture session. The token is shared
// with the device only through the adb-reverse-delivered config; it is never
// accepted without an explicit Register call.
type Session struct {
	Token   string
	Session string
	Target  string
	// MITM enables TLS interception through the recorder proxy. When false,
	// TLS streams are tunneled opaquely (apps keep working; plaintext is not
	// recorded). Plain HTTP is still forwarded through the recorder.
	MITM bool
}

// Config configures a Relay. Zero values use safe defaults.
type Config struct {
	// ListenAddr is the loopback/bridge address the relay binds. Callers in
	// Docker publish it only on the docker bridge; token auth is still required.
	ListenAddr string
	// ProxyURL returns the Obsidra recorder proxy URL (e.g.
	// http://127.0.0.1:8788). Called per connection so capture toggles and
	// rotations apply. Empty means the recorder is unavailable.
	ProxyURL func() string
	// OnEvent receives telemetry events (status/packet/tls_check) after token
	// authentication. It must not block for long.
	OnEvent func(token string, event map[string]any)
	// TargetAllowed is the destination policy (default: netguard blocks
	// loopback/private/link-local/metadata and their hostnames).
	TargetAllowed func(host string, port int) error
	// Logf receives low-volume connection diagnostics (never tokens or
	// payloads). Nil disables logging; set in production only when debugging.
	Logf func(format string, args ...any)
	// MaxConnections bounds concurrent companion connections (default 128).
	MaxConnections int
	// Dialer is injectable for tests; nil uses a 10s net.Dialer.
	DialContext func(ctx context.Context, network, address string) (net.Conn, error)
}

// Relay accepts authenticated BAIZ-TCP/BAIZ-EVENT connections from the
// companion and forwards HTTP/TLS through Obsidra's recording proxy.
type Relay struct {
	cfg      Config
	listener net.Listener

	mu       sync.Mutex
	sessions map[string]Session
	conns    map[net.Conn]bool
	closed   bool
	closeOne sync.Once
	wg       sync.WaitGroup
}

// NewRelay creates a relay; Start binds its listener.
func NewRelay(cfg Config) *Relay {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:9090"
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = MaxConnections
	}
	return &Relay{cfg: cfg, sessions: map[string]Session{}, conns: map[net.Conn]bool{}}
}

// Start binds and begins accepting companion connections.
func (r *Relay) Start() error {
	if r.listener != nil {
		return nil
	}
	ln, err := net.Listen("tcp", r.cfg.ListenAddr)
	if err != nil {
		return err
	}
	r.listener = ln
	r.wg.Add(1)
	go r.acceptLoop()
	return nil
}

// Addr is the bound listener address (useful for tests/status).
func (r *Relay) Addr() string {
	if r == nil || r.listener == nil {
		return ""
	}
	return r.listener.Addr().String()
}

// Register authorizes one session token. Tokens must be 64 lowercase hex chars
// and unique among live sessions.
func (r *Relay) Register(s Session) error {
	if !ValidToken(s.Token) {
		return ErrInvalidToken
	}
	if strings.TrimSpace(s.Session) == "" {
		return errors.New("mobilevpn: session id is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return errors.New("mobilevpn: relay is closed")
	}
	if _, exists := r.sessions[s.Token]; exists {
		return errors.New("mobilevpn: session token already registered")
	}
	r.sessions[s.Token] = s
	return nil
}

// Unregister revokes a session. Existing streams are not killed; new
// connections with the token are rejected and the caller can close them.
func (r *Relay) Unregister(token string) {
	r.mu.Lock()
	delete(r.sessions, token)
	r.mu.Unlock()
}

// Session returns the registered session for token (constant-time match on the
// stored token is unnecessary because map lookup is by the secret itself, but
// malformed tokens never hit the map).
func (r *Relay) Session(token string) (Session, bool) {
	if !ValidToken(token) {
		return Session{}, false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k, s := range r.sessions {
		if TokensEqual(token, k) {
			return s, true
		}
	}
	return Session{}, false
}

// Close stops accepting, closes active connections and revokes all sessions.
func (r *Relay) Close() error {
	if r == nil {
		return nil
	}
	var err error
	r.closeOne.Do(func() {
		r.mu.Lock()
		r.closed = true
		for t := range r.sessions {
			delete(r.sessions, t)
		}
		for c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
		if r.listener != nil {
			err = r.listener.Close()
		}
		r.wg.Wait()
	})
	return err
}

func (r *Relay) acceptLoop() {
	defer r.wg.Done()
	for {
		c, err := r.listener.Accept()
		if err != nil {
			return
		}
		r.mu.Lock()
		if r.closed || len(r.conns) >= r.cfg.MaxConnections {
			r.mu.Unlock()
			_ = c.Close()
			continue
		}
		r.conns[c] = true
		r.wg.Add(1)
		r.mu.Unlock()
		go func() {
			defer r.wg.Done()
			defer func() {
				r.mu.Lock()
				delete(r.conns, c)
				r.mu.Unlock()
				_ = c.Close()
			}()
			r.handle(c)
		}()
	}
}

func (r *Relay) handle(c net.Conn) {
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReaderSize(c, 64<<10)
	line, err := br.ReadSlice('\n')
	if err != nil || len(line) > MaxHeaderLine {
		return
	}
	h, err := ParseHeaderLine(line)
	if err != nil {
		r.logf("reject header: %v", err)
		return
	}
	sess, ok := r.Session(h.Token)
	if !ok {
		r.logf("reject unknown session token (kind=%s)", h.Kind)
		return
	}
	if h.Kind == EventPrefix {
		if r.cfg.OnEvent != nil {
			r.cfg.OnEvent(h.Token, h.Event)
		}
		_, _ = c.Write([]byte(OKReply))
		r.logf("event kind=%v state=%v session=%s", h.Event["kind"], h.Event["state"], sess.Session)
		return
	}
	if h.Kind != TCPPrefix {
		return
	}
	if err := r.targetAllowed(h.IP, h.Port); err != nil {
		r.logf("refuse target %s:%d: %v", h.IP, h.Port, err)
		return
	}
	_ = c.SetDeadline(time.Time{})
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x16 {
		r.logf("tcp tls session=%s target=%s:%d mitm=%v", sess.Session, h.IP, h.Port, sess.MITM)
		r.handleTLS(c, br, sess, h.IP, h.Port)
		return
	}
	r.logf("tcp http session=%s target=%s:%d", sess.Session, h.IP, h.Port)
	r.handleHTTP(c, br, sess, h.IP, h.Port)
}

func (r *Relay) logf(format string, args ...any) {
	if r.cfg.Logf != nil {
		r.cfg.Logf(format, args...)
	}
}

func (r *Relay) targetAllowed(host string, port int) error {
	if port < 1 || port > 65535 {
		return ErrInvalidTarget
	}
	if r.cfg.TargetAllowed != nil {
		return r.cfg.TargetAllowed(host, port)
	}
	return DefaultTargetAllowed(host, port)
}

// DefaultTargetAllowed refuses private/loopback/link-local/metadata
// destinations before any forwarding (the recorder's own upstream is not
// netguard-wrapped, so the relay must close that SSRF gap).
func DefaultTargetAllowed(host string, port int) error {
	h := strings.TrimSpace(host)
	h = strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	if h == "" {
		return fmt.Errorf("mobilevpn: empty target")
	}
	if ip := net.ParseIP(h); ip != nil {
		if reason, blocked := netguard.BlockedIP(ip); blocked {
			return fmt.Errorf("mobilevpn: target %s refused (%s)", h, reason)
		}
		return nil
	}
	if reason, blocked := netguard.BlockedHost(h); blocked {
		return fmt.Errorf("mobilevpn: target host %s refused (%s)", h, reason)
	}
	return nil
}

func (r *Relay) recorderURL() (*url.URL, error) {
	if r.cfg.ProxyURL == nil {
		return nil, errors.New("mobilevpn: recorder proxy is unavailable")
	}
	raw := strings.TrimSpace(r.cfg.ProxyURL())
	if raw == "" {
		return nil, errors.New("mobilevpn: recorder proxy is unavailable")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("mobilevpn: invalid recorder proxy URL")
	}
	return u, nil
}

func (r *Relay) dial(ctx context.Context, network, address string) (net.Conn, error) {
	if r.cfg.DialContext != nil {
		return r.cfg.DialContext(ctx, network, address)
	}
	return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, network, address)
}

// handleHTTP reads plain HTTP requests from the device stream and forwards
// each through the recorder proxy, so go-mitmproxy records the exchange.
func (r *Relay) handleHTTP(c net.Conn, br *bufio.Reader, sess Session, ip string, port int) {
	proxyURL, err := r.recorderURL()
	if err != nil {
		r.logf("http: %v", err)
		return
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableCompression:    true,
		ResponseHeaderTimeout: 45 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second}
	for {
		req, rerr := http.ReadRequest(br)
		if rerr != nil {
			r.logf("http read: %v", rerr)
			return
		}
		if req.Method == http.MethodConnect {
			return
		}
		host := req.Host
		if host == "" {
			host = net.JoinHostPort(ip, fmt.Sprint(port))
		}
		hostOnly := host
		if h, _, herr := net.SplitHostPort(host); herr == nil {
			hostOnly = h
		}
		if err := r.targetAllowed(hostOnly, port); err != nil {
			r.logf("http refuse host=%s: %v", hostOnly, err)
			return
		}
		if req.URL != nil && req.URL.Host != "" {
			uh := req.URL.Host
			if h, _, herr := net.SplitHostPort(uh); herr == nil {
				uh = h
			}
			if uh != hostOnly {
				if err := r.targetAllowed(uh, port); err != nil {
					r.logf("http refuse url host=%s: %v", uh, err)
					return
				}
			}
		}
		if req.URL == nil {
			req.URL = &url.URL{}
		}
		req.RequestURI = ""
		req.URL.Scheme = "http"
		if req.URL.Host == "" {
			req.URL.Host = host
		}
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		resp, derr := client.Do(req)
		if derr != nil {
			r.logf("http forward %s %s: %v", req.Method, req.URL.String(), derr)
			return
		}
		r.logf("http forwarded %s %s -> %d", req.Method, req.URL.String(), resp.StatusCode)
		werr := resp.Write(c)
		_ = resp.Body.Close()
		if werr != nil || req.Close || resp.Close {
			return
		}
		_ = c.SetDeadline(time.Now().Add(60 * time.Second))
	}
}

// handleTLS opens a CONNECT tunnel through the recorder proxy (MITM mode) or
// dials the target directly (opaque mode), preserving every client byte.
func (r *Relay) handleTLS(c net.Conn, br *bufio.Reader, sess Session, ip string, port int) {
	// Always validate the packet's destination IP: SNI may be a public name
	// while the app connects to a private/link-local IP (opaque mode would dial
	// that IP directly; MITM mode must not be used to reach it either).
	if err := r.targetAllowed(ip, port); err != nil {
		r.logf("tls refuse target ip=%s:%d: %v", ip, port, err)
		return
	}
	host := ip
	if h, ok := peekClientHelloSNI(br); ok {
		host = h
	}
	if host != ip {
		if err := r.targetAllowed(host, port); err != nil {
			r.logf("tls refuse sni host=%s: %v", host, err)
			return
		}
	}
	if !sess.MITM {
		r.opaqueTunnel(c, br, ip, port)
		return
	}
	proxyURL, err := r.recorderURL()
	if err != nil {
		r.logf("tls: %v", err)
		return
	}
	up, err := r.dial(context.Background(), "tcp", proxyURL.Host)
	if err != nil {
		r.logf("tls dial proxy: %v", err)
		return
	}
	defer up.Close()
	authority := net.JoinHostPort(host, fmt.Sprint(port))
	var b strings.Builder
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", authority, authority)
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(proxyURL.User.Username() + ":" + pass))
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", token)
	}
	b.WriteString("\r\n")
	if _, err := io.WriteString(up, b.String()); err != nil {
		return
	}
	ubr := bufio.NewReader(up)
	resp, err := http.ReadResponse(ubr, &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: authority}})
	if err != nil || resp.StatusCode != 200 {
		r.logf("tls CONNECT %s failed: err=%v status=%v", authority, err, resp)
		return
	}
	r.logf("tls CONNECT %s established", authority)
	_ = c.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, br)
		// Half-close is best-effort; the recorder closes when the client ends.
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(c, ubr)
	_ = c.Close()
	_ = up.Close()
	<-done
}

func (r *Relay) opaqueTunnel(c net.Conn, br *bufio.Reader, ip string, port int) {
	up, err := r.dial(context.Background(), "tcp", net.JoinHostPort(ip, fmt.Sprint(port)))
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{})
	go func() {
		_, _ = io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(done)
	}()
	_, _ = io.Copy(c, up)
	_ = c.Close()
	_ = up.Close()
	<-done
}

// peekClientHelloSNI extracts the SNI server name from a TLS ClientHello
// without consuming bytes from br. All lengths are bounded before advancing.
func peekClientHelloSNI(br *bufio.Reader) (string, bool) {
	head, err := br.Peek(5)
	if err != nil || head[0] != 0x16 || head[1] != 0x03 {
		return "", false
	}
	n := int(head[3])<<8 | int(head[4])
	if n <= 0 || n > 60<<10 {
		return "", false
	}
	rec, err := br.Peek(n + 5)
	if err != nil {
		return "", false
	}
	return clientSNI(rec[5:])
}

// clientSNI parses a TLS ClientHello handshake message (record payload) and
// returns the SNI hostname when present and syntactically safe.
func clientSNI(b []byte) (string, bool) {
	if len(b) < 39 || b[0] != 1 {
		return "", false
	}
	p := 38
	take := func(n int) []byte {
		if n < 0 || p+n > len(b) {
			p = len(b) + 1
			return nil
		}
		v := b[p : p+n]
		p += n
		return v
	}
	v := take(1)
	if v == nil || take(int(v[0])) == nil {
		return "", false
	}
	v = take(2)
	if v == nil {
		return "", false
	}
	if take(int(v[0])<<8|int(v[1])) == nil {
		return "", false
	}
	v = take(1)
	if v == nil || take(int(v[0])) == nil {
		return "", false
	}
	v = take(2)
	if v == nil {
		return "", false
	}
	end := p + (int(v[0])<<8 | int(v[1]))
	if end > len(b) {
		return "", false
	}
	for p+4 <= end {
		h := take(4)
		if h == nil {
			return "", false
		}
		n := int(h[2])<<8 | int(h[3])
		if p+n > end {
			return "", false
		}
		v = take(n)
		if h[0] == 0 && h[1] == 0 && n >= 5 {
			l := int(v[3])<<8 | int(v[4])
			if v[2] == 0 && l > 0 && 5+l <= len(v) {
				s := string(v[5 : 5+l])
				if strings.ContainsAny(s, "/:@\x00\r\n ") || len(s) > 253 {
					return "", false
				}
				return s, true
			}
		}
	}
	return "", false
}

// RandomToken returns a fresh 64-hex relay token.
func RandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
