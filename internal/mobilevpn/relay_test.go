package mobilevpn

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func newTestRelay(t *testing.T, proxyURL func() string, allow func(string, int) error) *Relay {
	t.Helper()
	r := NewRelay(Config{ListenAddr: "127.0.0.1:0", ProxyURL: proxyURL, TargetAllowed: allow})
	if err := r.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Close() })
	return r
}

func newRelayToken(t *testing.T) string {
	t.Helper()
	tok, err := RandomToken()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func allowTestHosts(_ string, _ int) error { return nil }

func TestRelayForwardsHTTPThroughRecorderProxy(t *testing.T) {
	got := make(chan *http.Request, 4)
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cp := r.Clone(r.Context())
		got <- cp
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "proxied-body")
	}))
	defer proxy.Close()
	r := newTestRelay(t, func() string { return proxy.URL }, allowTestHosts)
	tok := newRelayToken(t)
	if err := r.Register(Session{Token: tok, Session: "s1", Target: "example.test"}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "BAIZ-TCP %s 203.0.113.10 80\nGET /hello?x=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n", tok)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := io.ReadAll(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "HTTP/1.1 200") || !strings.Contains(string(raw), "proxied-body") {
		t.Fatalf("response = %q", raw)
	}
	select {
	case req := <-got:
		if req.URL.Path != "/hello" || req.URL.RawQuery != "x=1" || req.Host != "example.test" {
			t.Fatalf("proxy saw URL=%v host=%q", req.URL, req.Host)
		}
		if req.Header.Get("Proxy-Authorization") != "" {
			t.Fatal("proxy credentials leaked to recorder")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("recorder proxy did not receive request")
	}
}

func TestRelayEventsRequireRegisteredTokenAndReplyOK(t *testing.T) {
	var mu sync.Mutex
	var events []map[string]any
	r := newTestRelay(t, func() string { return "http://127.0.0.1:1" }, allowTestHosts)
	r.cfg.OnEvent = func(token string, ev map[string]any) {
		mu.Lock()
		events = append(events, ev)
		mu.Unlock()
	}
	tok := newRelayToken(t)
	if err := r.Register(Session{Token: tok, Session: "s1", Target: "example.test"}); err != nil {
		t.Fatal(err)
	}
	payload, _ := json.Marshal(map[string]any{"kind": "status", "state": "ready", "packets": 2})
	line := fmt.Sprintf("BAIZ-EVENT %s %s\n", tok, base64.RawURLEncoding.EncodeToString(payload))
	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c, line)
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	ack := make([]byte, 3)
	if _, err := io.ReadFull(c, ack); err != nil || string(ack) != "OK\n" {
		t.Fatalf("ack = %q, %v", ack, err)
	}
	_ = c.Close()
	mu.Lock()
	if len(events) != 1 || events[0]["state"] != "ready" {
		mu.Unlock()
		t.Fatalf("events = %v", events)
	}
	mu.Unlock()

	// Unknown token: no ack and the event callback is not invoked.
	c2, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(c2, fmt.Sprintf("BAIZ-EVENT %s %s\n", newRelayToken(t), base64.RawURLEncoding.EncodeToString(payload)))
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 8)
	n, _ := c2.Read(buf)
	if n != 0 {
		t.Fatalf("unknown token got reply %q", buf[:n])
	}
	_ = c2.Close()
	mu.Lock()
	if len(events) != 1 {
		t.Fatalf("unknown token invoked callback: %v", events)
	}
	mu.Unlock()
}

func TestRelayRefusesBlockedTargetsByDefault(t *testing.T) {
	proxyHit := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
		w.WriteHeader(200)
	}))
	defer proxy.Close()
	r := newTestRelay(t, func() string { return proxy.URL }, nil)
	tok := newRelayToken(t)
	if err := r.Register(Session{Token: tok, Session: "s1"}); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(c, "BAIZ-TCP %s 127.0.0.1 80\nGET / HTTP/1.1\r\nHost: localhost\r\n\r\n", tok)
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	n, _ := c.Read(buf)
	_ = c.Close()
	if n != 0 || proxyHit {
		t.Fatalf("blocked target was forwarded: read=%q proxyHit=%v", buf[:n], proxyHit)
	}
}

// fakeConnectProxy accepts CONNECT, records the authority, answers 200 and
// echoes bytes back (so the relay's TLS splice can be observed without a real
// TLS server).
func fakeConnectProxy(t *testing.T) (addr string, authorities chan string, closeFn func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	auths := make(chan string, 4)
	stop := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				line, _ := br.ReadString('\n')
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == "CONNECT" {
					auths <- fields[1]
					for {
						h, _ := br.ReadString('\n')
						if h == "\r\n" || h == "\n" || h == "" {
							break
						}
					}
					_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
					_, _ = io.Copy(c, br)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), auths, func() { close(stop); _ = ln.Close() }
}

// minimalClientHello builds a syntactically valid TLS ClientHello record with
// an SNI extension.
func minimalClientHello(sni string) []byte {
	name := []byte(sni)
	sniEntry := append([]byte{0x00, byte(len(name) >> 8), byte(len(name))}, name...)
	sniList := append([]byte{byte(len(sniEntry) >> 8), byte(len(sniEntry))}, sniEntry...)
	ext := append([]byte{0x00, 0x00, byte(len(sniList) >> 8), byte(len(sniList))}, sniList...)
	// version(2) + random(32) + session id len(1=0) + cipher suites len(2) +
	// compression len(1) + extensions len(2) + extensions
	body := []byte{0x03, 0x03}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)
	body = append(body, 0x00, 0x02, 0x13, 0x01)
	body = append(body, 0x01, 0x00)
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	hs := []byte{0x01, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	hs = append(hs, body...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(hs) >> 8), byte(len(hs))}
	rec = append(rec, hs...)
	return rec
}

func TestRelaySplicesTLSThroughRecorderConnectUsingSNI(t *testing.T) {
	proxyAddr, authorities, closeProxy := fakeConnectProxy(t)
	defer closeProxy()
	r := newTestRelay(t, func() string { return "http://" + proxyAddr }, allowTestHosts)
	tok := newRelayToken(t)
	if err := r.Register(Session{Token: tok, Session: "s1", Target: "example.test", MITM: true}); err != nil {
		t.Fatal(err)
	}
	hello := minimalClientHello("example.test")
	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "BAIZ-TCP %s 203.0.113.10 443\n", tok)
	_, _ = c.Write(hello)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("read echoed TLS bytes: %v", err)
	}
	if !bytes.Equal(echo, hello) {
		t.Fatal("TLS bytes were not preserved through CONNECT splice")
	}
	select {
	case a := <-authorities:
		if a != "example.test:443" {
			t.Fatalf("CONNECT authority = %q, want SNI host", a)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("proxy did not receive CONNECT")
	}
}

func TestRelayOpaqueTunnelDoesNotUseRecorder(t *testing.T) {
	proxyHit := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
	}))
	defer proxy.Close()
	// Echo target.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		c, err := target.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	r := newTestRelay(t, func() string { return proxy.URL }, allowTestHosts)
	tok := newRelayToken(t)
	if err := r.Register(Session{Token: tok, Session: "s1", Target: "example.test", MITM: false}); err != nil {
		t.Fatal(err)
	}
	_, tport, _ := net.SplitHostPort(target.Addr().String())
	hello := minimalClientHello("example.test")
	c, err := net.Dial("tcp", r.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "BAIZ-TCP %s 127.0.0.1 %s\n", tok, tport)
	_, _ = c.Write(hello)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	echo := make([]byte, len(hello))
	if _, err := io.ReadFull(c, echo); err != nil {
		t.Fatalf("opaque read: %v", err)
	}
	if !bytes.Equal(echo, hello) || proxyHit {
		t.Fatalf("opaque tunnel mismatch (proxyHit=%v)", proxyHit)
	}
}

func TestSNIParserRejectsMalformedAndExtractsHost(t *testing.T) {
	hello := minimalClientHello("api.example.test")
	// Strip the 5-byte TLS record header; clientSNI expects the handshake bytes.
	if s, ok := clientSNI(hello[5:]); !ok || s != "api.example.test" {
		t.Fatalf("clientSNI = %q, %v", s, ok)
	}
	if _, ok := clientSNI([]byte{1, 0, 0, 1}); ok {
		t.Fatal("malformed hello accepted")
	}
	// Sanity: the record length matches.
	if int(binary.BigEndian.Uint16(hello[3:5])) != len(hello)-5 {
		t.Fatal("bad test fixture framing")
	}
}

func TestRelayTLSValidatesDestinationIPEvenWithPublicSNI(t *testing.T) {
	proxyHit := false
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxyHit = true
	}))
	defer proxy.Close()
	// Default policy blocks 127.0.0.1. A public SNI must not let opaque mode dial
	// the loopback destination, nor MITM forward it to the recorder.
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer target.Close()
	go func() {
		if c, err := target.Accept(); err == nil {
			_, _ = io.Copy(c, c)
			_ = c.Close()
		}
	}()
	r := newTestRelay(t, func() string { return proxy.URL }, nil)
	for _, mitm := range []bool{false, true} {
		tok := newRelayToken(t)
		if err := r.Register(Session{Token: tok, Session: "s", Target: "example.test", MITM: mitm}); err != nil {
			t.Fatal(err)
		}
		c, err := net.Dial("tcp", r.Addr())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(c, "BAIZ-TCP %s 127.0.0.1 443\n", tok)
		_, _ = c.Write(minimalClientHello("example.test"))
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		_ = c.Close()
		if n != 0 {
			t.Fatalf("mitm=%v: private destination was forwarded (read %q)", mitm, buf[:n])
		}
	}
	if proxyHit {
		t.Fatal("recorder proxy was contacted for a private destination")
	}
}
