package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func in3Gateway(t *testing.T, raw string) *gateway {
	t.Helper()
	ups, err := parseUpstreams(raw)
	if err != nil {
		t.Fatal(err)
	}
	return &gateway{upstreams: ups, cooldown: time.Minute, authToken: "gw-token-123"}
}

func in3Request(user, pass string) *http.Request {
	r, _ := http.NewRequest(http.MethodGet, "http://example.com/path", nil)
	if user != "" || pass != "" {
		r.Header.Set("Proxy-Authorization", basicAuth(user, pass))
	}
	return r
}

// IN-3: the gateway requires its auth token; missing/wrong passwords get 407,
// sticky usernames with the right password still route.
func TestGatewayRequiresAuthToken(t *testing.T) {
	g := in3Gateway(t, "http://127.0.0.1:1")
	for name, r := range map[string]*http.Request{
		"no auth":       in3Request("", ""),
		"wrong pass":    in3Request("plain", "nope"),
		"sticky wrong":  in3Request("sticky-acme", "nope"),
		"empty pass":    in3Request("sticky-acme", ""),
		"token as user": in3Request("gw-token-123", "x"),
	} {
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, r)
		if rec.Code != http.StatusProxyAuthRequired {
			t.Fatalf("%s: status=%d, want 407", name, rec.Code)
		}
	}
	// Correct password reaches upstream selection (dead upstream → 502, not 407).
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, in3Request("sticky-acme", "gw-token-123"))
	if rec.Code == http.StatusProxyAuthRequired {
		t.Fatal("valid sticky credentials were rejected")
	}
}

// IN-3: with no configured token anywhere, the gateway fails closed.
func TestGatewayFailsClosedWithoutToken(t *testing.T) {
	ups, _ := parseUpstreams("http://127.0.0.1:1")
	g := &gateway{upstreams: ups, cooldown: time.Minute}
	t.Setenv("EGRESS_AUTH_TOKEN", "")
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, in3Request("anyone", "anything"))
	if rec.Code != http.StatusProxyAuthRequired {
		t.Fatalf("status=%d, want 407 (fail closed with no token configured)", rec.Code)
	}
}

// IN-3: when every upstream is cooling, fail closed with 502 — never dial a
// cooled upstream anyway.
func TestGatewayFailsClosedWhenAllUpstreamsCooling(t *testing.T) {
	g := in3Gateway(t, "http://127.0.0.1:9,http://127.0.0.1:10")
	for _, up := range g.upstreams {
		up.failed()
	}
	if got := g.pick(""); got != nil {
		t.Fatalf("pick with all cooling = %v, want nil", got)
	}
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, in3Request("plain", "gw-token-123"))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("status=%d, want 502 fail-closed", rec.Code)
	}
}

// IN-3: the client's Proxy-Authorization (gateway credential) is never
// forwarded to the origin/upstream.
func TestGatewayStripsClientProxyAuthorization(t *testing.T) {
	var sawProxyAuth string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawProxyAuth = r.Header.Get("Proxy-Authorization")
		_, _ = io.WriteString(w, "upstream-ok")
	}))
	defer upstream.Close()

	g := in3Gateway(t, "http://"+strings.TrimPrefix(upstream.URL, "http://"))
	rec := httptest.NewRecorder()
	g.ServeHTTP(rec, in3Request("sticky-acme", "gw-token-123"))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if sawProxyAuth != "" {
		t.Fatalf("client Proxy-Authorization forwarded toward origin: %q", sawProxyAuth)
	}
}

// IN-19b: an https upstream is reached by wrapping CONNECT in TLS (with
// ServerName), not by speaking plaintext to a TLS port.
func TestDialHTTPSUpstreamWrapsTLS(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			http.Error(w, "want CONNECT", http.StatusBadRequest)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "no hijack", http.StatusInternalServerError)
			return
		}
		client, _, err := hj.Hijack()
		if err != nil {
			return
		}
		defer client.Close()
		_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		_, _ = io.Copy(client, client) // echo tunnel bytes
	}))
	srv.EnableHTTP2 = false
	srv.StartTLS()
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	old := upstreamTLSConfig
	upstreamTLSConfig = func(serverName string) *tls.Config {
		return &tls.Config{ServerName: serverName, RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	t.Cleanup(func() { upstreamTLSConfig = old })

	ups, err := parseUpstreams("https://" + strings.TrimPrefix(srv.URL, "https://"))
	if err != nil {
		t.Fatal(err)
	}
	conn, err := dialUpstream(ups[0], "example.com:443")
	if err != nil {
		t.Fatalf("dialUpstream over https: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("echo read: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo = %q, want ping", buf)
	}
}
