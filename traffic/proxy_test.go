package traffic

import (
	"net"
	"net/http"
	"testing"
	"time"
)

func TestValidateProxyURL(t *testing.T) {
	ok := []string{
		"http://127.0.0.1:8080",
		"https://proxy.example.com:3128",
		"socks5://10.0.0.1:1080",
		"socks5://user:pass@10.0.0.1:1080",
	}
	for _, raw := range ok {
		if _, err := ValidateProxyURL(raw); err != nil {
			t.Errorf("ValidateProxyURL(%q) unexpected error: %v", raw, err)
		}
	}
	bad := []string{
		"127.0.0.1:8080",         // no scheme
		"ftp://host:21",          // unsupported scheme
		"http://",                // no host
		"socks4://10.0.0.1:1080", // unsupported scheme
	}
	for _, raw := range bad {
		if _, err := ValidateProxyURL(raw); err == nil {
			t.Errorf("ValidateProxyURL(%q) expected error, got nil", raw)
		}
	}
}

func TestSetUpstreamProxyStoreClear(t *testing.T) {
	tr := &Traffic{}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("initial upstream = %v, want nil", got)
	}
	if err := tr.SetUpstreamProxy("socks5://user:pass@10.0.0.1:1080"); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}
	u := tr.upstream.Load()
	if u == nil || u.Scheme != "socks5" || u.Host != "10.0.0.1:1080" {
		t.Fatalf("stored upstream = %v, want socks5://10.0.0.1:1080", u)
	}
	if pw, _ := u.User.Password(); u.User.Username() != "user" || pw != "pass" {
		t.Fatalf("stored upstream lost credentials: %v", u)
	}
	// Empty clears back to direct.
	if err := tr.SetUpstreamProxy("  "); err != nil {
		t.Fatalf("SetUpstreamProxy(clear): %v", err)
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("after clear upstream = %v, want nil", got)
	}
	// Invalid value is rejected and does not mutate current state.
	if err := tr.SetUpstreamProxy("nope://x"); err == nil {
		t.Fatal("SetUpstreamProxy(invalid) expected error")
	}
	if got := tr.upstream.Load(); got != nil {
		t.Fatalf("invalid set mutated upstream to %v, want nil", got)
	}
}

func TestProxyAddr(t *testing.T) {
	cases := []struct {
		addr string
		want string
	}{
		// Bare :port means "bind all interfaces" — the legacy default. The URL
		// agents consume must still point at loopback so they reach the local proxy.
		{":8788", "http://127.0.0.1:8788"},
		// Explicit loopback — the current default since #129 (open proxy exposure).
		{"127.0.0.1:8788", "http://127.0.0.1:8788"},
		// Explicit all-interface bind is still supported (remote capture via SSH).
		{"0.0.0.0:8788", "http://0.0.0.0:8788"},
	}
	for _, c := range cases {
		got := (&Traffic{addr: c.addr}).ProxyAddr()
		if got != c.want {
			t.Errorf("ProxyAddr(%q) = %q, want %q", c.addr, got, c.want)
		}
	}
}

// serveConnectProbe accepts connections and answers HTTP CONNECT with 200,
// the minimum a real HTTP upstream must do to pass the TR-2 handshake probe.
func serveConnectProbe(ln net.Listener) {
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
				if _, err := c.Read(buf); err != nil {
					return
				}
				_, _ = c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				time.Sleep(50 * time.Millisecond)
			}(c)
		}
	}()
}

func TestUpstreamProxyFailoverAndAutoRecovery(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	serveConnectProbe(ln)
	tr := &Traffic{}
	tr.SetUpstreamFailOpen(true)
	if err := tr.SetUpstreamProxy("http://" + addr); err != nil {
		t.Fatalf("SetUpstreamProxy: %v", err)
	}

	// 1. Upstream answering CONNECT is alive -> returns the configured proxy URL.
	if got := tr.healthyUpstream(); got == nil || got.Host != addr {
		t.Fatalf("healthyUpstream when alive = %v, want %s", got, addr)
	}

	// 2. Upstream listener dies and health cache is invalidated (as on RequestError) ->
	// automatically fails over to nil (direct dial) instead of blackholing with 502.
	_ = ln.Close()
	tr.invalidateUpstreamHealth()
	if got := tr.healthyUpstream(); got != nil {
		t.Fatalf("healthyUpstream when down = %v, want nil (direct dial failover)", got)
	}

	// 3. Upstream listener restarts on the same address -> automatically recovers.
	ln2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("could not rebind %s for recovery check: %v", addr, err)
	}
	defer ln2.Close()
	serveConnectProbe(ln2)
	tr.invalidateUpstreamHealth()
	if got := tr.healthyUpstream(); got == nil || got.Host != addr {
		t.Fatalf("healthyUpstream after recovery = %v, want %s", got, addr)
	}
}

func TestHostPolicyHeadersAndRateLimit(t *testing.T) {
	tr := &Traffic{} // global hostRPS = 0 (unlimited)
	tr.SetHostPolicy("*.youniqx.com", HostTrafficPolicy{
		MaxRPS: 20, // 50ms per token after burst=1
		Burst:  1,
		RequiredHeaders: map[string]string{
			"X-HackerOne": "bugdotexe",
			"HackerOne":   "bugdotexe",
			"User-Agent":  "HackerOne/bugdotexe",
		},
		ForceOverrideIdentityHeaders: true,
	})
	tr.SetHostPolicy("no-alias.example.test", HostTrafficPolicy{
		RequiredHeaders: map[string]string{
			"X-HackerOne": "bugdotexe",
		},
		ForceOverrideIdentityHeaders: false,
	})

	req, _ := http.NewRequest(http.MethodGet, "https://wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com/v1/me", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 Chrome/126.0")
	// Opted-in researcher_alias task: placeholder "researcher" must be overridden to bugdotexe.
	req.Header.Set("X-HackerOne", "researcher")
	// A worker that guessed the placeholder from a raw "<your_handle>" policy must
	// also be corrected on the wire.
	req.Header.Set("HackerOne", "h1_researcher")
	tr.applyHostPolicyHeaders(req.URL.Hostname(), req)

	if got := req.Header.Get("X-HackerOne"); got != "bugdotexe" {
		t.Fatalf("X-HackerOne = %q, want bugdotexe", got)
	}
	if got := req.Header.Get("HackerOne"); got != "bugdotexe" {
		t.Fatalf("HackerOne = %q, want bugdotexe", got)
	}
	if got := req.Header.Get("User-Agent"); got != "HackerOne/bugdotexe" {
		t.Fatalf("User-Agent = %q, want HackerOne/bugdotexe", got)
	}

	// Non-alias task: existing explicit header value must NOT be overwritten.
	noAliasReq, _ := http.NewRequest(http.MethodGet, "https://no-alias.example.test/v1/me", nil)
	noAliasReq.Header.Set("X-HackerOne", "custom-test")
	tr.applyHostPolicyHeaders(noAliasReq.URL.Hostname(), noAliasReq)
	if got := noAliasReq.Header.Get("X-HackerOne"); got != "custom-test" {
		t.Fatalf("non-alias task overwrote X-HackerOne = %q, want custom-test", got)
	}

	// Unrelated host must NOT receive the program's headers.
	other, _ := http.NewRequest(http.MethodGet, "https://unrelated.example.org/", nil)
	tr.applyHostPolicyHeaders(other.URL.Hostname(), other)
	if got := other.Header.Get("X-HackerOne"); got != "" {
		t.Fatalf("unrelated host leaked X-HackerOne=%q", got)
	}

	// Per-host RPS must pace even when global hostRPS is 0.
	start := time.Now()
	tr.waitHost("wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com")
	tr.waitHost("wallet-backend-sandbox.apps.sandbox.nwb.youniqx.com")
	elapsed := time.Since(start)
	if elapsed < 35*time.Millisecond {
		t.Fatalf("expected >=35ms pacing for 20 rps with burst 1, got %v", elapsed)
	}
}
