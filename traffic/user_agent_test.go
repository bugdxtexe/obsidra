package traffic

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

const testMITMChromeUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

type capturedMITMUserAgent struct {
	value   string
	present bool
}

func TestMITMUserAgent(t *testing.T) {
	unsetMITMUserAgentEnv(t)

	userAgents := make(chan capturedMITMUserAgent, 4)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, present := r.Header["User-Agent"]
		userAgents <- capturedMITMUserAgent{value: r.UserAgent(), present: present}
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	proxyAddr := listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}

	tr, err := Open(t.TempDir(), proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	startErr := make(chan error, 1)
	serverExited := false
	go func() { startErr <- tr.Start() }()
	t.Cleanup(func() {
		if !serverExited {
			if err := tr.proxy.Close(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("close MITM proxy: %v", err)
			}
			select {
			case err := <-startErr:
				if err != nil && !errors.Is(err, http.ErrServerClosed) {
					t.Errorf("MITM proxy stopped with an error: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Error("MITM proxy server goroutine did not stop")
			}
		}
		if err := tr.Close(); err != nil {
			t.Errorf("close traffic store: %v", err)
		}
	})
	waitForMITMProxy(t, proxyAddr, startErr, &serverExited)

	proxyURL, err := url.Parse("http://" + proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	for _, test := range []struct {
		name        string
		environment string
		userAgent   string
		omitHeader  bool
		rawBlank    bool
		want        string
		wantPresent bool
	}{
		{name: "absent header uses common Chrome", omitHeader: true, want: testMITMChromeUserAgent, wantPresent: true},
		{name: "environment override", environment: "environment-proxy-agent", omitHeader: true, want: "environment-proxy-agent", wantPresent: true},
		{name: "tool default is replaced", userAgent: "curl/7.88.1", want: testMITMChromeUserAgent, wantPresent: true},
		{name: "explicit header is preserved", userAgent: "explicit-proxy-agent", want: "explicit-proxy-agent", wantPresent: true},
		{name: "explicit blank header is preserved", rawBlank: true, want: "", wantPresent: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if test.environment != "" {
				t.Setenv("OBSIDRA_HTTP_USER_AGENT", test.environment)
			}

			if test.rawBlank {
				sendMITMExplicitBlankUserAgent(t, proxyAddr, target)
				assertMITMRecordedBlankUserAgent(t, tr)
			} else {
				req, err := http.NewRequest(http.MethodGet, target.URL, nil)
				if err != nil {
					t.Fatal(err)
				}
				if test.omitHeader {
					req.Header["User-Agent"] = nil
				} else {
					req.Header.Set("User-Agent", test.userAgent)
				}
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("request through MITM proxy: %v", err)
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}

			got := <-userAgents
			// Go's outbound transport intentionally serializes an explicit blank
			// User-Agent as no header. The captured flow proves the proxy preserved
			// the explicit blank rather than replacing it with the fallback.
			if got.present != test.wantPresent {
				t.Fatalf("target User-Agent presence = %v, want %v", got.present, test.wantPresent)
			}
			if got.value != test.want {
				t.Fatalf("target received User-Agent %q, want %q", got.value, test.want)
			}
			// Recording is queued behind the async recorder goroutine;
			// poll until this exchange lands in the index.
			var stored string
			deadline := time.Now().Add(3 * time.Second)
			for {
				err := tr.DB().QueryRow(`SELECT req_ua FROM exchanges ORDER BY rowid DESC LIMIT 1`).Scan(&stored)
				if err == nil && stored == test.want {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("indexed req_ua = %q (err=%v), want %q", stored, err, test.want)
				}
				time.Sleep(10 * time.Millisecond)
			}
		})
	}
}

func assertMITMRecordedBlankUserAgent(t *testing.T, tr *Traffic) {
	t.Helper()
	// Poll: the exchange lands via the async recorder queue.
	var requestHead string
	deadline := time.Now().Add(3 * time.Second)
	for {
		err := tr.DB().QueryRow(`SELECT req_head FROM exchange_bodies ORDER BY rowid DESC LIMIT 1`).Scan(&requestHead)
		if err == nil && strings.Contains(requestHead, "\nUser-Agent: \n") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("read captured blank User-Agent request: %v (head=%q)", err, requestHead)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(requestHead, "\nUser-Agent: \n") {
		t.Fatalf("captured request did not preserve explicit blank User-Agent:\n%s", requestHead)
	}
}

func sendMITMExplicitBlankUserAgent(t *testing.T, proxyAddr string, target *httptest.Server) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("connect to MITM proxy: %v", err)
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	raw := "GET " + target.URL + " HTTP/1.1\r\n" +
		"Host: " + target.Listener.Addr().String() + "\r\n" +
		"User-Agent:\r\n" +
		"Connection: close\r\n\r\n"
	if _, err := io.WriteString(conn, raw); err != nil {
		t.Fatalf("write explicit blank User-Agent request: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read explicit blank User-Agent response: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("explicit blank User-Agent response status = %d, want 200", resp.StatusCode)
	}
}

func waitForMITMProxy(t *testing.T, addr string, startErr <-chan error, exited *bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-startErr:
			*exited = true
			t.Fatalf("MITM proxy startup failed: %v", err)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 50*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("MITM proxy did not start listening on %s", addr)
}

func unsetMITMUserAgentEnv(t *testing.T) {
	t.Helper()
	value, existed := os.LookupEnv("OBSIDRA_HTTP_USER_AGENT")
	if err := os.Unsetenv("OBSIDRA_HTTP_USER_AGENT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv("OBSIDRA_HTTP_USER_AGENT", value)
		} else {
			_ = os.Unsetenv("OBSIDRA_HTTP_USER_AGENT")
		}
	})
}
