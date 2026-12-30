package server

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"obsidra/traffic"
)

func TestCaptureProxyURLForTaskSignsAttribution(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{traffic: tr}

	signed := m.CaptureProxyURLForTask(7, false)
	u, err := url.Parse(signed)
	if err != nil || u.User == nil || u.User.Username() != traffic.TaskMarkerUser {
		t.Fatalf("CaptureProxyURLForTask(7) = %q (err=%v), want task-attributed proxy userinfo", signed, err)
	}
	if pass, _ := u.User.Password(); pass == "" {
		t.Fatalf("signed proxy URL has no task credential: %q", signed)
	}
	if raw := m.CaptureProxyURLForTask(0, false); raw != tr.ProxyAddr() {
		t.Fatalf("unattributed helper = %q, want raw proxy %q", raw, tr.ProxyAddr())
	}
}

func TestEnsureTaskCaptureProxyAttributesBrowserTraffic(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{dir: dir, traffic: tr}
	if err := m.EnsureTaskCaptureProxy(7); err != nil {
		t.Fatal(err)
	}
	defer m.CloseJumps()
	addr, _, ok := m.TaskProxy(7)
	if !ok || addr == "" {
		t.Fatal("EnsureTaskCaptureProxy did not register a task proxy")
	}
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()
	pu, err := url.Parse("http://" + addr)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu)}, Timeout: 5 * time.Second}
	resp, err := client.Get(target.URL + "/browser-fallback")
	if err != nil {
		t.Fatalf("request through task capture proxy: %v", err)
	}
	_ = resp.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		var owner int64
		err = tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE ? ORDER BY ts DESC LIMIT 1`, "%/browser-fallback").Scan(&owner)
		if err == nil {
			if owner != 7 {
				t.Fatalf("browser fallback exchange task_id=%d, want 7", owner)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no attributed browser fallback exchange recorded: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func newMarkerUpstreamProxy(t *testing.T, marker string, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(marker))
	}))
	t.Cleanup(target.Close)
	targetAddr := strings.TrimPrefix(target.URL, "http://")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(marker))
			return
		}
		dest, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = dest.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		conn, rw, err := hj.Hijack()
		if err != nil {
			_ = dest.Close()
			return
		}
		defer conn.Close()
		defer dest.Close()
		if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		go func() {
			_, _ = io.Copy(dest, rw)
			_ = dest.Close()
		}()
		_, _ = io.Copy(conn, dest)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func taskProxyHTTPClient(addr string) *http.Client {
	pu, _ := url.Parse("http://" + addr)
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}
}

func TestEnsureTaskCaptureProxyInheritsGlobalUpstream(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var hits atomic.Int32
	upstream := newMarkerUpstreamProxy(t, "via-global-upstream", &hits)
	m := &Manager{dir: dir, traffic: tr, globalProxy: upstream.URL}
	if err := m.EnsureTaskCaptureProxy(7); err != nil {
		t.Fatal(err)
	}
	defer m.CloseJumps()
	addr, _, ok := m.TaskProxy(7)
	if !ok || addr == "" {
		t.Fatal("EnsureTaskCaptureProxy did not register a task proxy")
	}
	resp, err := taskProxyHTTPClient(addr).Get("http://target.invalid/only-via-upstream")
	if err != nil {
		t.Fatalf("request through task capture proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "via-global-upstream" || hits.Load() == 0 {
		t.Fatalf("task proxy response = %d %q, upstream hits=%d; want global upstream path", resp.StatusCode, body, hits.Load())
	}
}

func TestDedicatedTaskProxyTracksGlobalUpstreamChange(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	var hits1, hits2 atomic.Int32
	upstream1 := newMarkerUpstreamProxy(t, "upstream-one", &hits1)
	upstream2 := newMarkerUpstreamProxy(t, "upstream-two", &hits2)
	m := &Manager{dir: dir, traffic: tr, globalProxy: upstream1.URL}
	if err := m.EnsureTaskCaptureProxy(8); err != nil {
		t.Fatal(err)
	}
	defer m.CloseJumps()
	addr, _, ok := m.TaskProxy(8)
	if !ok || addr == "" {
		t.Fatal("EnsureTaskCaptureProxy did not register a task proxy")
	}
	get := func() string {
		t.Helper()
		resp, err := taskProxyHTTPClient(addr).Get("http://target.invalid/switch-upstream")
		if err != nil {
			t.Fatalf("request through task capture proxy: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return string(body)
	}
	if got := get(); got != "upstream-one" {
		t.Fatalf("initial task proxy response = %q, want upstream-one", got)
	}
	m.applyGlobalProxyToDedicatedTaskProxies(upstream2.URL)
	if got := get(); got != "upstream-two" {
		t.Fatalf("updated task proxy response = %q, want upstream-two", got)
	}
	if hits1.Load() == 0 || hits2.Load() == 0 {
		t.Fatalf("upstream hits = %d/%d, want both used", hits1.Load(), hits2.Load())
	}
}

func TestDeadTaskCaptureProxyIsCleanedAndReplaced(t *testing.T) {
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{dir: dir, traffic: tr}
	if err := m.EnsureTaskCaptureProxy(9); err != nil {
		t.Fatal(err)
	}
	defer m.CloseJumps()
	addr1, _, ok := m.TaskProxy(9)
	if !ok || addr1 == "" {
		t.Fatal("EnsureTaskCaptureProxy did not register a task proxy")
	}
	m.jumpMu.Lock()
	first := m.jumps[9]
	m.jumpMu.Unlock()
	if first == nil || first.tr == nil {
		t.Fatal("task proxy registry has no Traffic instance")
	}
	if err := first.tr.Stop(); err != nil {
		t.Fatalf("stop task proxy listener: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, _, ok := m.TaskProxy(9); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("dead task capture proxy was not removed from the registry")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := m.EnsureTaskCaptureProxy(9); err != nil {
		t.Fatalf("re-resolve task capture proxy: %v", err)
	}
	addr2, _, ok := m.TaskProxy(9)
	if !ok || addr2 == "" || addr2 == addr1 {
		t.Fatalf("re-resolved task proxy = %q (ok=%v), want a fresh address different from %q", addr2, ok, addr1)
	}
}

func TestLiveTaskCaptureProxyUsesGlobalUpstream(t *testing.T) {
	globalProxy := strings.TrimSpace(os.Getenv("OBSIDRA_LIVE_GLOBAL_PROXY"))
	target := strings.TrimSpace(os.Getenv("OBSIDRA_LIVE_TASK_PROXY_TARGET"))
	if globalProxy == "" || target == "" {
		t.Skip("set OBSIDRA_LIVE_GLOBAL_PROXY and OBSIDRA_LIVE_TASK_PROXY_TARGET to verify the live egress path")
	}
	dir := t.TempDir()
	tr, err := traffic.Open(filepath.Join(dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	m := &Manager{dir: dir, traffic: tr, globalProxy: globalProxy}
	if err := m.EnsureTaskCaptureProxy(42); err != nil {
		t.Fatal(err)
	}
	defer m.CloseJumps()
	addr, _, ok := m.TaskProxy(42)
	if !ok || addr == "" {
		t.Fatal("EnsureTaskCaptureProxy did not register a task proxy")
	}
	resp, err := taskProxyHTTPClient(addr).Get(target)
	if err != nil {
		t.Fatalf("live task proxy request: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusBadGateway {
		t.Fatalf("live task proxy still returns 502 through global upstream: %s", body)
	}
	t.Logf("live task proxy reached %s via global upstream: status=%d", target, resp.StatusCode)
}
