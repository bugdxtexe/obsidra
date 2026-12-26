package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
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
