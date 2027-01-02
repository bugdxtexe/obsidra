package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"obsidra/db"
)

func TestSameProxyEndpoint(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:8788", "127.0.0.1:8788", true},
		{"http://127.0.0.1:8788/", "http://127.0.0.1:8788", true},
		{"https://proxy.example", "proxy.example:443", true},
		{"http://proxy.example", "proxy.example:80", true},
		{"socks5://proxy.example", "proxy.example:1080", true},
		{"http://localhost:8788", "http://127.0.0.1:8788", true},
		{"http://localhost:8788", "http://[::1]:8788", true},
		{"http://[::ffff:127.0.0.1]:8788", "http://127.0.0.1:8788", true},
		{"http://127.0.0.1:08788", "http://127.0.0.1:8788", true},
		{"http://0.0.0.0:8788", "http://127.0.0.1:8788", true},
		{"http://user:pass@127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"http://localhost.:8788", "http://127.0.0.1:8788", true},
		{"http://[::1]:8788", "http://127.0.0.1:8788", false},
		{"http://127.0.0.2:8788", "http://127.0.0.1:8788", false},
		{"http://127.0.0.1:8788", "http://127.0.0.1:8789", false},
		{"", "127.0.0.1:8788", false},
	}
	for _, tc := range cases {
		if got := sameProxyEndpoint(tc.a, tc.b); got != tc.want {
			t.Errorf("sameProxyEndpoint(%q,%q)=%v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestProfileProxyGuardUsesLiveCaptureListenersEvenWhenToggleOff(t *testing.T) {
	m := &Manager{
		trafficOn: false,
		jumps: map[int64]*taskJump{
			7: {addr: "http://127.0.0.1:8788"},
		},
	}
	s := &Server{m: m}
	if !s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: "http://localhost:8788"}) {
		t.Fatal("profile using task capture proxy must be refused even with traffic_capture off")
	}
	if s.profileProxyUsesTargetCapture(&db.LLMProfile{Proxy: "http://127.0.0.1:8799"}) {
		t.Fatal("unrelated proxy must not be refused")
	}
}

func TestTestLLMRefusesCaptureProxyBeforeNetwork(t *testing.T) {
	m := &Manager{
		trafficOn: false,
		jumps: map[int64]*taskJump{
			7: {addr: "http://127.0.0.1:8788"},
		},
	}
	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodPost, "/api/llm/test", strings.NewReader(`{"provider":"openai","model":"gpt","base_url":"http://127.0.0.1:1","proxy":"http://localhost:8788","api_key":"sk-test"}`))
	rec := httptest.NewRecorder()
	s.testLLM(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "capture_proxy_conflict") {
		t.Fatalf("/api/llm/test did not refuse capture proxy: code=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestActivateProfileRefusesCaptureProxyWithoutPersisting(t *testing.T) {
	f := newAPIFixture(t)
	m := &Manager{
		pg: f.pg,
		jumps: map[int64]*taskJump{
			7: {addr: "http://127.0.0.1:8788"},
		},
	}
	s := &Server{m: m}
	id, err := f.pg.SaveProfile(&db.LLMProfile{
		Name: "capture-proxy", Format: "openai", Model: "gpt",
		BaseURL: "http://127.0.0.1:1", Proxy: "http://localhost:8788",
		APIKey: "sk-test", Streaming: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.pg.Exec(`DELETE FROM llm_profiles WHERE id=$1`, id) })
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles/active", strings.NewReader(fmt.Sprintf(`{"id":%d}`, id)))
	rec := httptest.NewRecorder()
	s.pgActivateProfile(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("activating capture-proxy profile code=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	active, err := f.pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	if active != nil && active.ID == id {
		t.Fatal("refused capture-proxy profile was persisted as active")
	}
}
