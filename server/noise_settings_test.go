package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"obsidra/egress"
)

func TestNoiseProfileSetting(t *testing.T) {
	s := settingsTestServer(t)
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	t.Setenv("OBSIDRA_TARGET_USER_AGENT", "obsidra-noise-test/1")

	if code := putSettingsJSON(t, s, `{"noise_profile":"balanced"}`); code != http.StatusOK {
		t.Fatalf("PUT balanced = %d, want 200", code)
	}
	if out := getSettingsJSON(t, s); out["noise_profile"] != "balanced" {
		t.Fatalf("GET settings: noise_profile=%v, want balanced", out["noise_profile"])
	}
	if v, _, _ := s.m.pg.GetSetting(settingNoiseProfile); v != "balanced" || egress.CurrentProfile().Name != "balanced" {
		t.Fatalf("after PUT: stored %q, current %q", v, egress.CurrentProfile().Name)
	}
	if egress.CurrentProfile().UserAgent != "obsidra-noise-test/1" {
		t.Fatalf("current UA = %q, want obsidra-noise-test/1", egress.CurrentProfile().UserAgent)
	}
	for _, bad := range []string{`{"noise_profile":"loud"}`, `{"noise_profile":""}`, `{"noise_profile":1}`} {
		if code := putSettingsJSON(t, s, bad); code != http.StatusBadRequest {
			t.Fatalf("PUT %s = %d, want 400", bad, code)
		}
	}
	if code := putSettingsJSON(t, s, `{"noise_profile":null}`); code != http.StatusOK {
		t.Fatalf("PUT null = %d, want 200 (unchanged)", code)
	}
	if v, _, _ := s.m.pg.GetSetting(settingNoiseProfile); v != "balanced" || egress.CurrentProfile().Name != "balanced" {
		t.Fatalf("after invalid and null PUTs: stored %q, current %q", v, egress.CurrentProfile().Name)
	}

	// The status endpoint reports the profile and per-host counters.
	rec := httptest.NewRecorder()
	s.noiseStatus(rec, httptest.NewRequest(http.MethodGet, "/api/settings/noise", nil))
	var status struct {
		Profile string             `json:"profile"`
		Hosts   []egress.HostNoise `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &status); err != nil || status.Profile != "balanced" {
		t.Fatalf("noiseStatus = %d %q (%v)", rec.Code, rec.Body.String(), err)
	}

	// The UA override reaches a governed request with no UA of its own.
	var got atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.UserAgent())
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	resp, err := (&http.Client{Transport: egress.Current().Transport("noise-test", nil)}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if ua, _ := got.Load().(string); ua != "obsidra-noise-test/1" {
		t.Fatalf("governed request UA = %q, want obsidra-noise-test/1", ua)
	}
	if !strings.Contains(status.Profile, "balanced") {
		t.Fatalf("status profile %q", status.Profile)
	}
}
