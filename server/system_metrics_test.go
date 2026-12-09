package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCPUPercentBetween(t *testing.T) {
	base := cpuTimes{User: 100, System: 50, Idle: 850} // total 1000, busy 150
	cases := []struct {
		name string
		cur  cpuTimes
		want float64
	}{
		// +100 user, +100 idle → 50% busy over the window.
		{"half busy", cpuTimes{User: 200, System: 50, Idle: 950}, 50},
		// Only idle advanced → 0%.
		{"all idle", cpuTimes{User: 100, System: 50, Idle: 1050}, 0},
		// Only user advanced → 100%.
		{"all busy", cpuTimes{User: 200, System: 50, Idle: 850}, 100},
		// No advance at all (same sample) → 0, never NaN/Inf.
		{"zero delta", base, 0},
		// Counter went backwards (e.g. /proc/stat wraparound) → 0, not negative.
		{"counter reset", cpuTimes{User: 10, System: 5, Idle: 85}, 0},
		// iowait/irq/softirq/steal/nice count as busy-adjacent work, not idle:
		// +50 iowait +50 idle → 50%.
		{"iowait busy", cpuTimes{User: 100, System: 50, Idle: 900, Iowait: 50}, 50},
	}
	for _, tc := range cases {
		if got := cpuPercentBetween(base, tc.cur); got != tc.want {
			t.Fatalf("%s: cpuPercentBetween = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestSystemMetricsEndpoint(t *testing.T) {
	f := newAPIFixture(t)
	req := httptest.NewRequest(http.MethodGet, "/api/system/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+f.token)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/system/metrics = %d, want 200 (body: %s)", rec.Code, rec.Body.String())
	}
	var m systemMetrics
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode metrics: %v (body: %s)", err, rec.Body.String())
	}
	if m.SampledAt <= 0 {
		t.Fatalf("sampled_at not set: %+v", m)
	}
	if m.CPUTotalLogical <= 0 {
		t.Fatalf("logical cores not reported: %+v", m.CPU)
	}
	if m.CPUPercent < 0 || m.CPUPercent > 100 {
		t.Fatalf("cpu percent out of range: %v", m.CPUPercent)
	}
	if m.Memory.TotalBytes <= 0 {
		t.Fatalf("memory total not reported: %+v", m.Memory)
	}
	if m.Memory.UsedPercent < 0 || m.Memory.UsedPercent > 100 {
		t.Fatalf("memory used percent out of range: %v", m.Memory.UsedPercent)
	}
	if m.Disk.TotalBytes <= 0 {
		t.Fatalf("disk total not reported: %+v", m.Disk)
	}
	if m.Go.Goroutines <= 0 {
		t.Fatalf("goroutine count not reported: %+v", m.Go)
	}
}
