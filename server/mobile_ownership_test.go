package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMobileLeaseOwnerMatchesTask(t *testing.T) {
	cases := []struct {
		owner, task string
		want        bool
	}{
		{"2533", "2533", true},
		{"stealth-2533-abcd", "2533", true},
		{"stealth-25331-abcd", "2533", false},
		{"9999", "2533", false},
		{"", "2533", false},
		{"2533", "", false},
	}
	for _, tc := range cases {
		if got := mobileLeaseOwnerMatchesTask(tc.owner, tc.task); got != tc.want {
			t.Errorf("mobileLeaseOwnerMatchesTask(%q,%q) = %v, want %v", tc.owner, tc.task, got, tc.want)
		}
	}
}

func TestScopeMobileDoctorInventoryHidesOtherTaskLeases(t *testing.T) {
	health := map[string]any{
		"cloud_devices": []any{
			map[string]any{"id": "own", "serial": "localhost:45001", "leased_by": "2533", "connected": true},
			map[string]any{"id": "other", "serial": "localhost:45002", "leased_by": "9999", "connected": true},
			map[string]any{"id": "idle", "serial": "", "leased_by": "", "connected": false},
		},
		"leases": []any{
			map[string]any{"serial": "emulator-5554", "task_id": "stealth-2533-a1"},
			map[string]any{"serial": "emulator-5556", "task_id": "9999"},
		},
	}
	adb, cloud, connected := scopeMobileDoctorInventory(health, "2533", []string{"emulator-5554", "emulator-5556", "emulator-5558"}, health["cloud_devices"].([]any))
	if len(cloud) != 2 {
		t.Fatalf("cloud kept %d entries, want own + idle (2)", len(cloud))
	}
	for _, item := range cloud {
		if item.(map[string]any)["id"] == "other" {
			t.Fatalf("other task's cloud device leaked: %v", cloud)
		}
	}
	if connected != 1 {
		t.Fatalf("scoped connected = %d, want 1", connected)
	}
	if strings.Join(adb, ",") != "emulator-5554,emulator-5558" {
		t.Fatalf("scoped adb devices = %v, want own + idle", adb)
	}
	// An unscoped operator view stays untouched.
	adb2, cloud2, connected2 := scopeMobileDoctorInventory(health, "", []string{"emulator-5554"}, health["cloud_devices"].([]any))
	if len(cloud2) != 3 || len(adb2) != 1 || connected2 != 0 {
		t.Fatalf("unscoped inventory changed: adb=%v cloud=%d connected=%d", adb2, len(cloud2), connected2)
	}
}

func TestVerifyMobileSerialTaskOwnerAgainstDeviceAgent(t *testing.T) {
	e := newInsightEnv(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.Header.Get("X-Obsidra-Device-Token") != "test-token" {
			http.Error(w, "denied", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"cloud_devices": []any{
				map[string]any{"id": "pad-1", "serial": "localhost:45001", "leased_by": "2533", "connected": true},
				map[string]any{"id": "pad-2", "serial": "localhost:45002", "leased_by": "9999", "connected": true},
			},
			"leases": []any{
				map[string]any{"serial": "emulator-5554", "task_id": "stealth-2533-abcd"},
				map[string]any{"serial": "emulator-5556", "task_id": "9999"},
			},
		})
	}))
	defer srv.Close()
	oldURL, _, _ := e.pg.GetSetting(settingMobileDeviceAgentURL)
	oldTok, _, _ := e.pg.GetSetting(settingMobileDeviceAgentToken)
	if err := e.pg.SetSetting(settingMobileDeviceAgentURL, srv.URL); err != nil {
		t.Fatal(err)
	}
	if err := e.pg.SetSetting(settingMobileDeviceAgentToken, "test-token"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if oldURL == "" {
			_, _ = e.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentURL)
		} else {
			_ = e.pg.SetSetting(settingMobileDeviceAgentURL, oldURL)
		}
		if oldTok == "" {
			_, _ = e.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingMobileDeviceAgentToken)
		} else {
			_ = e.pg.SetSetting(settingMobileDeviceAgentToken, oldTok)
		}
	})
	ctx := context.Background()
	if err := e.s.verifyMobileSerialTaskOwner(ctx, "localhost:45001", "2533"); err != nil {
		t.Fatalf("own cloud lease refused: %v", err)
	}
	if err := e.s.verifyMobileSerialTaskOwner(ctx, "emulator-5554", "2533"); err != nil {
		t.Fatalf("own stealth local lease refused: %v", err)
	}
	if err := e.s.verifyMobileSerialTaskOwner(ctx, "emulator-5554", "9999"); err == nil || !strings.Contains(err.Error(), "another task") {
		t.Fatalf("cross-task local serial error = %v, want refusal", err)
	}
	if err := e.s.verifyMobileSerialTaskOwner(ctx, "localhost:45002", "2533"); err == nil || !strings.Contains(err.Error(), "another task") {
		t.Fatalf("cross-task cloud serial error = %v, want refusal", err)
	}
	if err := e.s.verifyMobileSerialTaskOwner(ctx, "emulator-9999", "2533"); err == nil || !strings.Contains(err.Error(), "not leased") {
		t.Fatalf("unleased serial error = %v, want refusal", err)
	}
}
