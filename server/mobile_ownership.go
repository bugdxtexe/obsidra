package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// mobileLeaseOwnerMatchesTask mirrors the device agent's ownership rule:
// a lease owner belongs to a task when it equals the task id, or when it is
// the stealth-browse owner for that task ("stealth-<task>-<hex>").
func mobileLeaseOwnerMatchesTask(owner, taskID string) bool {
	owner = strings.TrimSpace(owner)
	taskID = strings.TrimSpace(taskID)
	if owner == "" || taskID == "" {
		return false
	}
	if owner == taskID {
		return true
	}
	return strings.HasPrefix(owner, "stealth-"+taskID+"-")
}

// mobileSerialOwnerFromHealth resolves the task owner of one adb serial from
// the device agent's authenticated /health payload. It reads the sanitized
// leases list first (local emulators and cloud tunnels), then cloud devices
// (serial or device id) whose leased_by field carries the owner.
func mobileSerialOwnerFromHealth(health map[string]any, serial string) (string, bool) {
	serial = strings.TrimSpace(serial)
	if serial == "" || health == nil {
		return "", false
	}
	if entries, ok := health["leases"].([]any); ok {
		for _, item := range entries {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if strings.TrimSpace(jsonStringField(m, "serial")) != serial {
				continue
			}
			if owner := strings.TrimSpace(jsonStringField(m, "task_id")); owner != "" {
				return owner, true
			}
		}
	}
	if entries, ok := health["cloud_devices"].([]any); ok {
		for _, item := range entries {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			devSerial := strings.TrimSpace(jsonStringField(m, "serial"))
			devID := strings.TrimSpace(jsonStringField(m, "id"))
			if devSerial != serial && devID != serial {
				continue
			}
			if owner := strings.TrimSpace(jsonStringField(m, "leased_by")); owner != "" {
				return owner, true
			}
		}
	}
	return "", false
}

func jsonStringField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	switch v := m[key].(type) {
	case string:
		return v
	case float64:
		// task ids are strings in the device-agent lease payload, but tolerate
		// a JSON number defensively.
		return fmt.Sprintf("%.0f", v)
	default:
		return ""
	}
}

// scopeMobileDoctorInventory filters the device-agent inventory for a task:
// other tasks' leased cloud devices and local serials are removed, unleased
// (idle) devices remain visible for provisioning, and cloud connected counts
// are recomputed over the kept slice.
func scopeMobileDoctorInventory(health map[string]any, taskID string, adbDevices []string, cloudDevices []any) ([]string, []any, int) {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return adbDevices, cloudDevices, 0
	}
	connected := 0
	if len(cloudDevices) > 0 {
		filtered := make([]any, 0, len(cloudDevices))
		for _, item := range cloudDevices {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			owner := strings.TrimSpace(jsonStringField(m, "leased_by"))
			if owner != "" && !mobileLeaseOwnerMatchesTask(owner, taskID) {
				continue
			}
			filtered = append(filtered, item)
			if c, _ := m["connected"].(bool); c {
				connected++
			}
		}
		cloudDevices = filtered
	}
	if leases, ok := health["leases"].([]any); ok {
		owners := map[string]string{}
		for _, item := range leases {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if serial := strings.TrimSpace(jsonStringField(m, "serial")); serial != "" {
				owners[serial] = strings.TrimSpace(jsonStringField(m, "task_id"))
			}
		}
		filtered := make([]string, 0, len(adbDevices))
		for _, serial := range adbDevices {
			if owner := owners[serial]; owner != "" && !mobileLeaseOwnerMatchesTask(owner, taskID) {
				continue
			}
			filtered = append(filtered, serial)
		}
		adbDevices = filtered
	}
	return adbDevices, cloudDevices, connected
}

// fetchMobileDeviceAgentHealth reads the authenticated device-agent health
// payload. Callers must keep it internal (it includes other tasks' lease
// ownership); never return the raw payload to an agent.
func (s *Server) fetchMobileDeviceAgentHealth(ctx context.Context) (map[string]any, error) {
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, fmt.Errorf("host device agent is not configured")
	}
	hctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(hctx, http.MethodGet, strings.TrimRight(base, "/")+"/health", nil)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 6 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("device agent HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var health map[string]any
	if err := json.Unmarshal(raw, &health); err != nil {
		return nil, fmt.Errorf("device agent returned unreadable inventory")
	}
	if _, ok := health["cloud_devices"]; !ok {
		if _, hasLeases := health["leases"]; !hasLeases {
			return nil, fmt.Errorf("device-agent rejected the auth token (unauthenticated minimal /health)")
		}
	}
	if v, ok := health["adb_server_socket"].(string); ok && strings.TrimSpace(v) != "" {
		s.rememberDeviceAgentADBSocket(v)
	}
	return health, nil
}

// verifyMobileSerialTaskOwner fails closed unless the device agent confirms the
// serial is currently leased to the calling task. A task-scoped mobile UI call
// must not observe or drive another task's device.
func (s *Server) verifyMobileSerialTaskOwner(ctx context.Context, serial, taskID string) error {
	serial = strings.TrimSpace(serial)
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil // unscoped platform/operator callers are handled by the caller
	}
	health, err := s.fetchMobileDeviceAgentHealth(ctx)
	if err != nil {
		return fmt.Errorf("device ownership could not be verified: %w", err)
	}
	owner, found := mobileSerialOwnerFromHealth(health, serial)
	if !found {
		return fmt.Errorf("serial %s is not leased to a task; refusing mobile UI access", serial)
	}
	if !mobileLeaseOwnerMatchesTask(owner, taskID) {
		return fmt.Errorf("serial %s is leased to another task; refusing mobile UI access for task %s", serial, taskID)
	}
	return nil
}

// mobileUISerialOwnerVerify is the ownership gate for mobile_ui_observe/action.
// Tests replace it to avoid needing a live device agent.
var mobileUISerialOwnerVerify = func(s *Server, ctx context.Context, serial, taskID string) error {
	return s.verifyMobileSerialTaskOwner(ctx, serial, taskID)
}
