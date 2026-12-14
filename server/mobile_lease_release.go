package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

// releaseMobileLeasesForTask frees every cloud-device lease owned by a task. It runs when the
// task stops being active (pause / cancel / terminal), so a paid pad and its SSH tunnel are
// never wedged by a run that died. device_agent also expires leases on its own TTL as a backstop.
func (s *Server) releaseMobileLeasesForTask(taskID string) {
	if s == nil || s.m == nil || taskID == "" {
		return
	}
	base, _ := s.mobileDeviceAgentConfig()
	if base == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	code, out, err := s.forwardDeviceAgentJSON(ctx, http.MethodPost, "/cloud/lease/release",
		map[string]any{"task_id": taskID}, 60*time.Second)
	if err != nil {
		log.Printf("[mobile] releasing device leases for task #%s: %v", taskID, err)
		return
	}
	if code != http.StatusOK {
		// A non-200 release used to disappear silently (e.g. the 401 token mismatch
		// that left pads leased for the full 2h TTL). Always log the outcome.
		log.Printf("[mobile] releasing device leases for task #%s failed: HTTP %d: %v", taskID, code, out)
		return
	}
	if released, ok := out["released"].([]any); ok && len(released) > 0 {
		log.Printf("[mobile] task #%s released %d cloud device lease(s)", taskID, len(released))
	}
}

// mobileCloudReleaseLeases exposes the same operation to the UI/API.
func (s *Server) mobileCloudReleaseLeases(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	code, out, err := s.forwardDeviceAgentJSON(r.Context(), http.MethodPost, "/cloud/lease/release", body, 60*time.Second)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, code, out)
}
