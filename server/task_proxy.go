package server

import "strings"

// CaptureProxyURLForTask returns the instance recording-proxy URL with a signed
// task attribution credential. Callers must still prefer a task-specific jump
// host or egress-pool proxy when one is configured; this helper is the fallback
// for clients that would otherwise connect to the shared capture proxy raw and
// produce unowned traffic (task_id=0).
func (m *Manager) CaptureProxyURLForTask(taskID int64, paced bool) string {
	if m == nil {
		return ""
	}
	tr := m.Traffic()
	if tr == nil {
		return ""
	}
	raw := strings.TrimSpace(tr.ProxyAddr())
	if raw == "" {
		return ""
	}
	if taskID > 0 {
		return tr.TaskProxyURL(raw, taskID, paced)
	}
	return raw
}

func (s *Server) captureProxyURLForTask(taskID int64, paced bool) string {
	if s == nil || s.m == nil {
		return ""
	}
	return s.m.CaptureProxyURLForTask(taskID, paced)
}
