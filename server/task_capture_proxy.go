package server

import (
	"fmt"
	"log"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"obsidra/traffic"
)

// EnsureTaskCaptureProxy starts a dedicated secondary capture proxy for a task
// when no jump host or rotating egress pool is already serving it. Browser
// engines cannot carry proxy URL userinfo reliably, so the dedicated proxy
// itself is the attribution credential: every connection it records is bound
// with SetPolicyTaskID(taskID), exactly like jump/pool proxies.
func (m *Manager) EnsureTaskCaptureProxy(taskID int64) error {
	if m == nil || taskID <= 0 {
		return fmt.Errorf("task capture proxy requires a manager and task")
	}
	if m.Traffic() == nil {
		return nil
	}
	if _, _, ok := m.TaskProxy(taskID); ok {
		return nil
	}
	if strings.TrimSpace(m.dir) == "" {
		return fmt.Errorf("task capture proxy requires a data directory")
	}
	probe, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return fmt.Errorf("task capture proxy port: %w", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	listenAddr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))
	tr, err := traffic.OpenWithOptions(filepath.Join(m.dir, "traffic"), listenAddr, traffic.OpenOptions{SecondaryInstance: true})
	if err != nil {
		return fmt.Errorf("task capture proxy: %w", err)
	}
	// A dedicated task proxy is a second capture instance, not a jump or
	// egress-pool proxy. It must still exit through the configured global
	// upstream: dialing direct from the host can fail (or leak the host IP)
	// when the target is only reachable through the global egress proxy.
	if err := tr.SetUpstreamProxy(m.GlobalProxy()); err != nil {
		_ = tr.Close()
		return fmt.Errorf("task capture proxy upstream: %w", err)
	}
	tr.SetPolicyTaskID(taskID)

	m.jumpMu.Lock()
	if m.jumps == nil {
		m.jumps = map[int64]*taskJump{}
	}
	if existing := m.jumps[taskID]; existing != nil {
		m.jumpMu.Unlock()
		_ = tr.Stop()
		_ = tr.Close()
		return nil
	}
	m.jumps[taskID] = &taskJump{
		addr:             net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		ca:               tr.CACertPath(),
		tr:               tr,
		dedicatedCapture: true,
	}
	m.jumpMu.Unlock()
	// Close the race with a concurrent SetGlobalProxy: if the setting changed
	// between the pre-start read and the registration above, apply the latest
	// value now; a later change will find this entry through
	// applyGlobalProxyToDedicatedTaskProxies.
	if err := tr.SetUpstreamProxy(m.GlobalProxy()); err != nil {
		log.Printf("[traffic] task %d capture proxy upstream refresh failed: %v", taskID, err)
	}
	go m.serveTaskProxy(taskID, tr, "traffic")
	if err := waitTaskProxyReady(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second); err != nil {
		m.StopTaskJump(taskID)
		return fmt.Errorf("task capture proxy did not start: %w", err)
	}
	return nil
}
