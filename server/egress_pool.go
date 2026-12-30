package server

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"obsidra/traffic"
)

// upstreamPool round-robins requests across a task's egress proxies (AWS/DO squid or
// 3proxy instances). Unlike egress_proxies' WebFetch-only role, this pool is the
// upstream of a task-scoped capture proxy, so Bash, the browser and WebFetch all
// rotate through it.
type upstreamPool struct {
	urls []*url.URL
	n    atomic.Uint64
}

func newUpstreamPool(proxies []string) (*upstreamPool, error) {
	pool := &upstreamPool{}
	for _, raw := range proxies {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := traffic.ValidateProxyURL(raw)
		if err != nil {
			// Never echo proxy credentials into logs: redact userinfo before reporting.
			return nil, fmt.Errorf("egress proxy %s: invalid proxy URL", redactProxy(raw))
		}
		pool.urls = append(pool.urls, u)
	}
	if len(pool.urls) == 0 {
		return nil, fmt.Errorf("egress proxy pool is empty")
	}
	return pool, nil
}

// pick returns the next upstream round-robin. It never returns nil: a pool with no
// usable upstream fails the request instead of falling back to a direct dial.
func (p *upstreamPool) pick(*http.Request) (*url.URL, error) {
	n := p.n.Add(1) - 1
	return p.urls[n%uint64(len(p.urls))], nil
}

// redactProxy strips credentials from a proxy URL for logging.
func redactProxy(raw string) string {
	if u, err := url.Parse(strings.TrimSpace(raw)); err == nil && u.Host != "" {
		if u.User != nil {
			u.User = url.User("<redacted>")
		}
		return u.Redacted()
	}
	return "<invalid proxy>"
}

// StartTaskEgressPool starts (or replaces) a task's rotating-egress capture proxy.
// Requests through it are recorded like any other task traffic.
func (m *Manager) StartTaskEgressPool(taskID int64, proxies []string) error {
	pool, err := newUpstreamPool(proxies)
	if err != nil {
		return err
	}
	m.StopTaskJump(taskID)

	// Bind all interfaces: worker tools reach it on loopback, while the browser
	// engine (a separate container) reaches it by the obsidra service name.
	probe, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		return fmt.Errorf("egress pool proxy port: %w", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	addr := net.JoinHostPort("0.0.0.0", strconv.Itoa(port))

	// Secondary instance over the main recording index (see jump_host.go).
	tr, err := traffic.OpenWithOptions(filepath.Join(m.dir, "traffic"), addr, traffic.OpenOptions{SecondaryInstance: true})
	if err != nil {
		return fmt.Errorf("egress pool capture proxy: %w", err)
	}
	// TR-13: pool proxies get the task's host policies like jump proxies.
	tr.SetPolicyTaskID(taskID)
	tr.SetUpstreamPicker(pool.pick)
	m.jumpMu.Lock()
	if m.jumps == nil {
		m.jumps = map[int64]*taskJump{}
	}
	// A pool proxy reuses the task-proxy slot (no SSH/socks), so TaskProxy and the
	// existing teardown path work unchanged.
	m.jumps[taskID] = &taskJump{addr: net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), ca: tr.CACertPath(), tr: tr}
	m.jumpMu.Unlock()
	go m.serveTaskProxy(taskID, tr, "egress")
	if err := waitTaskProxyReady(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second); err != nil {
		m.StopTaskJump(taskID)
		return fmt.Errorf("egress pool capture proxy did not start: %w", err)
	}
	log.Printf("[egress] task %d rotating egress over %d proxies (capture proxy %s, all interfaces)", taskID, len(pool.urls), addr)
	return nil
}

// taskProxyURLForBrowser maps a task proxy's loopback address to a URL the browser
// engine can actually reach. Container engines see the obsidra service, not the
// server's loopback; the configured browser proxy already names that host.
func taskProxyURLForBrowser(taskAddr, configuredBrowserProxy string, dockerized bool) *url.URL {
	_, port, err := net.SplitHostPort(taskAddr)
	if err != nil || port == "" {
		return nil
	}
	host := "127.0.0.1"
	if dockerized && strings.TrimSpace(configuredBrowserProxy) != "" {
		if u, err := url.Parse(configuredBrowserProxy); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(host, port)}
}

// ensureTaskEgressPool starts the task's pool when it has one and no jump host. A jump
// host is mandatory egress and wins over the pool when both are configured.
func (s *Server) ensureTaskEgressPool(t *Task) {
	jumpHost, _ := t.jumpSnapshot()
	if t == nil || strings.TrimSpace(jumpHost) != "" || len(t.EgressProxies) == 0 {
		return
	}
	if _, _, ok := s.m.TaskProxy(int64Of(t.ID)); ok {
		return
	}
	if err := s.m.StartTaskEgressPool(int64Of(t.ID), t.EgressProxies); err != nil {
		log.Printf("[egress] task %s pool: %v", t.ID, err)
	}
}
