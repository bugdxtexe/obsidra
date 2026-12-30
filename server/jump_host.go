package server

import (
	"fmt"
	"log"
	"net"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"obsidra/traffic"
)

// taskJump is a task's mandatory egress: a capture proxy whose upstream is the
// jump host and which shares the recording store and CA with the process-wide one.
type taskJump struct {
	addr             string
	ca               string
	tr               *traffic.Traffic
	socksLn          net.Listener
	ssh              *ssh.Client
	dedicatedCapture bool
}

type jumpSpec struct {
	proxyURL *url.URL
	sshUser  string
	sshHost  string
	sshPort  int
	sshPass  string
}

// parseJumpHost accepts http(s)/socks5(h) URLs, "ssh user@host:password" and
// ssh:// URLs; the sealed password wins over an inline one.
func parseJumpHost(raw, password string) (*jumpSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, fmt.Errorf("jump host is empty")
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "ssh://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("invalid ssh jump URL")
		}
		if u.User == nil || strings.TrimSpace(u.User.Username()) == "" {
			return nil, fmt.Errorf("ssh jump URL requires a username")
		}
		pass := password
		if pass == "" {
			pass, _ = u.User.Password()
		}
		port := 22
		if p := u.Port(); p != "" {
			port, _ = strconv.Atoi(p)
		}
		return &jumpSpec{sshUser: u.User.Username(), sshHost: u.Hostname(), sshPort: port, sshPass: pass}, nil
	}
	if strings.HasPrefix(lower, "ssh ") {
		rest := strings.TrimSpace(raw[4:])
		user, hostPart, ok := strings.Cut(rest, "@")
		if !ok || strings.TrimSpace(hostPart) == "" || strings.TrimSpace(user) == "" {
			return nil, fmt.Errorf(`ssh jump host must look like "ssh user@host:password"`)
		}
		pass := password
		host := hostPart
		if i := strings.LastIndex(hostPart, ":"); i > 0 && !strings.Contains(hostPart[i+1:], "@") {
			if pass == "" {
				pass = hostPart[i+1:]
			}
			host = hostPart[:i]
		}
		if strings.TrimSpace(pass) == "" {
			return nil, fmt.Errorf("ssh jump host needs a password")
		}
		return &jumpSpec{sshUser: strings.TrimSpace(user), sshHost: strings.TrimSpace(host), sshPort: 22, sshPass: pass}, nil
	}
	// A bare user@host is the form the task form naturally produces; accept it
	// when the password field supplies the credential, so operators do not have
	// to remember the "ssh " prefix.
	if !strings.Contains(raw, "://") {
		if user, hostPart, ok := strings.Cut(raw, "@"); ok && strings.TrimSpace(user) != "" && strings.TrimSpace(hostPart) != "" {
			pass := password
			host := hostPart
			if i := strings.LastIndex(hostPart, ":"); i > 0 {
				if pass == "" {
					pass = hostPart[i+1:]
				}
				host = hostPart[:i]
			}
			if strings.TrimSpace(pass) == "" {
				return nil, fmt.Errorf("ssh jump host needs a password")
			}
			return &jumpSpec{sshUser: strings.TrimSpace(user), sshHost: strings.TrimSpace(host), sshPort: 22, sshPass: pass}, nil
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("invalid jump host")
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
		return &jumpSpec{proxyURL: u}, nil
	default:
		return nil, fmt.Errorf("unsupported jump host scheme %q (use http, https, socks5 or ssh)", u.Scheme)
	}
}

func validateJumpHost(raw, password string) error {
	_, err := parseJumpHost(raw, password)
	return err
}

// StartTaskJump starts (or replaces) a task's jump-host capture proxy.
func (m *Manager) StartTaskJump(taskID int64, raw, password string) error {
	spec, err := parseJumpHost(raw, password)
	if err != nil {
		return err
	}
	m.StopTaskJump(taskID)

	var upstream *url.URL
	var sshClient *ssh.Client
	var socksLn net.Listener
	if spec.proxyURL != nil {
		upstream = spec.proxyURL
	} else {
		cfg := &ssh.ClientConfig{
			User:            spec.sshUser,
			Auth:            []ssh.AuthMethod{ssh.Password(spec.sshPass)},
			HostKeyCallback: ssh.InsecureIgnoreHostKey(),
			Timeout:         15 * time.Second,
		}
		client, err := ssh.Dial("tcp", net.JoinHostPort(spec.sshHost, strconv.Itoa(spec.sshPort)), cfg)
		if err != nil {
			return fmt.Errorf("ssh jump host: %w", err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			client.Close()
			return fmt.Errorf("ssh socks listener: %w", err)
		}
		go serveSOCKS5OverSSH(ln, client)
		sshClient, socksLn = client, ln
		upstream = &url.URL{Scheme: "socks5", Host: ln.Addr().String()}
	}

	probe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		if sshClient != nil {
			sshClient.Close()
		}
		if socksLn != nil {
			socksLn.Close()
		}
		return fmt.Errorf("jump proxy port: %w", err)
	}
	port := probe.Addr().(*net.TCPAddr).Port
	_ = probe.Close()
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))

	// Secondary instance over the main recording index: no integrity scan, no FTS
	// worker, no checkpoint loop; the owning instance indexes its pending rows.
	tr, err := traffic.OpenWithOptions(filepath.Join(m.dir, "traffic"), addr, traffic.OpenOptions{SecondaryInstance: true})
	if err != nil {
		if sshClient != nil {
			sshClient.Close()
		}
		if socksLn != nil {
			socksLn.Close()
		}
		return fmt.Errorf("jump capture proxy: %w", err)
	}
	// TR-13: associate this secondary with the task so it applies the task's
	// (and the main instance's) host policies from the shared registry —
	// jump proxies previously got none.
	tr.SetPolicyTaskID(taskID)
	if err := tr.SetUpstreamProxy(upstream.String()); err != nil {
		tr.Close()
		if sshClient != nil {
			sshClient.Close()
		}
		if socksLn != nil {
			socksLn.Close()
		}
		return fmt.Errorf("jump upstream: %w", err)
	}
	m.jumpMu.Lock()
	if m.jumps == nil {
		m.jumps = map[int64]*taskJump{}
	}
	m.jumps[taskID] = &taskJump{addr: addr, ca: tr.CACertPath(), tr: tr, socksLn: socksLn, ssh: sshClient}
	m.jumpMu.Unlock()
	go m.serveTaskProxy(taskID, tr, "jump")
	if err := waitTaskProxyReady(addr, 3*time.Second); err != nil {
		m.StopTaskJump(taskID)
		return fmt.Errorf("jump capture proxy did not start: %w", err)
	}
	log.Printf("[jump] task %d egress via %s (capture proxy %s)", taskID, upstream.Redacted(), addr)
	return nil
}

// serveTaskProxy runs a task-scoped capture proxy and removes its registry
// entry when the listener ends, so TaskProxy/EnsureTaskCaptureProxy resolve a
// fresh proxy instead of returning a dead address forever.
func (m *Manager) serveTaskProxy(taskID int64, tr *traffic.Traffic, kind string) {
	if err := tr.Start(); err != nil {
		log.Printf("[%s] task %d proxy stopped: %v", kind, taskID, err)
	}
	m.jumpMu.Lock()
	j := m.jumps[taskID]
	removed := (*taskJump)(nil)
	if j != nil && j.tr == tr {
		removed = j
		delete(m.jumps, taskID)
	}
	m.jumpMu.Unlock()
	if removed == nil {
		return
	}
	_ = removed.tr.Stop()
	_ = removed.tr.Close()
	if removed.socksLn != nil {
		_ = removed.socksLn.Close()
	}
	if removed.ssh != nil {
		_ = removed.ssh.Close()
	}
	log.Printf("[%s] task %d dead proxy cleaned up", kind, taskID)
}

// waitTaskProxyReady waits until the proxy listener accepts TCP connections.
// Task proxy startup is asynchronous (Traffic.Start blocks); callers must not
// hand the address to a browser/HTTP client before the listener is bound.
func waitTaskProxyReady(addr string, timeout time.Duration) error {
	dialAddr := addr
	if host, port, err := net.SplitHostPort(addr); err == nil && (host == "" || host == "0.0.0.0" || host == "::") {
		dialAddr = net.JoinHostPort("127.0.0.1", port)
	}
	deadline := time.Now().Add(timeout)
	var lastErr error
	for {
		conn, err := net.DialTimeout("tcp", dialAddr, 100*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			return nil
		}
		lastErr = err
		if time.Now().After(deadline) {
			return fmt.Errorf("listener %s not ready: %w", dialAddr, lastErr)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// StopTaskJump tears down a task's jump proxy (idempotent).
func (m *Manager) StopTaskJump(taskID int64) {
	m.jumpMu.Lock()
	j := m.jumps[taskID]
	delete(m.jumps, taskID)
	m.jumpMu.Unlock()
	// TR-13: drop this task's shared policy registrations with the proxy.
	traffic.ClearSharedHostPolicies(taskID)
	if j == nil {
		return
	}
	if j.tr != nil {
		_ = j.tr.Stop()
		_ = j.tr.Close()
	}
	if j.socksLn != nil {
		_ = j.socksLn.Close()
	}
	if j.ssh != nil {
		_ = j.ssh.Close()
	}
}

// TaskProxy returns the per-task capture proxy used for a jump-host task.
func (m *Manager) TaskProxy(taskID int64) (addr, ca string, ok bool) {
	m.jumpMu.Lock()
	defer m.jumpMu.Unlock()
	j := m.jumps[taskID]
	if j == nil {
		return "", "", false
	}
	return j.addr, j.ca, true
}

// CloseJumps stops every per-task jump proxy (called from Manager.Close).
func (m *Manager) CloseJumps() {
	m.jumpMu.Lock()
	ids := make([]int64, 0, len(m.jumps))
	for id := range m.jumps {
		ids = append(ids, id)
	}
	m.jumpMu.Unlock()
	for _, id := range ids {
		m.StopTaskJump(id)
	}
}

// ensureTaskJump starts the task's jump proxy lazily if it is configured and not
// running (covers process restarts and tasks resumed from the DB).
func (s *Server) ensureTaskJump(t *Task) {
	if t == nil {
		return
	}
	jumpHost, jumpPasswordEnc := t.jumpSnapshot()
	if strings.TrimSpace(jumpHost) == "" {
		return
	}
	if _, _, ok := s.m.TaskProxy(int64Of(t.ID)); ok {
		return
	}
	password := decryptJumpPassword(s.jumpKey, jumpPasswordEnc)
	if err := s.m.StartTaskJump(int64Of(t.ID), jumpHost, password); err != nil {
		log.Printf("[jump] task %s: %v", t.ID, err)
	}
}

func int64Of(id string) int64 {
	n, _ := strconv.ParseInt(id, 10, 64)
	return n
}
