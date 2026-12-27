package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/internal/mobilevpn"
	"obsidra/runctx"
)

// mobile_vpn drives the companion APK's per-app VpnService over an adb-reverse
// relay. It captures traffic from apps that ignore http_proxy (native/Cronet/
// Flutter) for ONE authorized package: the companion routes only that package's
// IP traffic through its userspace TCP stack and speaks BAIZ-TCP/BAIZ-EVENT to
// the host relay, which forwards HTTP/TLS to Obsidra's recorder proxy.
//
// Topology (cloud devices):
//
//	device 127.0.0.1:9090 -> adb reverse -> device-agent container relay :9090
//	  -> host bridge 172.17.0.1:9090 (docker publish) -> Obsidra VPN relay :9090
//	  -> recorder proxy 127.0.0.1:8788 (go-mitmproxy, records exchanges)
//
// Plain HTTP is always forwarded through the recorder. TLS is intercepted
// (MITM) only when the task's CA is installed in the device system store
// (bootstrap_mitm=true) and mode allows it; otherwise TLS is tunneled opaquely
// (apps keep working; plaintext is not recorded). QUIC/UDP other than DNS is
// blocked by the companion; IPv6 is intentionally dropped (reported as dropped
// events), so absence of traffic is not proof of absence of API calls.
const (
	mobileVPNToolName      = "mobile_vpn"
	mobileVPNPackageRe     = `[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+`
	defaultMobileVPNPort   = 9090
	defaultMobileVPNListen = "0.0.0.0:9090"
)

// mobileVPNSession is the public status surface for one capture session. The
// token/config are deliberately unexported and never returned by a tool.
type mobileVPNSession struct {
	SessionID   string `json:"session_id"`
	Serial      string `json:"serial"`
	Package     string `json:"package"`
	State       string `json:"state"` // starting | ready | awaiting_consent | failed | stopped
	Mode        string `json:"mode"`  // auto | mitm | opaque
	MITM        bool   `json:"mitm"`
	Network     bool   `json:"network"`
	DevicePort  int    `json:"device_port"`
	CAInstalled bool   `json:"ca_installed"`
	CAStore     string `json:"ca_store,omitempty"`
	ReverseRule string `json:"reverse_rule"`
	AppOp       string `json:"appop,omitempty"`
	Packets     int64  `json:"packets"`
	Dropped     int64  `json:"dropped"`
	EventCount  int64  `json:"event_count"`
	LastTLSOK   *bool  `json:"last_tls_ok,omitempty"`
	Error       string `json:"error,omitempty"`
	Note        string `json:"note,omitempty"`
	StartedAt   string `json:"started_at"`
	UpdatedAt   string `json:"updated_at"`
	StoppedAt   string `json:"stopped_at,omitempty"`
	TaskID      string `json:"task_id,omitempty"`

	token  string
	config string
}

type mobileVPNRuntime struct {
	mu       sync.Mutex
	relay    *mobilevpn.Relay
	sessions map[string]*mobileVPNSession
	tokens   map[string]string // token -> session ID
}

var (
	mobileVPNRuntimes  sync.Map // abs data dir -> *mobileVPNRuntime
	mobileVPNStartMu   sync.Mutex
	mobileVPNRuntimeMu sync.Mutex
)

func mobileVPNListenAddr() string {
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_MOBILE_VPN_LISTEN")); raw != "" {
		return raw
	}
	return defaultMobileVPNListen
}

func mobileVPNDevicePort() int {
	raw := strings.TrimSpace(os.Getenv("OBSIDRA_MOBILE_VPN_DEVICE_PORT"))
	if raw == "" {
		return defaultMobileVPNPort
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1024 || n > 65535 {
		return defaultMobileVPNPort
	}
	return n
}

func mobileVPNReadyTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("OBSIDRA_MOBILE_VPN_READY_TIMEOUT_MS"))
	if n, err := strconv.Atoi(raw); err == nil && n >= 100 && n <= 60000 {
		return time.Duration(n) * time.Millisecond
	}
	return 11 * time.Second
}

func mobileVPNStopTimeout() time.Duration {
	raw := strings.TrimSpace(os.Getenv("OBSIDRA_MOBILE_VPN_STOP_TIMEOUT_MS"))
	if n, err := strconv.Atoi(raw); err == nil && n >= 100 && n <= 60000 {
		return time.Duration(n) * time.Millisecond
	}
	return 8 * time.Second
}

func (s *Server) mobileVPNDataDir() string {
	if s == nil || s.m == nil {
		return ""
	}
	dir := strings.TrimSpace(s.m.DataDir())
	if dir == "" {
		return ""
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	return abs
}

// mobileVPNRuntimeFor returns (starting lazily) the per-data-dir VPN relay and
// session registry. The relay binds a fixed port only when first used, so
// tests and instances that never call mobile_vpn do not consume :9090.
func (s *Server) mobileVPNRuntimeFor() (*mobileVPNRuntime, error) {
	dir := s.mobileVPNDataDir()
	if dir == "" {
		return nil, errors.New("Obsidra data directory is not configured")
	}
	mobileVPNRuntimeMu.Lock()
	defer mobileVPNRuntimeMu.Unlock()
	if rt, ok := mobileVPNRuntimes.Load(dir); ok {
		return rt.(*mobileVPNRuntime), nil
	}
	m := s.m
	rt := &mobileVPNRuntime{sessions: map[string]*mobileVPNSession{}, tokens: map[string]string{}}
	var logf func(string, ...any)
	if os.Getenv("OBSIDRA_MOBILE_VPN_DEBUG") == "1" {
		logf = log.Printf
	}
	rt.relay = mobilevpn.NewRelay(mobilevpn.Config{
		ListenAddr: mobileVPNListenAddr(),
		Logf:       logf,
		ProxyURL: func() string {
			if m == nil || m.traffic == nil || !m.TrafficEnabled() {
				return ""
			}
			return m.ProxyAddr()
		},
		OnEvent: rt.onEvent,
	})
	if err := rt.relay.Start(); err != nil {
		return nil, fmt.Errorf("start mobile VPN relay on %s: %w", mobileVPNListenAddr(), err)
	}
	mobileVPNRuntimes.Store(dir, rt)
	log.Printf("[mobile-vpn] relay listening on %s (proxy via recorder)", rt.relay.Addr())
	return rt, nil
}

// closeMobileVPNRuntimeForDir stops a data dir's relay and revokes sessions.
func closeMobileVPNRuntimeForDir(dir string) {
	abs, err := filepath.Abs(dir)
	if err == nil {
		dir = abs
	}
	if v, ok := mobileVPNRuntimes.LoadAndDelete(dir); ok {
		rt := v.(*mobileVPNRuntime)
		_ = rt.relay.Close()
	}
}

func mobileVPNNow() string { return time.Now().UTC().Format(time.RFC3339Nano) }

func (rt *mobileVPNRuntime) onEvent(token string, ev map[string]any) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	sid := rt.tokens[token]
	sess := rt.sessions[sid]
	if sess == nil {
		return
	}
	// Events carry session/target; reject cross-session confusion.
	if v, ok := ev["session"].(string); ok && v != "" && v != sess.SessionID {
		return
	}
	if v, ok := ev["target"].(string); ok && v != "" && v != sess.Package {
		return
	}
	sess.EventCount++
	sess.UpdatedAt = mobileVPNNow()
	if n, ok := numToInt64(ev["packets"]); ok {
		sess.Packets = n
	}
	if n, ok := numToInt64(ev["dropped"]); ok {
		sess.Dropped = n
	}
	switch kind, _ := ev["kind"].(string); kind {
	case "status":
		if st, _ := ev["state"].(string); st != "" {
			if st == "failed" {
				sess.State = "failed"
				if sess.Error == "" {
					sess.Error = "companion reported capture failure"
				}
			} else if sess.State != "failed" || st == "stopped" {
				sess.State = st
				if st == "stopped" {
					sess.StoppedAt = sess.UpdatedAt
				}
			}
		}
	case "tls_check":
		okVal, _ := ev["success"].(bool)
		sess.LastTLSOK = &okVal
	case "packet":
		// Only counters are retained; raw packet body_base64 is never stored or logged.
	}
}

func numToInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

func (rt *mobileVPNRuntime) findLocked(serial, sessionID string) []*mobileVPNSession {
	var out []*mobileVPNSession
	for _, sess := range rt.sessions {
		if sessionID != "" && sess.SessionID != sessionID {
			continue
		}
		if serial != "" && sess.Serial != serial {
			continue
		}
		out = append(out, sess)
	}
	return out
}

func mobileVPNPublic(s *mobileVPNSession) map[string]any {
	if s == nil {
		return nil
	}
	b, _ := json.Marshal(s)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	return m
}

func (s *Server) mobileVPNRelayStatus() map[string]any {
	dir := s.mobileVPNDataDir()
	out := map[string]any{"running": false, "listen": mobileVPNListenAddr(), "device_port": mobileVPNDevicePort()}
	if v, ok := mobileVPNRuntimes.Load(dir); ok {
		rt := v.(*mobileVPNRuntime)
		rt.mu.Lock()
		count := len(rt.sessions)
		rt.mu.Unlock()
		out["running"] = rt.relay.Addr() != ""
		if rt.relay.Addr() != "" {
			out["bound"] = rt.relay.Addr()
		}
		out["sessions"] = count
	}
	return out
}

// formatMobileVPNStartMessage renders the agent-facing status of a started (or
// consent-pending) VPN session without exposing token/config material.
func formatMobileVPNStartMessage(st map[string]any) string {
	if st == nil {
		return "VPN capture: no session returned"
	}
	state, _ := st["state"].(string)
	sid, _ := st["session_id"].(string)
	mitm, _ := st["mitm"].(bool)
	ca, _ := st["ca_installed"].(bool)
	note, _ := st["note"].(string)
	tls := "opaque (TLS not decrypted)"
	if mitm {
		tls = "MITM through the recorder CA"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "VPN capture: state=%s session=%s TLS=%s ca_installed=%t.", state, sid, tls, ca)
	if state == "ready" {
		b.WriteString(" Per-app VPN is active for the target package; capture through the recorder now includes packets that bypass http_proxy.")
	} else if state == "awaiting_consent" {
		b.WriteString(" Approve the system VPN consent dialog on the device (mobile_ui_observe/action or device UI), then poll mobile_vpn action=status until state=ready.")
	} else {
		b.WriteString(" Poll mobile_vpn action=status; if a consent dialog is showing, approve it first.")
	}
	if note != "" {
		b.WriteString(" " + note)
	}
	b.WriteString(" Stop with mobile_vpn action=stop or mobile_shutdown_device.")
	return b.String()
}

// mobileVPNCAInstalled checks the system trust store for Obsidra's recorder CA
// hash (read-only). A missing CA means MITM TLS would break apps, so auto mode
// falls back to opaque TLS; plain HTTP remains recorded.
func (s *Server) mobileVPNCAInstalled(ctx context.Context, serial string) (installed bool, store string) {
	caPEM := s.trafficCAPEMPath()
	if caPEM == "" {
		return false, ""
	}
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		return false, ""
	}
	hctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(hctx, openssl, "x509", "-inform", "PEM", "-subject_hash_old", "-noout", "-in", caPEM).CombinedOutput()
	if err != nil {
		return false, ""
	}
	hash := strings.TrimSpace(strings.Split(string(out), "\n")[0])
	if hash == "" {
		return false, ""
	}
	certName := hash + ".0"
	for _, path := range []string{
		"/apex/com.android.conscrypt/cacerts/" + certName,
		"/system/etc/security/cacerts/" + certName,
	} {
		if _, terr := runADBOnSerial(ctx, serial, "shell", "test", "-f", path); terr == nil {
			return true, path
		}
	}
	return false, ""
}

type mobileVPNStartOptions struct {
	Mode    string
	Network *bool
	TaskID  string
}

func mobileVPNNormalizeMode(mode string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "auto":
		return "auto", nil
	case "mitm", "intercept":
		return "mitm", nil
	case "opaque", "tunnel":
		return "opaque", nil
	default:
		return "", fmt.Errorf("vpn mode must be auto, mitm or opaque (got %q)", mode)
	}
}

func mobileVPNRandomID(prefix string) (string, error) {
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(b), nil
}

// startMobileVPN provisions the companion VPN for one package and waits for
// the first ready heartbeat. It is idempotent for an existing live session of
// the same serial/package (returns its status instead of starting a second VPN).
func (s *Server) startMobileVPN(ctx context.Context, serial, pkg string, opts mobileVPNStartOptions) (map[string]any, error) {
	serial = strings.TrimSpace(serial)
	pkg = strings.TrimSpace(pkg)
	if !mobileADBSerialRe.MatchString(serial) {
		return nil, errors.New("serial is required and must be a valid adb serial")
	}
	if !regexp.MustCompile("^" + mobileVPNPackageRe + "$").MatchString(pkg) {
		return nil, errors.New("package is required and must be a valid Android package name")
	}
	mode, err := mobileVPNNormalizeMode(opts.Mode)
	if err != nil {
		return nil, err
	}
	network := true
	if opts.Network != nil {
		network = *opts.Network
	}
	if s == nil || s.m == nil {
		return nil, errors.New("mobile VPN is unavailable")
	}
	if s.m.traffic == nil || !s.m.TrafficEnabled() {
		return nil, errors.New("traffic capture is off: enable traffic capture before starting VPN capture (the relay forwards through the recorder)")
	}
	mobileVPNStartMu.Lock()
	defer mobileVPNStartMu.Unlock()
	rt, err := s.mobileVPNRuntimeFor()
	if err != nil {
		return nil, err
	}
	rt.mu.Lock()
	for _, existing := range rt.findLocked(serial, "") {
		if existing.Package == pkg && existing.State != "failed" && existing.State != "stopped" {
			st := mobileVPNPublic(existing)
			rt.mu.Unlock()
			return st, nil
		}
	}
	rt.mu.Unlock()

	artifact, err := s.EnsureMobileCompanion(ctx, serial)
	if err != nil {
		return nil, fmt.Errorf("companion install/verify failed: %w", err)
	}
	caInstalled, caStore := s.mobileVPNCAInstalled(ctx, serial)
	useMITM := false
	switch mode {
	case "mitm":
		useMITM = true
	case "opaque":
		useMITM = false
	default:
		useMITM = caInstalled
	}
	note := ""
	if mode == "mitm" && !caInstalled {
		note = "CA not detected in the device system store; HTTPS will fail for apps that do not trust it unless you install it (bootstrap_mitm=true) or unpin"
	}
	if pkg == "com.android.shell" {
		note = cmpNote(note, "com.android.shell shares its UID with adbd: on cloud devices this VPN may route the ADB/VSPhone control connection into the tunnel, dropping adb and the reverse rule. Target the real app package (or a native probe app), not the shell")
	}
	devicePort := mobileVPNDevicePort()
	token, err := mobilevpn.RandomToken()
	if err != nil {
		return nil, err
	}
	sid, err := mobileVPNRandomID("vpn_")
	if err != nil {
		return nil, err
	}
	cfgRaw, _ := json.Marshal(map[string]any{
		"target": pkg, "token": token, "session": sid, "port": devicePort, "network": network,
	})
	cfgEncoded := base64.RawURLEncoding.EncodeToString(cfgRaw)
	sess := &mobileVPNSession{
		SessionID: sid, Serial: serial, Package: pkg, State: "starting", Mode: mode,
		MITM: useMITM, Network: network, DevicePort: devicePort,
		CAInstalled: caInstalled, CAStore: caStore,
		ReverseRule: fmt.Sprintf("tcp:%d -> tcp:%d", devicePort, devicePort),
		StartedAt:   mobileVPNNow(), UpdatedAt: mobileVPNNow(), TaskID: strings.TrimSpace(opts.TaskID),
		token: token, config: cfgEncoded,
	}
	if err := rt.relay.Register(mobilevpn.Session{Token: token, Session: sid, Target: pkg, MITM: useMITM}); err != nil {
		return nil, err
	}
	rt.mu.Lock()
	rt.sessions[sid] = sess
	rt.tokens[token] = sid
	rt.mu.Unlock()
	cleanupReservation := func() {
		rt.relay.Unregister(token)
		rt.mu.Lock()
		delete(rt.sessions, sid)
		delete(rt.tokens, token)
		rt.mu.Unlock()
	}

	// Reverse the device port to the relay target (device-agent relay inside
	// the adb-server container, then host bridge -> this container).
	if out, rerr := runADBOnSerial(ctx, serial, "reverse", "--no-rebind",
		fmt.Sprintf("tcp:%d", devicePort), fmt.Sprintf("tcp:%d", devicePort)); rerr != nil {
		cleanupReservation()
		return nil, fmt.Errorf("adb reverse tcp:%d failed: %s: %w", devicePort, out, rerr)
	}
	// On emulator images/rooted devices AppOps can pre-grant VPN consent; it is
	// best-effort and never fatal — ConfigActivity shows the system dialog when
	// consent is still required.
	appOpOut, appOpErr := runADBOnSerial(ctx, serial, "shell", "cmd", "appops", "set", "--user", "0", "com.baiz.capture", "ACTIVATE_VPN", "allow")
	if appOpErr == nil {
		sess.AppOp = "allow"
	} else {
		sess.AppOp = "requested"
		if len(appOpOut) > 200 {
			appOpOut = appOpOut[:200]
		}
	}
	startOut, startErr := runADBOnSerial(ctx, serial, "shell", "am", "start", "-n", "com.baiz.capture/.ConfigActivity", "--es", "config", cfgEncoded)
	if startErr != nil || strings.Contains(startOut, "Error:") || strings.Contains(startOut, "Exception") {
		_, _ = runADBOnSerial(ctx, serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", devicePort))
		cleanupReservation()
		detail := strings.TrimSpace(startOut)
		if len(detail) > 300 {
			detail = detail[:300]
		}
		return nil, fmt.Errorf("starting companion ConfigActivity failed: %s: %w", detail, startErr)
	}
	// Wait for the first ready/failed status event (heartbeat every 3s; VPN
	// consent dialog blocks start until the operator/agent taps approve).
	deadline := time.Now().Add(mobileVPNReadyTimeout())
	for time.Now().Before(deadline) {
		rt.mu.Lock()
		cur := rt.sessions[sid]
		state, errMsg := "", ""
		if cur != nil {
			state, errMsg = cur.State, cur.Error
		}
		rt.mu.Unlock()
		if state == "ready" {
			break
		}
		if state == "failed" {
			_, _ = runADBOnSerial(ctx, serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", devicePort))
			cleanupReservation()
			return nil, fmt.Errorf("companion VPN failed: %s", errMsg)
		}
		if ctx.Err() != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	rt.mu.Lock()
	cur := rt.sessions[sid]
	state := ""
	if cur != nil {
		state = cur.State
		if state != "ready" {
			// A VPN consent dialog (com.android.vpndialogs) is a normal first-run
			// state on real devices; the agent/user approves it and status polls
			// until ready. Anything else is left as starting with a clear note.
			if s.mobileVPNConsentDialogActive(ctx, serial) {
				cur.State = "awaiting_consent"
				cur.Note = "System VPN consent dialog is showing; approve it (tap Allow/OK via mobile_ui_observe/action or the device UI), then call mobile_vpn action=status (or start again) until state=ready."
			} else if state == "starting" {
				cur.Note = "No ready heartbeat yet; check the device screen for the VPN consent dialog or call mobile_vpn action=status. Plain HTTP works once ready; HTTPS requires the system CA (bootstrap_mitm=true)."
			}
			state = cur.State
		}
	}
	if cur == nil {
		rt.mu.Unlock()
		return nil, errors.New("mobile VPN session disappeared during start")
	}
	st := mobileVPNPublic(cur)
	rt.mu.Unlock()
	if state == "ready" {
		st["companion"] = artifact.Package
		st["note"] = cmpNote(note, "Per-app VPN capture active for "+pkg+" via BAIZ-TCP relay; plain HTTP is recorded through the recorder. TLS: "+
			map[bool]string{true: "MITM through the recorder CA", false: "opaque tunnel (not decrypted)"}[useMITM]+
			". QUIC/UDP (non-DNS) and IPv6 are blocked by the companion; absence of a captured exchange is not proof of no API call. Stop with mobile_vpn action=stop or mobile_shutdown_device.")
		return st, nil
	}
	st["companion"] = artifact.Package
	if note != "" {
		st["note"] = note
	}
	return st, nil
}

func cmpNote(warn, note string) string {
	if strings.TrimSpace(warn) == "" {
		return note
	}
	return warn + ". " + note
}

func (s *Server) mobileVPNConsentDialogActive(ctx context.Context, serial string) bool {
	out, err := runADBOnSerial(ctx, serial, "shell", "dumpsys", "window", "windows")
	if err != nil {
		return false
	}
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "mCurrentFocus") || strings.Contains(line, "mFocusedApp") {
			lower := strings.ToLower(line)
			if strings.Contains(lower, "vpndialog") || strings.Contains(lower, "com.android.vpndialogs") {
				return true
			}
		}
	}
	return false
}

// mobileVPNStatus returns relay status and matching sessions (or all when
// serial/sessionID are empty).
func (s *Server) mobileVPNStatus(serial, sessionID string) map[string]any {
	out := map[string]any{"relay": s.mobileVPNRelayStatus(), "sessions": []any{}}
	dir := s.mobileVPNDataDir()
	v, ok := mobileVPNRuntimes.Load(dir)
	if !ok {
		return out
	}
	rt := v.(*mobileVPNRuntime)
	rt.mu.Lock()
	for _, sess := range rt.findLocked(strings.TrimSpace(serial), strings.TrimSpace(sessionID)) {
		out["sessions"] = append(out["sessions"].([]any), mobileVPNPublic(sess))
	}
	rt.mu.Unlock()
	return out
}

// stopMobileVPN stops matching sessions (all for a serial when sessionID is
// empty), waits briefly for the companion's stopped status, removes the adb
// reverse rule and revokes the relay token.
func (s *Server) stopMobileVPN(ctx context.Context, serial, sessionID string) (map[string]any, error) {
	serial = strings.TrimSpace(serial)
	sessionID = strings.TrimSpace(sessionID)
	if serial == "" && sessionID == "" {
		return nil, errors.New("serial or session_id is required to stop VPN capture")
	}
	v, ok := mobileVPNRuntimes.Load(s.mobileVPNDataDir())
	if !ok {
		return map[string]any{"stopped": []any{}, "relay": s.mobileVPNRelayStatus()}, nil
	}
	rt := v.(*mobileVPNRuntime)
	rt.mu.Lock()
	targets := rt.findLocked(serial, sessionID)
	rt.mu.Unlock()
	stopped := make([]any, 0, len(targets))
	var firstErr error
	for _, sess := range targets {
		// Stop through the companion's token-checked ConfigActivity; it only
		// stops when Relay.config.token matches this session.
		_, stopErr := runADBOnSerial(ctx, sess.Serial, "shell", "am", "start", "-n", "com.baiz.capture/.ConfigActivity", "--es", "action", "stop", "--es", "config", sess.config)
		if stopErr != nil && firstErr == nil {
			firstErr = fmt.Errorf("stop companion session %s: %w", sess.SessionID, stopErr)
		}
		deadline := time.Now().Add(mobileVPNStopTimeout())
		for time.Now().Before(deadline) {
			rt.mu.Lock()
			cur := rt.sessions[sess.SessionID]
			state := ""
			if cur != nil {
				state = cur.State
			}
			rt.mu.Unlock()
			if state == "stopped" || state == "failed" {
				break
			}
			if ctx.Err() != nil {
				break
			}
			time.Sleep(200 * time.Millisecond)
		}
		_, _ = runADBOnSerial(ctx, sess.Serial, "reverse", "--remove", fmt.Sprintf("tcp:%d", sess.DevicePort))
		rt.relay.Unregister(sess.token)
		rt.mu.Lock()
		delete(rt.tokens, sess.token)
		delete(rt.sessions, sess.SessionID)
		rt.mu.Unlock()
		sess.State = "stopped"
		sess.StoppedAt = mobileVPNNow()
		stopped = append(stopped, mobileVPNPublic(sess))
	}
	return map[string]any{"stopped": stopped, "relay": s.mobileVPNRelayStatus()}, firstErr
}

// stopMobileVPNForSerial is the shutdown-device hook: best-effort stop all VPN
// sessions owned by a serial so a released pad does not keep a VPN up.
func (s *Server) stopMobileVPNForSerial(ctx context.Context, serial string) {
	if s == nil || strings.TrimSpace(serial) == "" {
		return
	}
	if _, ok := mobileVPNRuntimes.Load(s.mobileVPNDataDir()); !ok {
		return
	}
	if _, err := s.stopMobileVPN(ctx, serial, ""); err != nil {
		log.Printf("[mobile-vpn] stop for %s: %v", serial, err)
	}
}

// toolMobileVPN exposes start/stop/status for per-app VPN capture.
func (s *Server) toolMobileVPN() actool.CoreTool {
	return wrTool(mobileVPNToolName,
		"Per-app VPN capture through the embedded device companion for apps that ignore http_proxy (native, Cronet, Flutter, SDK HTTP stacks). Start targets ONE authorized Android package: the companion VpnService routes only that package's traffic and streams it over an adb-reverse relay to Obsidra's recorder (plain HTTP always recorded; TLS intercepted only when the system CA is installed and MITM is active, otherwise opaque). Call mobile_ensure_device(bootstrap_mitm=true) first for HTTPS; if state=awaiting_consent, approve the system VPN dialog (mobile_ui_observe/action or device UI) and poll action=status until ready. The companion blocks QUIC/non-DNS UDP and IPv6 (reported as dropped events); an empty traffic list is not proof of no API calls. Do NOT target com.android.shell on cloud devices: adbd shares shell's UID, so this VPN can route the ADB/VSPhone control connection into the tunnel and drop adb + the reverse rule (use the app's package or a native probe). Chrome/WebView pages may perform network I/O under other UIDs (WebView provider, isolated/network-service processes) and bypass per-app VPN; verify capture in traffic instead of assuming. Stop with action=stop or mobile_shutdown_device. mode: auto|mitm|opaque; network=false blocks DNS (rarely useful).",
		objSchema(map[string]any{
			"action":     map[string]any{"type": "string", "enum": []string{"start", "stop", "status"}, "description": "start/stop/status"},
			"serial":     strParam("adb serial returned by mobile_ensure_device"),
			"package":    strParam("authorized Android package to capture (required for action=start)"),
			"mode":       strParam("optional TLS mode: auto (default; MITM if system CA is installed, else opaque), mitm, or opaque"),
			"network":    boolParam("optional DNS passthrough (default true): allows UDP/53 to the active network DNS resolver; false blocks all UDP/DNS"),
			"session_id": strParam("optional session_id for stop/status (omit to stop all sessions on the serial)"),
			"task_id":    strParam("optional current task id (auto-filled from task context)"),
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action    string `json:"action"`
				Serial    string `json:"serial"`
				Package   string `json:"package"`
				Mode      string `json:"mode"`
				Network   *bool  `json:"network"`
				SessionID string `json:"session_id"`
				TaskID    string `json:"task_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input"), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action == "" {
				return actool.Errorf("action is required"), nil
			}
			serial := strings.TrimSpace(a.Serial)
			switch action {
			case "start":
				if serial == "" {
					return actool.Errorf("serial is required for start"), nil
				}
				if strings.TrimSpace(a.Package) == "" {
					return actool.Errorf("package is required for start"), nil
				}
				taskID := strings.TrimSpace(a.TaskID)
				if taskID == "" {
					if tid := runctx.From(ctx).TaskID; tid > 0 {
						taskID = strconv.FormatInt(tid, 10)
					}
				}
				st, err := s.startMobileVPN(ctx, serial, a.Package, mobileVPNStartOptions{Mode: a.Mode, Network: a.Network, TaskID: taskID})
				if err != nil {
					return actool.Errorf("mobile_vpn start failed: " + err.Error()), nil
				}
				return jsonResult(st)
			case "stop":
				out, err := s.stopMobileVPN(ctx, serial, a.SessionID)
				if err != nil {
					return actool.Errorf("mobile_vpn stop failed: " + err.Error()), nil
				}
				return jsonResult(out)
			case "status":
				st := s.mobileVPNStatus(serial, a.SessionID)
				if tid := runctx.From(ctx).TaskID; tid > 0 {
					want := strconv.FormatInt(tid, 10)
					if list, ok := st["sessions"].([]any); ok {
						filtered := make([]any, 0, len(list))
						for _, item := range list {
							m, _ := item.(map[string]any)
							owner, _ := m["task_id"].(string)
							if owner == "" || owner == want {
								filtered = append(filtered, item)
							}
						}
						st["sessions"] = filtered
					}
				}
				return jsonResult(st)
			default:
				return actool.Errorf(fmt.Sprintf("unknown action %q (use start|stop|status)", a.Action)), nil
			}
		})
}
