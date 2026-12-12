package server

import (
	"context"
	"errors"
	"log"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/miekg/dns"

	"obsidra/db"
)

// The DNS half of the out-of-band collaborator.
//
// HTTP callbacks are the easy case: many blind SSRF/XXE/RCE payloads cannot reach an
// arbitrary HTTP host but almost always go through name resolution. A target that fetched
// `http://<token>.<domain>/` or resolved `\\<token>.<domain>\share` proves the same thing
// the HTTP callback would, and a DNS-only target proves it when HTTP egress is filtered.
//
// The resolver answers A 127.0.0.1 for a name carrying a live token and NXDOMAIN
// otherwise, so a payload that checks the result still proceeds. Every accepted query is
// recorded as an oob_hits row with proto=dns, which is what makes it evidence the finding
// can cite.

// oobDNSAddress is the address the resolver answers with for a live token. It must be an
// address the TARGET can follow if it goes on to fetch the resolved name; 127.0.0.1 is the
// safe default because it keeps the target talking to itself instead of being pointed at
// a third party by whoever forged the token.
const oobDNSAnswer = "127.0.0.1"

// oobDNSHitTimeout bounds the database write a single query can spend, so a slow database
// cannot make the resolver drop packets silently for everyone else.
const oobDNSHitTimeout = 5 * time.Second

// oobTokenFromQName extracts a token from a query name. The token may be the first label
// (`<token>.collab.example`) or embedded after a prefix (`probe.<token>.collab.example`):
// payload syntax decides the position, so every label is checked. It returns "" when no
// label is a well-formed token.
func oobTokenFromQName(qname string) string {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	for _, label := range strings.Split(name, ".") {
		label = strings.TrimPrefix(label, "_")
		if len(label) == 32 && isHex32(label) {
			return label
		}
	}
	return ""
}

// isHex32 reports whether s is 32 lowercase hex characters.
func isHex32(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return len(s) == 32
}

// oobDNSHandler answers one query and records the hit. It is a method on the server so the
// resolver and the HTTP callback share the same token semantics (unknown or expired tokens
// are indistinguishable, and a hit is filed under the token's own task).
func (s *Server) oobDNSHandler(w dns.ResponseWriter, req *dns.Msg) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = false
	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
		_ = w.WriteMsg(resp)
		return
	}
	q := req.Question[0]
	pg := s.programsDB()
	if pg == nil {
		resp.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(resp)
		return
	}
	token := oobTokenFromQName(q.Name)
	if token == "" {
		resp.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(resp)
		return
	}
	remote := ""
	if addr, ok := w.RemoteAddr().(*net.UDPAddr); ok && addr != nil {
		remote = addr.IP.String()
	} else if addr, ok := w.RemoteAddr().(*net.TCPAddr); ok && addr != nil {
		remote = addr.IP.String()
	}
	ctx, cancel := context.WithTimeout(context.Background(), oobDNSHitTimeout)
	defer cancel()
	if _, err := pg.RecordOOBHit(ctx, token, db.OOBHit{
		Proto:      "dns",
		Host:       strings.TrimSuffix(q.Name, "."),
		RemoteAddr: remote,
		// qtype names the record the target asked for, which is itself evidence of what
		// the payload tried to do.
		Body: "qtype=" + dns.TypeToString[q.Qtype],
	}); err != nil {
		if errors.Is(err, db.ErrOOBTokenUnknown) {
			resp.Rcode = dns.RcodeNameError
		} else {
			resp.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(resp)
		return
	}
	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = append(resp.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
			A:   net.ParseIP(oobDNSAnswer).To4(),
		})
	case dns.TypeAAAA:
		resp.Answer = append(resp.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 0},
			AAAA: net.ParseIP("::1"),
		})
	default:
		// The name exists; there is just no record of that type. NOERROR with no answer
		// keeps a payload going without inventing data.
		resp.Rcode = dns.RcodeSuccess
	}
	_ = w.WriteMsg(resp)
}

// oobDNS is a running resolver: one UDP and one TCP listener, because a target that falls
// back to TCP after a truncated reply must still be heard.
type oobDNS struct {
	udp *dns.Server
	tcp *dns.Server
}

// StartOOBDNS starts the DNS collaborator on addr (host:port). Both transports bind to the
// same port so a single reference in the operator's NS record reaches either. An empty addr
// is a no-op, so the DNS listener stays opt-in.
func (s *Server) StartOOBDNS(addr string) error {
	s.oobDNSMu.Lock()
	defer s.oobDNSMu.Unlock()
	return s.startOOBDNSLocked(addr)
}

func (s *Server) startOOBDNSLocked(addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return nil
	}
	if s.oobDNS != nil {
		return errors.New("the oob dns listener is already running")
	}
	handler := dns.HandlerFunc(s.oobDNSHandler)
	// UDP and TCP share the bound port. With an ephemeral port (:0) another
	// process can claim the TCP side between the two binds ("address already
	// in use"); rebind a fresh UDP port and retry a few times instead of
	// failing listener startup on that won race.
	var udpConn net.PacketConn
	var tcpLn net.Listener
	var bound string
	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		udpConn, lastErr = net.ListenPacket("udp", addr)
		if lastErr != nil {
			return lastErr
		}
		bound = udpConn.LocalAddr().String()
		tcpLn, lastErr = net.Listen("tcp", bound)
		if lastErr == nil {
			break
		}
		_ = udpConn.Close()
	}
	if tcpLn == nil {
		return lastErr
	}
	udpSrv := &dns.Server{PacketConn: udpConn, Handler: handler}
	tcpSrv := &dns.Server{Listener: tcpLn, Handler: handler}
	run := &oobDNS{udp: udpSrv, tcp: tcpSrv}
	s.oobDNS = run
	s.oobDNSAddr = bound
	go func() {
		if err := udpSrv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[oob] dns udp listener stopped: %v", err)
		}
	}()
	go func() {
		if err := tcpSrv.ActivateAndServe(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("[oob] dns tcp listener stopped: %v", err)
		}
	}()
	log.Printf("[oob] dns collaborator listening on %s (answers %s for live tokens, NXDOMAIN otherwise)",
		bound, oobDNSAnswer)
	return nil
}

// StopOOBDNS shuts both listeners down. Safe to call when nothing is running.
func (s *Server) StopOOBDNS() {
	s.oobDNSMu.Lock()
	defer s.oobDNSMu.Unlock()
	s.stopOOBDNSLocked()
}

func (s *Server) stopOOBDNSLocked() {
	run := s.oobDNS
	s.oobDNS = nil
	if run == nil {
		return
	}
	_ = run.udp.Shutdown()
	_ = run.tcp.Shutdown()
}

// OOBDNSStatus reports whether the resolver is running and on what address, for the
// settings page and the health surface.
func (s *Server) OOBDNSStatus() (bool, string) {
	s.oobDNSMu.Lock()
	defer s.oobDNSMu.Unlock()
	return s.oobDNS != nil, s.oobDNSAddr
}

// oobDNSZone is the queried suffix a DNS payload should use: the HOSTNAME of the configured
// public callback URL.
//
// The HTTP host hint keeps the port (a payload needs it there), but a DNS name never carries
// one: deriving the zone from oobHostHint turned http://127.0.0.1:8787 into the "zone"
// 127.0.0.1:8787, which no resolver would ever query. The URL is parsed instead of trimmed
// so a port, a path or a trailing slash cannot leak into the suffix.
func (s *Server) oobDNSZone() string {
	base := s.oobPublicURL()
	if base == "" {
		return ""
	}
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// dnsServerShutdownTimeout bounds how long Shutdown may wait for in-flight queries.
const dnsServerShutdownTimeout = 2 * time.Second

// waitOOBDNSStop is the graceful variant used at shutdown, where a hung resolver must not
// hold the process open.
func (s *Server) waitOOBDNSStop() {
	done := make(chan struct{})
	go func() {
		s.StopOOBDNS()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(dnsServerShutdownTimeout):
		log.Printf("[oob] dns collaborator did not stop within %s", dnsServerShutdownTimeout)
	}
}

// settingOOBDNSAddr is the persisted listen address. The flag/env value wins at boot so a
// container can be configured without touching the database, but a page edit persists here
// and takes effect on the next start too.
const settingOOBDNSAddr = "oob_dns_addr"

// oobDNSSettings is the JSON shape both the API and the settings page use.
type oobDNSSettings struct {
	Enabled bool `json:"enabled"`
	// Addr is the bound address when running, otherwise the configured one.
	Addr      string `json:"addr,omitempty"`
	PublicURL string `json:"public_url,omitempty"`
	// Zone is the suffix a DNS payload should use, derived from public_url.
	Zone string `json:"zone,omitempty"`
	// NameHint is a ready-to-use example name for the current deployment.
	NameHint string `json:"name_hint,omitempty"`
	// Ready means a DNS payload can work right now: listener up AND public name known.
	Ready bool `json:"ready"`
}

// oobDNSAddrSetting returns the persisted listen address, or "" when unset.
func (s *Server) oobDNSAddrSetting() string {
	pg := s.programsDB()
	if pg == nil {
		return ""
	}
	v, _, err := pg.GetSetting(settingOOBDNSAddr)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(v)
}

// StartConfiguredOOBDNS starts the resolver on the flag address, or on the persisted
// setting when the flag is empty. Called once at boot: a DNS collaborator configured in the
// UI must come back after a restart without anything else remembering it.
func (s *Server) StartConfiguredOOBDNS(flagAddr string) error {
	addr := strings.TrimSpace(flagAddr)
	if addr == "" {
		addr = s.oobDNSAddrSetting()
	}
	return s.StartOOBDNS(addr)
}

// oobDNSSettingsView builds the settings view.
func (s *Server) oobDNSSettingsView() oobDNSSettings {
	enabled, addr := s.OOBDNSStatus()
	zone := s.oobDNSZone()
	view := oobDNSSettings{Enabled: enabled, Addr: addr, PublicURL: s.oobPublicURL(), Zone: zone, Ready: s.oobDNSReady()}
	if !enabled {
		view.Addr = s.oobDNSAddrSetting()
	}
	if view.Zone != "" {
		view.NameHint = "<token>." + view.Zone
	}
	return view
}

// oobDNSReady reports whether a DNS payload can work right now: the resolver must be
// listening and the deployment must know its own public name. Used by the DNS guidance so
// a worker is not told to try DNS exfiltration when nothing would answer.
func (s *Server) oobDNSReady() bool {
	enabled, _ := s.OOBDNSStatus()
	return enabled && s.oobDNSZone() != ""
}

// applyOOBDNSSetting persists a new listen address and restarts the resolver to match it.
// The bind is attempted BEFORE the write: a port that is already taken must come back as an
// error the operator can act on, not as a setting that silently failed to start.
func (s *Server) applyOOBDNSSetting(addr string) (oobDNSSettings, error) {
	pg := s.programsDB()
	if pg == nil {
		return oobDNSSettings{}, errors.New("database unavailable")
	}
	addr = strings.TrimSpace(addr)
	prevSetting := s.oobDNSAddrSetting()

	s.oobDNSMu.Lock()
	wasRunning := s.oobDNS != nil
	prevBound := s.oobDNSAddr
	if wasRunning {
		s.stopOOBDNSLocked()
	}
	if addr != "" {
		if err := s.startOOBDNSLocked(addr); err != nil {
			// Put the old listener back rather than leaving the feature off because a typo
			// in the new address failed to bind. Restore the address it was ACTUALLY bound
			// to (it may have come from the boot flag, not the setting).
			restore := prevBound
			if restore == "" {
				restore = prevSetting
			}
			if wasRunning && restore != "" {
				_ = s.startOOBDNSLocked(restore)
			}
			s.oobDNSMu.Unlock()
			return oobDNSSettings{}, err
		}
	}
	s.oobDNSMu.Unlock()

	if err := pg.SetSetting(settingOOBDNSAddr, addr); err != nil {
		return oobDNSSettings{}, err
	}
	return s.oobDNSSettingsView(), nil
}
