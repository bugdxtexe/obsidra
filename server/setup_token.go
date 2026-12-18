package server

import (
	"crypto/rand"
	"crypto/subtle"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// First-run setup guard. /api/auth/init is unauthenticated by design (there is no
// password yet), so an instance exposed before setup would let anyone claim the
// admin account. A token minted at startup is required from any non-direct-local
// caller; a local operator talking to the loopback address directly skips it.
// The web setup page sends the optional setup token when the operator pastes
// one (proxy/Docker) and relies on the direct-loopback path otherwise.

const setupTokenHeader = "X-Obsidra-Setup-Token"

// setupTokenOut is where the setup token is printed: the stderr of the process.
// It is a variable so tests can capture it. It must never go through the
// standard logger: the log sink tees every line into the /api/logs ring,
// persists it to server_logs, and streams it to sessions — a token in that
// sink is a token anyone with a session (or the DB) can read back.
var setupTokenOut io.Writer = os.Stderr

// initSetupToken mints the setup token while the admin password is unset and
// prints it on the server console (stderr) only. A token-free line goes
// through the logger so the operator (and /api/logs) can see where to look
// without the sink ever holding the token itself.
func (s *Server) initSetupToken() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	existing, ok, err := s.m.pg.GetSetting(authPassKey)
	if err != nil || (ok && existing != "") {
		return
	}
	token := randomSetupToken(24)
	if token == "" {
		log.Printf("[auth] failed to generate a setup token; first-run setup from a non-loopback caller stays closed until restart")
		return
	}
	s.setupToken = token
	fmt.Fprintln(setupTokenOut, time.Now().Format("2006/01/02 15:04:05"),
		"[auth] admin password is not set; setup token (send as the "+setupTokenHeader+" header):", token)
	log.Printf("[auth] admin password is not set; the setup token was printed on the server console (stderr) only — it is not kept in this log")
}

// randomSetupToken draws n characters of keyChars from crypto/rand with
// rejection sampling: bytes at or above the largest multiple of
// len(keyChars) that fits in a byte are discarded, so no character is
// favoured (a plain b%len(keyChars) overrepresents the first 256%62 symbols).
func randomSetupToken(n int) string {
	const limit = 256 - 256%len(keyChars)
	out := make([]byte, 0, n)
	one := make([]byte, 1)
	for len(out) < n {
		if _, err := rand.Read(one); err != nil {
			return ""
		}
		if int(one[0]) >= limit {
			continue
		}
		out = append(out, keyChars[int(one[0])%len(keyChars)])
	}
	return string(out)
}

// setupAuthorized reports whether this request may set the first password.
// A direct local operator skips the token; everyone else must present the
// token printed on the server console.
//
// The loopback bypass requires BOTH a loopback TCP peer AND a loopback Host
// header. The peer check alone is not enough: behind a same-host reverse
// proxy every remote request arrives from 127.0.0.1, so peer-only trust
// would let the first internet caller claim the instance. A proxied request
// carries the public Host and falls through to the token check, while a
// genuinely local request (curl/browser against 127.0.0.1/localhost) passes
// both. Residual risk, documented rather than hidden: Host is
// client-controlled, so this still trusts a same-host proxy that forwards an
// attacker-supplied loopback Host. Such a proxy would also be routing on
// that Host, and the peer check means a direct remote caller gains nothing
// by spoofing it — but operators fronting the server with a catch-all local
// proxy should treat the bypass as unavailable there (the proxy's public
// Host keeps it closed) or firewall the loopback port.
func setupAuthorized(r *http.Request, token string) bool {
	if isLoopbackIP(peerIP(r)) && hostIsLoopback(r.Host) {
		return true
	}
	got := strings.TrimSpace(r.Header.Get(setupTokenHeader))
	if token == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

// isLoopbackIP reports whether host is a loopback IP literal (127.0.0.0/8 or
// ::1). Hostnames are not resolved: "localhost" as a peer never occurs —
// RemoteAddr is always numeric.
func isLoopbackIP(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// hostIsLoopback reports whether a Host header value names this machine:
// "localhost" (optionally a subdomain of it) or a loopback IP literal, with
// or without a port. X-Forwarded-Host is deliberately not consulted — it is
// supplied by the very proxy this check distrusts.
func hostIsLoopback(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSpace(host)
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
		return true
	}
	return isLoopbackIP(host)
}
