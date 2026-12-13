package traffic

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"obsidra/sandbox"
)

// Sandbox capture chain (Part B wiring, mirroring ARTEX traffic/capture.go):
// a per-task sandbox egress proxy that allows a request under its policy
// hands it to this recording proxy instead of dialling the target, carrying
// the Proxy-Authorization marker
// "obsidra-capture:<directPort>:<token>[:<taskID>]" (sandbox.CaptureChain).
// This recording proxy has no destination check of its own: for a marked
// client connection it never dials a target itself, but sends every upstream
// connection back through the egress proxy's direct leg at the client's own
// address (peer IP + the port named in the marker), where the policy checks,
// pins and dials the target again. Every connection to a target is therefore
// still opened by the egress proxy under the task policy.
//
// The marker is trusted only with this process's capture token
// (CaptureToken, constant-time compared), and only the first marked request
// of a client connection decides its route. A marker without the token marks
// the connection refused: its upstream dials fail instead of being served
// unchained, so a header a model controls cannot point the proxy at a port
// of the panel. The marker header is stripped in Requestheaders exactly like
// the pace marker and is never forwarded or recorded.
//
// The whole mechanism is inert unless OBSIDRA_SANDBOX=docker (see Open):
// with the default off mode no marker is honoured and behaviour is
// byte-identical to before. The runner side only chains when
// OBSIDRA_CAPTURE_UPSTREAM is set (its own env), so an empty upstream also
// leaves this path untouched in practice.

// captureRoute is the decided upstream route of one client connection that
// presented a capture marker.
type captureRoute struct {
	// leg is the egress proxy direct leg every upstream connection of the
	// client connection goes through. nil with refuse=false never happens;
	// refuse=true fails the connection's upstream dials closed.
	leg    *url.URL
	refuse bool
	// connID is the mitmproxy client-connection id that decided the route;
	// disconnect cleanup only deletes the entry when it is still this
	// connection's (the peer address may already belong to a newer one).
	connID any
}

// CaptureToken is the secret a sandbox egress proxy presents in its capture
// marker. It is made when the recording proxy is opened and never stored.
func (t *Traffic) CaptureToken() string {
	if t == nil {
		return ""
	}
	return t.captureToken
}

func genCaptureToken() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// captureConnKey is the form of a client address shared by every view of one
// client connection: the sink sees the peer via Flow.ConnContext, the
// upstream chooser via Request.RemoteAddr (outer requests and requests
// inside the intercepted tunnel alike). IPv4-mapped IPv6 forms unify.
func captureConnKey(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
	}
	return addr
}

// basicCredentials decodes a "Basic" Proxy-Authorization value.
func basicCredentials(proxyAuthorization string) (user, pass string, ok bool) {
	scheme, enc, ok := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !ok || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	user, pass, _ = strings.Cut(string(dec), ":")
	return user, pass, true
}

// isCaptureMarker reports whether a Proxy-Authorization value claims to be
// the capture marker, valid or not.
func isCaptureMarker(proxyAuthorization string) bool {
	user, _, ok := basicCredentials(proxyAuthorization)
	return ok && user == sandbox.CaptureMarkerUser
}

// captureDirectLeg returns the direct-leg URL named by a capture marker from
// peer, or nil when the value is not the marker carrying this proxy's token.
// The password is "<direct port>:<token>[:<task id>]"; the task id is
// attribution only (recording here is host-keyed) and is ignored.
func (t *Traffic) captureDirectLeg(proxyAuthorization, peer string) *url.URL {
	user, pass, ok := basicCredentials(proxyAuthorization)
	if !ok || user != sandbox.CaptureMarkerUser {
		return nil
	}
	portStr, rest, _ := strings.Cut(pass, ":")
	token, _, _ := strings.Cut(rest, ":")
	if t.captureToken == "" || subtle.ConstantTimeCompare([]byte(token), []byte(t.captureToken)) != 1 {
		return nil
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	ap, err := netip.ParseAddrPort(peer)
	if err != nil || ap.Addr().IsUnspecified() {
		return nil
	}
	return &url.URL{Scheme: "http", Host: net.JoinHostPort(ap.Addr().Unmap().String(), strconv.Itoa(port))}
}

// captureRouteForReq returns the decided capture route for the client
// connection req arrived on. decided=false leaves the choice to the normal
// upstream selection. A refused marker decides with an error, so the
// connection's upstream dials fail closed instead of being served unchained.
func (t *Traffic) captureRouteForReq(req *http.Request) (leg *url.URL, decided bool, err error) {
	if !t.captureEnabled || req == nil || req.RemoteAddr == "" {
		return nil, false, nil
	}
	v, ok := t.captureRoutes.Load(captureConnKey(req.RemoteAddr))
	if !ok {
		return nil, false, nil
	}
	route := v.(*captureRoute)
	if route.refuse {
		return nil, true, errors.New("capture marker refused from " + req.RemoteAddr)
	}
	return route.leg, true, nil
}

// rememberCaptureRoute decides the route of a client connection from its
// first capture-marked request. The first decision wins: later requests of
// the connection — including inside its intercepted tunnel, which never
// carry the marker — keep the route, so a connection's route cannot be
// changed once it is open.
func (s *sink) rememberCaptureRoute(conn any, peer, auth string) {
	if conn == nil || peer == "" {
		return
	}
	route := &captureRoute{refuse: true, connID: conn}
	if leg := s.t.captureDirectLeg(auth, peer); leg != nil {
		route.leg = leg
		route.refuse = false
	}
	s.t.captureRoutes.LoadOrStore(captureConnKey(peer), route)
}

// forgetCaptureRoute drops the capture route of a closing client connection
// (only its own entry; the address may already belong to a newer connection).
// Called from the sink's ClientDisconnected hook (pace.go).
func (s *sink) forgetCaptureRoute(c *mproxy.ClientConn) {
	if c == nil || c.Conn == nil {
		return
	}
	key := captureConnKey(c.Conn.RemoteAddr().String())
	if v, ok := s.t.captureRoutes.Load(key); ok {
		if route := v.(*captureRoute); route.connID == any(c.Id) {
			s.t.captureRoutes.CompareAndDelete(key, v)
		}
	}
}
