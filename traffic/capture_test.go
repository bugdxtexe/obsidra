package traffic

import (
	"encoding/base64"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"obsidra/sandbox"
)

// fakeConn is a net.Conn whose RemoteAddr is a chosen peer, for sink flows.
type fakeConn struct{ remote net.Addr }

func (c *fakeConn) Read([]byte) (int, error)         { return 0, nil }
func (c *fakeConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *fakeConn) Close() error                     { return nil }
func (c *fakeConn) LocalAddr() net.Addr              { return c.remote }
func (c *fakeConn) RemoteAddr() net.Addr             { return c.remote }
func (c *fakeConn) SetDeadline(time.Time) error      { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error  { return nil }
func (c *fakeConn) SetWriteDeadline(time.Time) error { return nil }

func captureAuth(password string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(sandbox.CaptureMarkerUser+":"+password))
}

func TestCaptureDirectLegValidation(t *testing.T) {
	tr := &Traffic{captureToken: "sekrit", captureEnabled: true}
	peer := "172.18.0.5:54321"
	leg := tr.captureDirectLeg(captureAuth("3129:sekrit:42"), peer)
	if leg == nil || leg.String() != "http://172.18.0.5:3129" {
		t.Fatalf("valid marker leg = %v", leg)
	}
	leg = tr.captureDirectLeg(captureAuth("3129:sekrit"), peer) // no task attribution
	if leg == nil {
		t.Fatal("marker without task id refused")
	}
	for name, auth := range map[string]string{
		"wrong token":  captureAuth("3129:nope"),
		"bad port":     captureAuth("99999:sekrit"),
		"junk port":    captureAuth("x:sekrit"),
		"foreign user": "Basic " + base64.StdEncoding.EncodeToString([]byte("bob:3129:sekrit")),
		"not basic":    "Bearer xyz",
	} {
		if got := tr.captureDirectLeg(auth, peer); got != nil {
			t.Errorf("%s: leg = %v, want nil", name, got)
		}
	}
	if got := tr.captureDirectLeg(captureAuth("3129:sekrit"), "0.0.0.0:1234"); got != nil {
		t.Errorf("unspecified peer leg = %v, want nil", got)
	}
	empty := &Traffic{captureEnabled: true} // no token generated
	if got := empty.captureDirectLeg(captureAuth("3129:sekrit"), peer); got != nil {
		t.Errorf("empty-token marker leg = %v, want nil (fail closed)", got)
	}
}

// A valid marker decides the connection's route: upstream selection returns
// the direct leg for every later request of that connection (including one
// inside the tunnel, which carries no marker), and the marker header is
// stripped. A marker with a bad token refuses the connection's dials.
func TestCaptureRouteViaSinkAndUpstream(t *testing.T) {
	tr := &Traffic{captureToken: "sekrit", captureEnabled: true, hostRate: map[string]*hostRateState{}}
	s := &sink{t: tr}
	peer := &net.TCPAddr{IP: net.ParseIP("172.18.0.5"), Port: 54321}
	conn := &mproxy.ClientConn{Conn: &fakeConn{remote: peer}}
	conn.Id[0] = 9

	flow := func(auth string) *mproxy.Flow {
		u, _ := url.Parse("http://a.example/")
		h := http.Header{}
		if auth != "" {
			h.Set("Proxy-Authorization", auth)
		}
		return &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodConnect, URL: u, Header: h}, ConnContext: &mproxy.ConnContext{ClientConn: conn}}
	}

	f := flow(captureAuth("3129:sekrit:42"))
	s.Requestheaders(f)
	if got := f.Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("marker not stripped: %q", got)
	}
	// Later (inner-tunnel) request: no marker, same peer — route persists.
	inner := &http.Request{RemoteAddr: peer.String()}
	leg, err := tr.upstreamForRequest(inner)
	if err != nil || leg == nil || leg.String() != "http://172.18.0.5:3129" {
		t.Fatalf("inner request upstream = %v, %v; want direct leg", leg, err)
	}
	// Disconnect drops the route; the same peer address is then undecided.
	s.ClientDisconnected(conn)
	if _, decided, _ := tr.captureRouteForReq(inner); decided {
		t.Fatal("route kept after disconnect")
	}

	// Bad token: refused, never served through the normal upstream.
	conn2 := &mproxy.ClientConn{Conn: &fakeConn{remote: peer}}
	conn2.Id[0] = 10
	f2 := &mproxy.Flow{Request: flow(captureAuth("3129:wrong")).Request, ConnContext: &mproxy.ConnContext{ClientConn: conn2}}
	s.Requestheaders(f2)
	if _, err := tr.upstreamForRequest(inner); err == nil {
		t.Fatal("bad-token connection served; want refusal")
	}
}

// With capture disabled (sandbox off) markers are ignored entirely: no
// route is decided and upstream selection falls through unchanged.
func TestCaptureDisabledIgnoresMarker(t *testing.T) {
	tr := &Traffic{captureToken: "sekrit", captureEnabled: false, hostRate: map[string]*hostRateState{}}
	s := &sink{t: tr}
	peer := &net.TCPAddr{IP: net.ParseIP("172.18.0.5"), Port: 54321}
	conn := &mproxy.ClientConn{Conn: &fakeConn{remote: peer}}
	u, _ := url.Parse("http://a.example/")
	h := http.Header{"Proxy-Authorization": {captureAuth("3129:sekrit")}}
	f := &mproxy.Flow{Request: &mproxy.Request{Method: http.MethodConnect, URL: u, Header: h}, ConnContext: &mproxy.ConnContext{ClientConn: conn}}
	s.Requestheaders(f)
	if _, decided, _ := tr.captureRouteForReq(&http.Request{RemoteAddr: peer.String()}); decided {
		t.Fatal("route decided while capture disabled")
	}
	// Header still stripped (existing unconditional behaviour).
	if got := f.Request.Header.Get("Proxy-Authorization"); got != "" {
		t.Fatalf("auth header kept: %q", got)
	}
}
