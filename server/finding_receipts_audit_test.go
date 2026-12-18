package server

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"obsidra/netguard"
)

// startRebindResolver replaces net.DefaultResolver for one test so the named
// host resolves to firstIP on its first A query and to secondIP afterwards.
// This models exactly the check-time/dial-time DNS-rebinding gap: CheckURL sees
// a public address, the subsequent fetch resolves to loopback.
func startRebindResolver(t *testing.T, host, firstIP, secondIP string) {
	t.Helper()
	var aQueries atomic.Int32
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("start rebinding DNS listener: %v", err)
	}
	fqdn := dns.Fqdn(host)
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		for _, q := range r.Question {
			if q.Qtype == dns.TypeA && strings.EqualFold(q.Name, fqdn) {
				ip := firstIP
				if aQueries.Add(1) > 1 {
					ip = secondIP
				}
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 0},
					A:   net.ParseIP(ip).To4(),
				})
			}
		}
		_ = w.WriteMsg(msg)
	})
	dnsSrv := &dns.Server{PacketConn: pc, Handler: handler}
	go func() { _ = dnsSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = dnsSrv.Shutdown() })

	old := net.DefaultResolver
	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "udp", pc.LocalAddr().String())
		},
	}
	t.Cleanup(func() { net.DefaultResolver = old })
}

// EV-10: an artifact fetch must validate the resolved address again at dial
// time. A host that resolves public during netguard.CheckURL and loopback at
// dial time must be refused before any request reaches the loopback server.
func TestAuditArtifactReceiptFetchRejectsDNSRebindingAtDialTime(t *testing.T) {
	const marker = "I want to believe"
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte(marker + "\n"))
	}))
	t.Cleanup(srv.Close)
	_, port, err := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	if err != nil {
		t.Fatalf("test server address: %v", err)
	}

	const rebindHost = "rebind-artifact.audit.test"
	startRebindResolver(t, rebindHost, "198.51.100.7", "127.0.0.1")
	target := "http://" + rebindHost + ":" + port + "/app.apk"
	if err := netguard.CheckURL(target); err != nil {
		t.Fatalf("check-time resolution should see only the public address: %v", err)
	}

	// Same client shape the production receipt path builds today: a timeout
	// only, so the default transport (and its unchecked dial) is used.
	client := &http.Client{Timeout: 5 * time.Second}
	receipt, ferr := executeArtifactReceipt(context.Background(), client, target,
		`test "$(head -n1 "$ARTIFACT_FILE")" = "I want to believe" && printf '%s\n' "verified: $(head -n1 "$ARTIFACT_FILE")"`,
		"verified: "+marker, 15*time.Second, nil)
	if ferr == nil {
		t.Fatalf("artifact fetch followed a DNS rebinding to loopback: receipt=%+v hits=%d", receipt, hits.Load())
	}
	if hits.Load() != 0 {
		t.Fatalf("DNS-rebound artifact fetch reached the loopback server %d time(s); err=%v", hits.Load(), ferr)
	}
	if !strings.Contains(ferr.Error(), "refusing to dial") && !strings.Contains(ferr.Error(), "resolves to") {
		t.Fatalf("fetch error does not show dial-time address validation: %v", ferr)
	}
}
