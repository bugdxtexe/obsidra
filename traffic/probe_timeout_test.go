package traffic

import (
	"io"
	"net"
	"net/url"
	"testing"
	"time"
)

// A gateway that spends ~1.2s failing over refused SOCKS exits still answers
// the greeting inside the 2s probe budget. The old 900ms deadline reported it
// unreachable and flapped proxy health under normal failover latency.
func TestUpstreamProbeAllowsSlowGatewayFailover(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		head := make([]byte, 2)
		if _, err := io.ReadFull(c, head); err != nil {
			return
		}
		methods := make([]byte, int(head[1]))
		if _, err := io.ReadFull(c, methods); err != nil {
			return
		}
		time.Sleep(1200 * time.Millisecond)
		_, _ = c.Write([]byte{0x05, 0x00})
	}()
	u, err := url.Parse("socks5://" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ok, probeErr := probeUpstreamHandshake(u)
	if !ok || probeErr != nil {
		t.Fatalf("1.2s SOCKS5 greeting reported unhealthy: ok=%v err=%v", ok, probeErr)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("probe took %v, want bounded within the 2s budget", elapsed)
	}
}
