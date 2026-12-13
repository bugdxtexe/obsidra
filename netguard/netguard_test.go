package netguard

import (
	"net"
	"strings"
	"testing"
)

// TestBlockedLiteralAddresses: the guard refuses the ranges an agent must never
// reach on its own, including the cloud metadata endpoint.
func TestBlockedLiteralAddresses(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "::1", "10.0.0.5", "172.16.3.4", "192.168.1.1",
		"169.254.169.254", "0.0.0.0", "fc00::1", "fe80::1",
	}
	for _, host := range blocked {
		if reason, is := BlockedHost(host); !is {
			t.Errorf("BlockedHost(%q) = allowed, want blocked (%s)", host, reason)
		}
	}
	for _, host := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if reason, is := BlockedHost(host); is {
			t.Errorf("BlockedHost(%q) = blocked (%s), want allowed", host, reason)
		}
	}
}

func TestCheckURLRejectsNonHTTPAndLoopback(t *testing.T) {
	for _, raw := range []string{"http://127.0.0.1:8080/x", "http://localhost/admin", "https://169.254.169.254/latest/meta-data/"} {
		if err := CheckURL(raw); err == nil {
			t.Errorf("CheckURL(%q) = allowed, want blocked", raw)
		}
	}
	if err := CheckURL("http://10.1.2.3/"); err == nil || !strings.Contains(err.Error(), "10.1.2.3") {
		t.Errorf("CheckURL(private) error = %v, want it to name the address", err)
	}
	if err := CheckURL("ftp://example.test/"); err == nil {
		t.Error("CheckURL(ftp) = allowed, want scheme rejected")
	}
	if err := CheckURL("http://example.com/"); err != nil {
		t.Errorf("CheckURL(public name) = %v, want allowed", err)
	}
	if err := CheckURL("not a url"); err == nil {
		t.Error("CheckURL(garbage) = allowed")
	}
}

// TestPolicyMatchesCheckURL keeps the SDK hook and the direct check in sync.
func TestPolicyMatchesCheckURL(t *testing.T) {
	if Policy("http://127.0.0.1/") == nil {
		t.Fatal("Policy allowed loopback")
	}
	if Policy("http://example.com/") != nil {
		t.Fatal("Policy blocked a public host")
	}
}

// Audit fix (240b8d3): the reach guard was bypassable with inet_aton aliases, because
// net.ParseIP rejects them, the guard saw "not an IP", DNS failed, and the fetch
// proceeded. These are the forms the reviewer's repro used - each one reaches loopback
// when interpreted by getaddrinfo, curl or a browser.
func TestNetguardRefusesLegacyIPv4Aliases(t *testing.T) {
	for _, raw := range []string{
		"http://2130706433/",   // decimal 127.0.0.1
		"http://0x7f000001/",   // hex 127.0.0.1
		"http://017700000001/", // octal 127.0.0.1
		"http://127.1/",        // two-part shorthand
		"http://0/",            // single zero
		"http://0x7f.1/",       // mixed hex shorthand
		"http://2130706433:8080/x",
	} {
		if err := CheckURL(raw); err == nil {
			t.Fatalf("%s must be refused: it names a loopback/unspecified address", raw)
		}
	}
	// A public address and an ordinary host stay allowed.
	for _, raw := range []string{"http://93.184.216.34/", "http://example.com/"} {
		if err := CheckURL(raw); err != nil {
			t.Fatalf("%s must stay allowed: %v", raw, err)
		}
	}
}

// The ranges IsPrivate misses but that are still internal: carrier-grade NAT (where
// Alibaba's metadata service lives) and the Azure wire server.
func TestNetguardRefusesMetadataAndCGNATRanges(t *testing.T) {
	for _, raw := range []string{
		"http://100.100.100.200/latest/meta-data/",
		"http://100.64.0.1/",
		"http://168.63.129.16/",
		"http://192.0.0.192/",
	} {
		if err := CheckURL(raw); err == nil {
			t.Fatalf("%s must be refused as internal", raw)
		}
	}
}

// BlockedHost is asserted DIRECTLY here, with no DNS in the path. CheckURL also resolves
// names, and some resolvers interpret these numeric hosts, so a CheckURL-only assertion
// can pass on the resolver's answer instead of on the parser - a mutation proved exactly
// that (removing parseLegacyIPv4 left the CheckURL test green).
func TestBlockedHostParsesInetAtonAliases(t *testing.T) {
	for _, host := range []string{
		"2130706433",   // decimal 127.0.0.1
		"0x7f000001",   // hex 127.0.0.1
		"017700000001", // octal 127.0.0.1
		"127.1",        // two-part shorthand
		"0",            // single zero
		"0x7f.1",       // mixed hex shorthand
	} {
		if reason, blocked := BlockedHost(host); !blocked {
			t.Fatalf("BlockedHost(%q) must refuse it, reason=%q", host, reason)
		}
	}
	// Ordinary hosts and public addrs are not blocked by the literal check.
	for _, host := range []string{"example.com", "93.184.216.34"} {
		if reason, blocked := BlockedHost(host); blocked {
			t.Fatalf("BlockedHost(%q) = blocked (%s), want allowed", host, reason)
		}
	}
}

// TestBlockedManagementOverlayForms: the ARTEX managementnet deny set folded
// into BlockedIP/BlockedHost — plain CGNAT (incl. the 100.100.100.200 metadata
// endpoint inside it), the Tailscale overlay fd7a:115c:a1e0::/48, and the
// NAT64 (64:ff9b::/96) / 6to4 (2002::/16) spellings of a blocked IPv4 address.
// An embedding of a PUBLIC IPv4 address stays allowed.
func TestBlockedManagementOverlayForms(t *testing.T) {
	blocked := []string{
		// Plain CGNAT and the metadata endpoint inside it.
		"100.64.0.1", "100.127.255.255", "100.100.100.200", "::ffff:100.100.100.200",
		// Tailscale management overlay, incl. a zoned spelling.
		"fd7a:115c:a1e0::42", "fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff", "fd7a:115c:a1e0::42%eth0",
		// NAT64-wrapped metadata / CGNAT / loopback / private / link-local.
		"64:ff9b::6464:64c8", // 100.100.100.200 metadata
		"64:ff9b::6440:2a",   // 100.64.0.42 CGNAT
		"64:ff9b::7f00:1",    // 127.0.0.1 loopback
		"64:ff9b::a00:1",     // 10.0.0.1 private
		"64:ff9b::a9fe:a9fe", // 169.254.169.254 link-local metadata
		// 6to4-wrapped metadata / CGNAT / loopback / private.
		"2002:6464:64c8::1", // 100.100.100.200 metadata
		"2002:6440:2a::1",   // 100.64.0.42 CGNAT
		"2002:7f00:1::1",    // 127.0.0.1 loopback
		"2002:a00:1::1",     // 10.0.0.1 private
	}
	for _, host := range blocked {
		if reason, is := BlockedHost(host); !is {
			t.Errorf("BlockedHost(%q) = allowed (%s), want blocked", host, reason)
		}
		if ip := net.ParseIP(host); ip != nil {
			if reason, is := BlockedIP(ip); !is {
				t.Errorf("BlockedIP(%s) = allowed (%s), want blocked", host, reason)
			}
		}
	}
	allowed := []string{
		"100.63.255.255", "100.128.0.0", // CGNAT boundaries
		"64:ff9b::808:808",     // NAT64 of public 8.8.8.8
		"64:ff9b::643f:ffff",   // NAT64 of 100.63.255.255 (below CGNAT)
		"64:ff9b::6480:0",      // NAT64 of 100.128.0.0 (above CGNAT)
		"2002:808:808::1",      // 6to4 of public 8.8.8.8
		"2002:643f:ffff::1",    // 6to4 of 100.63.255.255
		"2606:4700:4700::1111", // ordinary public IPv6
	}
	for _, host := range allowed {
		if reason, is := BlockedHost(host); is {
			t.Errorf("BlockedHost(%q) = blocked (%s), want allowed", host, reason)
		}
		if ip := net.ParseIP(host); ip != nil {
			if reason, is := BlockedIP(ip); is {
				t.Errorf("BlockedIP(%s) = blocked (%s), want allowed", host, reason)
			}
		}
	}

	// Reasons: the overlay and embedding forms must not masquerade as bare
	// "private address" — that is the one reason CheckURLScoped may exempt by
	// scope, and these forms stay hard blocks there.
	for host, want := range map[string]string{
		"fd7a:115c:a1e0::42": "Tailscale management address",
		"64:ff9b::6464:64c8": "NAT64-embedded carrier-grade NAT address",
		"64:ff9b::a00:1":     "NAT64-embedded private address",
		"2002:7f00:1::1":     "6to4-embedded loopback address",
		"100.100.100.200":    "carrier-grade NAT address",
		"fd7a:115c:a1e1::42": "private address", // ULA neighbour: only the /48 is Tailscale
	} {
		if reason, is := BlockedHost(host); !is || reason != want {
			t.Errorf("BlockedHost(%q) = (%q, %v), want (%q, true)", host, reason, is, want)
		}
	}
}
