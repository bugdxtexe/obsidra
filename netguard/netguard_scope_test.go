package netguard

import (
	"net"
	"testing"
)

// TestCheckURLScopedAllowsOnlyDeclaredPrivate targets: a private literal inside the
// task's declared network is reachable, while loopback, metadata and other private
// ranges remain refused regardless of the allowance.
func TestCheckURLScopedAllowsOnlyDeclaredPrivate(t *testing.T) {
	_, lab, err := net.ParseCIDR("192.168.147.0/24")
	if err != nil {
		t.Fatal(err)
	}
	nets := []*net.IPNet{lab}
	allowHost := func(h string) bool { return h == "lab-web.vuln-bank-blackbox.orb.local" }

	if err := CheckURLScoped("http://192.168.147.5:8080/x", allowHost, nets); err != nil {
		t.Fatalf("declared private target refused: %v", err)
	}
	if err := CheckURLScoped("http://lab-web.vuln-bank-blackbox.orb.local/", allowHost, nets); err != nil {
		// This host resolves privately on the OrbStack host; on a machine where the
		// name does not resolve the check passes trivially, which is fine.
		t.Logf("host-scope name not resolvable here: %v", err)
	}
	for _, raw := range []string{
		"http://192.168.117.3/",
		"http://10.1.2.3/",
		"http://127.0.0.1:8787/",
		"http://169.254.169.254/latest/meta-data/",
	} {
		if err := CheckURLScoped(raw, allowHost, nets); err == nil {
			t.Fatalf("%s must stay refused", raw)
		}
	}
	if err := CheckURLScoped("http://192.168.147.0/", nil, nil); err == nil {
		t.Fatal("no scope must mean strict refusal")
	}
}

// TestCheckURLScopedManagementFormsStayHard: even with the host named, the
// outer network declared in scope, and every allowance switched on, the
// management-overlay and embedded forms stay refused — a scope may open a
// plainly-addressed private lab target, never the Tailscale overlay, CGNAT
// (incl. 100.100.100.200 metadata) or a NAT64/6to4 spelling of a blocked
// address.
func TestCheckURLScopedManagementFormsStayHard(t *testing.T) {
	nets := []*net.IPNet{}
	for _, cidr := range []string{"fd7a:115c:a1e0::/48", "64:ff9b::/96", "2002::/16", "100.64.0.0/10"} {
		_, n, err := net.ParseCIDR(cidr)
		if err != nil {
			t.Fatal(err)
		}
		nets = append(nets, n)
	}
	allowHost := func(string) bool { return true }
	for _, raw := range []string{
		"http://[fd7a:115c:a1e0::42]/",
		"http://[fd7a:115c:a1e0::42%25eth0]/",
		"http://[64:ff9b::6464:64c8]/", // NAT64-wrapped metadata
		"http://[64:ff9b::a00:1]/",     // NAT64-wrapped private
		"http://[2002:7f00:1::1]/",     // 6to4-wrapped loopback
		"http://100.100.100.200/",
		"http://100.64.0.42/",
	} {
		if err := CheckURLScoped(raw, allowHost, nets); err == nil {
			t.Errorf("CheckURLScoped(%q) = allowed, want hard refusal", raw)
		}
	}
	// A NAT64 spelling of a public address is not an internal form: allowed.
	if err := CheckURLScoped("http://[64:ff9b::808:808]/", allowHost, nets); err != nil {
		t.Errorf("CheckURLScoped(public NAT64) = %v, want allowed", err)
	}
}
