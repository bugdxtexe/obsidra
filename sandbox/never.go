package sandbox

import (
	"net"
	"net/netip"
	"slices"
	"strings"

	"obsidra/netguard"
)

// neverCIDRs are never reachable through a task's proxy, whatever its scope.
// It includes the unspecified addresses (0.0.0.0/8, ::), which reach the
// proxy's own host, IPv4-mapped IPv6, and the management-overlay prefixes
// (managementPrefixes). The Docker backend adds its own networks and the
// NAT64 forms of the denied IPv4 ranges (withNAT64Never).
var neverCIDRs = func() []string {
	cidrs := []string{"0.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "168.63.129.16/32", "100.100.100.200/32",
		"::/128", "::1/128", "::ffff:0:0/96", "fe80::/10", "fd00:ec2::254/128", "fd20:ce::254/128"}
	for _, p := range managementPrefixes() {
		cidrs = append(cidrs, p.String())
	}
	return cidrs
}()

// managementPrefixes are the shared management-overlay ranges no task scope
// may open: carrier-grade NAT (100.64.0.0/10, incl. the 100.100.100.200
// metadata literal inside it), Tailscale's ULA (fd7a:115c:a1e0::/48), and
// the NAT64/6to4 spellings of the CGNAT range. This is the prefix data
// ARTEX kept in internal/managementnet; Obsidra already folds the same
// forms into netguard (BlockedIP refuses them unconditionally), so the
// runtime check is managementBlocked below and this list only feeds the
// serialized never-list handed to the egress proxy container.
func managementPrefixes() []netip.Prefix {
	return mustParsePrefixes([]string{
		"100.64.0.0/10",
		"fd7a:115c:a1e0::/48",
		"64:ff9b::6440:0/106", // NAT64 of 100.64.0.0/10
		"2002:6440::/26",      // 6to4 of 100.64.0.0/10
	})
}

// managementBlocked reports whether addr sits in the protected management
// overlay, in any spelling. It reuses netguard's unconditional blocks for
// the Tailscale allocation, carrier-grade NAT and their NAT64/6to4-embedded
// forms (netguard names those reasons instead of a bare "private address",
// so a scope allowance can never open a wrapped spelling), and falls back
// to the explicit prefix list. Ordinary RFC1918 private space is NOT
// management space: a task scope may open it, exactly as in ARTEX.
func managementBlocked(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range managementPrefixes() {
		if p.Contains(addr) {
			return true
		}
	}
	ip := net.IP(addr.AsSlice())
	if reason, blocked := netguard.BlockedIP(ip); blocked &&
		(strings.Contains(reason, "carrier-grade NAT") || strings.Contains(reason, "Tailscale")) {
		return true
	}
	return false
}

// DefaultProxyDeniedCIDRs are the default-denied IPv4 prefixes: ranges the
// proxy cannot reach without an explicit scope CIDR. ARTEX defined this in
// its (not ported) Kubernetes backend for NetworkPolicy ipBlocks; the
// Docker backend needs the same list for withNAT64Never.
var DefaultProxyDeniedCIDRs = []string{
	"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "100.100.100.200/32", "127.0.0.0/8",
	"168.63.129.16/32", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
	"224.0.0.0/4", "240.0.0.0/4",
}

// nat64WKP is the NAT64 well-known prefix (RFC 6052): a NAT64 gateway connects
// 64:ff9b::a.b.c.d to the IPv4 address a.b.c.d.
var nat64WKP = netip.MustParsePrefix("64:ff9b::/96")

// nat64Prefix returns the NAT64 form of the IPv4 prefix p: its address in the
// low 32 bits of 64:ff9b::/96, and a prefix length 96 bits longer.
func nat64Prefix(p netip.Prefix) netip.Prefix {
	b := nat64WKP.Addr().As16()
	v4 := p.Masked().Addr().As4()
	copy(b[12:], v4[:])
	return netip.PrefixFrom(netip.AddrFrom16(b), 96+p.Bits())
}

// withNAT64Never returns denied, the IPv4 ranges the proxy cannot reach without
// a scope: DefaultProxyDeniedCIDRs, then each IPv4 prefix of never and
// extraDenied they do not already cover. It also returns never with the NAT64
// form of each denied range appended: an IPv6 scope covering 64:ff9b::/96 would
// reach the range through NAT64, so no scope opens that form. RFC 6052 does not
// allow the prefix for non-global IPv4 (private, loopback, link-local).
func withNAT64Never(never, extraDenied []netip.Prefix) (_, denied []netip.Prefix) {
	denied = mustParsePrefixes(DefaultProxyDeniedCIDRs)
	for _, p := range append(slices.Clone(never), extraDenied...) {
		if p.Addr().Is4() && !slices.ContainsFunc(denied, func(d netip.Prefix) bool { return d.Bits() <= p.Bits() && d.Contains(p.Addr()) }) {
			denied = append(denied, p)
		}
	}
	for _, p := range denied {
		never = append(never, nat64Prefix(p))
	}
	return never, denied
}

// joinPrefixes is the OBSIDRA_NEVER_CIDRS form of ps.
func joinPrefixes(ps []netip.Prefix) string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.String()
	}
	return strings.Join(out, ",")
}
