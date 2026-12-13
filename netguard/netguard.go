// Package netguard is the deterministic egress check for agent tooling: it
// refuses loopback, private, link-local and metadata addresses before any model
// judge or rule is consulted, because those targets are never a legitimate
// black-box target and reaching them means the agent has been turned into a
// proxy for internal infrastructure.
package netguard

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// BlockedIP reports whether ip must not be reached, with a short reason.
func BlockedIP(ip net.IP) (string, bool) {
	if ip == nil {
		return "", false
	}
	// Management-overlay and transition-mechanism forms are checked before the
	// generic cases below: fd7a:115c:a1e0::/48 is ULA, so IsPrivate would claim
	// it as an ordinary private address a task scope may open, and a NAT64/6to4
	// spelling of a blocked IPv4 address is global-unicast IPv6 that no case
	// below matches at all. Both must stay hard blocks (see blockedEmbeddedIP).
	if reason, blocked := blockedEmbeddedIP(ip); blocked {
		return reason, true
	}
	switch {
	case ip.IsUnspecified():
		return "unspecified address", true
	case ip.IsLoopback():
		return "loopback address", true
	case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
		return "link-local address", true
	case ip.IsInterfaceLocalMulticast(), ip.IsMulticast():
		return "multicast address", true
	case ip.IsPrivate():
		return "private address", true
	case ip.To4() != nil && ip.To4()[0] == 0:
		return "this-network address", true
	}
	if v4 := ip.To4(); v4 != nil {
		// 100.64.0.0/10 is carrier-grade NAT, not RFC1918, so IsPrivate misses it -
		// and it is where Alibaba's instance metadata service lives (100.100.100.200).
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return "carrier-grade NAT address", true
		}
		// Cloud metadata endpoints that are not link-local or private.
		switch {
		case v4[0] == 168 && v4[1] == 63 && v4[2] == 129 && v4[3] == 16:
			return "cloud metadata endpoint (Azure wire server)", true
		case v4[0] == 192 && v4[1] == 0 && v4[2] == 0 && v4[3] == 192:
			return "IETF protocol assignment address", true
		}
	}
	return "", false
}

// blockedEmbeddedIP refuses the IPv6 spellings of addresses BlockedIP already
// refuses in IPv4 (folded in from ARTEX's managementnet deny set), plus the
// Tailscale management overlay itself:
//
//   - fd7a:115c:a1e0::/48 (Tailscale's ULA allocation) — management overlay,
//     never a diffuse lab target, so it is not scope-exemptible private space.
//   - NAT64 well-known prefix 64:ff9b::/96 (RFC 6052): the low 32 bits are the
//     IPv4 address a NAT64 gateway would connect to.
//   - 6to4 2002::/16 (RFC 3056): bits 16-48 are the embedded IPv4 address.
//
// An embedding is refused exactly when the embedded IPv4 address is itself
// blocked (private, loopback, link-local, CGNAT, a metadata literal, ...),
// and allowed when it is public — a NAT64 address for a public IPv4 is a
// legitimate destination. The reason names the embedding ("NAT64-embedded
// …"), never bare "private address", so CheckURLScoped's scope allowance
// cannot open a wrapped form: whatever a dutyholder declared in scope, the
// wrapped spelling stays refused, matching ARTEX's unconditional
// management-network never-list. This also covers the metadata endpoint
// 100.100.100.200 in NAT64/6to4/IPv4-mapped dress: the embedded check reaches
// the CGNAT block that contains it.
func blockedEmbeddedIP(ip net.IP) (string, bool) {
	if ip.To4() != nil {
		return "", false // IPv4 (incl. ::ffff:a.b.c.d): no embedding to unwrap
	}
	b := ip.To16()
	if b == nil {
		return "", false
	}
	// Tailscale fd7a:115c:a1e0::/48.
	if b[0] == 0xfd && b[1] == 0x7a && b[2] == 0x11 && b[3] == 0x5c && b[4] == 0xa1 && b[5] == 0xe0 {
		return "Tailscale management address", true
	}
	embedded := func(v4 net.IP) (string, bool) {
		if reason, blocked := BlockedIP(v4); blocked {
			return reason, true
		}
		return "", false
	}
	// NAT64 well-known prefix 64:ff9b::/96: bytes 4-11 zero, IPv4 in 12-15.
	if b[0] == 0x00 && b[1] == 0x64 && b[2] == 0xff && b[3] == 0x9b &&
		b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 0 && b[8] == 0 && b[9] == 0 && b[10] == 0 && b[11] == 0 {
		if reason, blocked := embedded(net.IPv4(b[12], b[13], b[14], b[15])); blocked {
			return "NAT64-embedded " + reason, true
		}
		return "", false
	}
	// 6to4 2002::/16: IPv4 in bytes 2-5.
	if b[0] == 0x20 && b[1] == 0x02 {
		if reason, blocked := embedded(net.IPv4(b[2], b[3], b[4], b[5])); blocked {
			return "6to4-embedded " + reason, true
		}
	}
	return "", false
}

// stripIPZone drops an IPv6 zone suffix ("fd7a:115c:a1e0::42%eth0"): zones
// name a local interface, they do not change which address is meant, and
// net.ParseIP rejects the zoned spelling outright — which would read as
// "not an IP" and skip the literal checks.
func stripIPZone(host string) string {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		return host[:i]
	}
	return host
}

// BlockedHost checks a literal host/IP or the special name localhost.
func BlockedHost(host string) (string, bool) {
	host = strings.TrimSpace(strings.ToLower(host))
	host = strings.TrimSuffix(host, ".") // GD-12: 127.0.0.1. / localhost. resolve identically
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	if host == "" {
		return "", false
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return "localhost", true
	}
	if ip := net.ParseIP(stripIPZone(host)); ip != nil {
		return BlockedIP(ip)
	}
	// Browsers, curl and getaddrinfo all accept inet_aton aliases - 2130706433,
	// 0x7f000001, 017700000001, 127.1, 0 - which net.ParseIP rejects. Treating them as
	// ordinary names meant the guard saw "not an IP", the DNS lookup failed, and the
	// fetch proceeded: a working loopback bypass (the review's own repro listed ten).
	if ip, ok := parseLegacyIPv4(host); ok {
		return BlockedIP(ip)
	}
	return "", false
}

// parseLegacyIPv4 parses the numeric IPv4 forms inet_aton accepts: a single 32-bit
// number in decimal, hex (0x…) or octal (leading 0), and 2/3/4 dotted parts where the
// last part fills the remaining bytes (127.1 == 127.0.0.1).
func parseLegacyIPv4(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) == 0 || len(parts) > 4 {
		return nil, false
	}
	values := make([]uint64, len(parts))
	for index, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return nil, false
		}
		base := 10
		switch {
		case strings.HasPrefix(part, "0x") || strings.HasPrefix(part, "0X"):
			base, part = 16, part[2:]
		case len(part) > 1 && part[0] == '0':
			base, part = 8, part[1:]
		}
		if part == "" {
			values[index] = 0 // "0" and "0x" alone mean zero
			continue
		}
		value, err := parseUintBase(part, base)
		if err != nil {
			return nil, false
		}
		values[index] = value
	}
	// The last part carries whatever bytes the earlier parts did not.
	limits := map[int]uint64{1: 1 << 32, 2: 1 << 24, 3: 1 << 16, 4: 1 << 8}
	limit, ok := limits[len(values)]
	if !ok || values[len(values)-1] >= limit {
		return nil, false
	}
	for _, value := range values[:len(values)-1] {
		if value > 0xff {
			return nil, false
		}
	}
	var address uint64
	switch len(values) {
	case 1:
		address = values[0]
	case 2:
		address = values[0]<<24 | values[1]
	case 3:
		address = values[0]<<24 | values[1]<<16 | values[2]
	case 4:
		address = values[0]<<24 | values[1]<<16 | values[2]<<8 | values[3]
	}
	return net.IPv4(byte(address>>24), byte(address>>16), byte(address>>8), byte(address)), true
}

// parseUintBase parses digits in one base without accepting signs or whitespace.
func parseUintBase(digits string, base int) (uint64, error) {
	var value uint64
	for _, rune_ := range digits {
		var digit uint64
		switch {
		case rune_ >= '0' && rune_ <= '9':
			digit = uint64(rune_ - '0')
		case rune_ >= 'a' && rune_ <= 'f':
			digit = uint64(rune_-'a') + 10
		case rune_ >= 'A' && rune_ <= 'F':
			digit = uint64(rune_-'A') + 10
		default:
			return 0, fmt.Errorf("not a digit")
		}
		if digit >= uint64(base) {
			return 0, fmt.Errorf("digit out of range for base %d", base)
		}
		value = value*uint64(base) + digit
		if value > 1<<32 {
			return 0, fmt.Errorf("value out of range")
		}
	}
	return value, nil
}

// CheckURL refuses a URL whose host is a blocked literal, a localhost name, or a
// name that resolves to a blocked address. Only http and https are allowed.
func CheckURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q: only http and https are allowed", u.Scheme)
	}
	host := u.Hostname()
	if reason, blocked := BlockedHost(host); blocked {
		return fmt.Errorf("refusing to reach %s: %s", host, reason)
	}
	if ip := net.ParseIP(host); ip == nil {
		// Resolve names when the resolver answers; a resolution failure is left to
		// the fetch itself so a temporary DNS hiccup is not a security verdict.
		if addrs, err := net.LookupIP(host); err == nil {
			for _, addr := range addrs {
				if reason, blocked := BlockedIP(addr); blocked {
					return fmt.Errorf("refusing to reach %s: it resolves to %s (%s)", host, addr, reason)
				}
			}
		}
	}
	return nil
}

// Policy is CheckURL in the shape the SDK's web tools take.
func Policy(rawURL string) error { return CheckURL(rawURL) }

// ValidatingDialContext returns a DialContext that closes the check-time /
// dial-time DNS gap (GD-11): it resolves the host itself, refuses the dial
// when ANY resolved address is BlockedIP (or the literal host is a blocked
// name/IP alias), fails closed on resolution error or an empty result, and
// dials a validated IP. A nil dialer uses a 30s-timeout net.Dialer. Wire it
// as http.Transport.DialContext for direct fetches; for proxied fetches the
// dial reaches the proxy, so target validation stays with Policy/redirect
// checks and the proxy must enforce its own egress policy.
func ValidatingDialContext(d *net.Dialer) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if d == nil {
		d = &net.Dialer{Timeout: 30 * time.Second}
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("validating dial: bad address %q: %w", addr, err)
		}
		if reason, blocked := BlockedHost(host); blocked {
			return nil, fmt.Errorf("refusing to dial %s: %s", host, reason)
		}
		if ip := net.ParseIP(host); ip != nil {
			return d.DialContext(ctx, network, addr)
		}
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("validating dial: resolve %s: %w", host, err)
		}
		if len(addrs) == 0 {
			return nil, fmt.Errorf("validating dial: resolve %s: no addresses", host)
		}
		for _, a := range addrs {
			if reason, blocked := BlockedIP(a.IP); blocked {
				return nil, fmt.Errorf("refusing to dial %s: it resolves to %s (%s)", host, a.IP, reason)
			}
		}
		var lastErr error
		for _, a := range addrs {
			target := net.JoinHostPort(a.IP.String(), port)
			if a.Zone != "" {
				target = net.JoinHostPort(a.IP.String()+"%"+a.Zone, port)
			}
			conn, derr := d.DialContext(ctx, network, target)
			if derr == nil {
				return conn, nil
			}
			lastErr = derr
		}
		return nil, lastErr
	}
}

// CheckURLScoped is CheckURL with an explicit task-scope allowance. The hard blocks
// (loopback, link-local, multicast, unspecified, carrier-grade NAT, Tailscale
// management space, NAT64/6to4-embedded blocked addresses and metadata) stay
// unconditional: an authorized lab target is private-network, but it is never the
// console, the proxy, the database or a metadata service. A private address is allowed
// only when the host is named in the task scope or the address falls inside a declared
// scope network.
func CheckURLScoped(raw string, allowHost func(string) bool, allowNets []*net.IPNet) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid URL")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("unsupported scheme %q: only http and https are allowed", u.Scheme)
	}
	host := u.Hostname()
	if h := strings.TrimSuffix(strings.ToLower(host), "."); h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return fmt.Errorf("refusing to reach %s: localhost", host)
	}
	allowedIP := func(ip net.IP) bool {
		for _, n := range allowNets {
			if n != nil && n.Contains(ip) {
				return true
			}
		}
		return false
	}
	hostAllowed := func(h string) bool { return allowHost != nil && allowHost(h) }
	checkAddr := func(addr net.IP) error {
		reason, blocked := BlockedIP(addr)
		if !blocked {
			return nil
		}
		if reason == "private address" && (hostAllowed(host) || allowedIP(addr)) {
			return nil
		}
		return fmt.Errorf("refusing to reach %s: it resolves to %s (%s)", host, addr, reason)
	}
	if ip := net.ParseIP(stripIPZone(host)); ip != nil {
		return checkAddr(ip)
	}
	if ip, ok := parseLegacyIPv4(host); ok {
		return checkAddr(ip)
	}
	if addrs, err := net.LookupIP(host); err == nil {
		for _, addr := range addrs {
			if err := checkAddr(addr); err != nil {
				return err
			}
		}
	}
	return nil
}
