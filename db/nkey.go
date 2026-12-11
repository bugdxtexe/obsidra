package db

import (
	"net"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// Normalized natural key (nkey): ported from the old graph/id.go, dropping the StableID hash
// (PG uses a BIGSERIAL primary key + UNIQUE(type, nkey) for dedupe).

func DomainKey(fqdn string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(fqdn)), ".")
}

// RootDomain returns the registrable domain (eTLD+1) for a host and whether the
// host itself IS that apex (§3.1). Edge cases (§3.1 boundary handling): an IP literal or a
// host publicsuffix can't classify (localhost / internal / non-ICANN TLD) is
// returned unchanged as its own root with isApex=true — best-effort, never treated
// as a subdomain.
func RootDomain(host string) (root string, isApex bool) {
	h := DomainKey(host)
	if h == "" || net.ParseIP(h) != nil {
		return h, true
	}
	etld1, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil || etld1 == "" {
		return h, true
	}
	return etld1, h == etld1
}

var (
	reNumeric         = regexp.MustCompile(`^\d+$`)
	reUUID            = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	reHex             = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	rePrefixedHexID   = regexp.MustCompile(`^[A-Za-z]{2,12}[_-][0-9a-fA-F]{6,32}$`)
	rePrefixedAlnumID = regexp.MustCompile(`^[A-Za-z]{2,10}_[A-Za-z0-9]{8,32}$`)
	reLong            = regexp.MustCompile(`^[A-Za-z0-9_-]{24,}$`)
)

// isPrefixedObjectID matches modern SaaS / API prefixed resource identifiers such as
// Stripe (cus_9s6XKzkNRiz8i3, acct_0ee83932), Clerk/WorkOS (user_01J8X9A2B3), or
// custom domain IDs (WO_2da66aa2b7027d0a, AGR-d54f72a71b8a, round_c8fec161), while
// leaving normal route words (work-orders, api-credentials, v2_beta) untouched.
func isPrefixedObjectID(s string) bool {
	if rePrefixedHexID.MatchString(s) {
		return true
	}
	if rePrefixedAlnumID.MatchString(s) {
		// Require at least one digit in the suffix so snake_case English phrases never match.
		if idx := strings.IndexByte(s, '_'); idx > 0 {
			for i := idx + 1; i < len(s); i++ {
				if s[i] >= '0' && s[i] <= '9' {
					return true
				}
			}
		}
	}
	return false
}

var (
	// DB-12/13: short mixed-case+digit IDs (10-23 chars) — e.g. Ab12Cd34Ef56.
	reShortMixedID = regexp.MustCompile(`^[A-Za-z0-9]{10,23}$`)
	// ISO date inside one segment: 2026-01-15.
	reDateSegment = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
)

// isDateTripleStart reports whether segs[i:i+3] is a YYYY/MM/DD numeric triple
// (year 19xx/20xx, month 01-12, day 01-31). Date segments stay literal: two
// different dated routes (/reports/2026/01/15) must not merge into one
// canonical route just because each segment is numeric.
func isDateTripleStart(segs []string, i int) bool {
	if i+2 >= len(segs) {
		return false
	}
	y, m, d := segs[i], segs[i+1], segs[i+2]
	if len(y) != 4 || !reNumeric.MatchString(y) {
		return false
	}
	if y[:2] != "19" && y[:2] != "20" {
		return false
	}
	if !reNumeric.MatchString(m) || !reNumeric.MatchString(d) {
		return false
	}
	month, _ := strconv.Atoi(m)
	day, _ := strconv.Atoi(d)
	return month >= 1 && month <= 12 && day >= 1 && day <= 31
}

// isDictionarySlug reports whether s is a word-like slug rather than an opaque
// token: hyphen/underscore-separated lowercase alpha words of len>=3
// (password-reset-for-enterprise-accounts), or a single all-lowercase alpha
// word. Such segments are route vocabulary, not identifiers — collapsing them
// merges distinct routes (shared tested_classes then falsely mark them tested).
func isDictionarySlug(s string) bool {
	s = strings.ToLower(s)
	if s == "" {
		return true
	}
	hasSep := strings.ContainsAny(s, "-_")
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '-' || r == '_' })
	for _, p := range parts {
		if len(p) < 3 {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < 'a' || p[i] > 'z' {
				return false
			}
		}
	}
	// Single lowercase-alpha word (no separator): also vocabulary-shaped.
	return hasSep || isAllLowerAlpha(s)
}

func isAllLowerAlpha(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'a' || s[i] > 'z' {
			return false
		}
	}
	return len(s) > 0
}

// isShortMixedID matches 10-23 char segments mixing upper, lower and digit —
// the short opaque IDs (Ab12Cd34Ef56) that DB-12/13 require collapsing, which
// the >=24 {token} rule used to miss.
func isShortMixedID(s string) bool {
	if !reShortMixedID.MatchString(s) {
		return false
	}
	var hasUpper, hasLower, hasDigit bool
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= 'A' && s[i] <= 'Z':
			hasUpper = true
		case s[i] >= 'a' && s[i] <= 'z':
			hasLower = true
		case s[i] >= '0' && s[i] <= '9':
			hasDigit = true
		}
	}
	return hasUpper && hasLower && hasDigit
}

// isHighEntropyToken reports whether a >=24-char segment looks opaque (has a
// digit or mixed case) as opposed to a dictionary slug / word segment.
func isHighEntropyToken(s string) bool {
	if !reLong.MatchString(s) {
		return false
	}
	if isDictionarySlug(s) {
		return false
	}
	hasDigit, hasUpper := false, false
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] >= '0' && s[i] <= '9':
			hasDigit = true
		case s[i] >= 'A' && s[i] <= 'Z':
			hasUpper = true
		}
	}
	return hasDigit || hasUpper
}

// TemplatePath collapses high-cardinality path segments into placeholders so the
// graph is not flooded by instances: /user/123 -> /user/{id}.
//
// DB-12/13 rules: the path is lowercased first (canonical comparison is
// case-insensitive, so /API/Users and /api/users are one route); date segments
// (YYYY/MM/DD triples and YYYY-MM-DD) and dictionary slugs stay literal so
// distinct routes never merge; {token} is reserved for high-entropy segments;
// short mixed-case+digit IDs (10-23) collapse to {id}.
func TemplatePath(path string) string {
	if path == "" {
		return "/"
	}
	// Classification runs on the ORIGINAL segment (mixed-case detection needs
	// it); literal segments are lowercased on the way out so canonical
	// comparison is case-insensitive (/API/Users == /api/users).
	segs := strings.Split(path, "/")
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = strings.ToLower(s)
		switch {
		case s == "":
			continue
		case isDateTripleStart(segs, i):
			continue // year of a date triple: keep literal (month/day follow)
		case i >= 1 && isDateTripleStart(segs, i-1):
			continue // month of a date triple: keep literal
		case i >= 2 && isDateTripleStart(segs, i-2):
			continue // day of a date triple: keep literal
		case reDateSegment.MatchString(s):
			continue
		case reNumeric.MatchString(s):
			out[i] = "{id}"
		case reUUID.MatchString(s):
			out[i] = "{uuid}"
		case reHex.MatchString(s):
			out[i] = "{hex}"
		case isPrefixedObjectID(s):
			out[i] = "{id}"
		case isShortMixedID(s):
			out[i] = "{id}"
		case isHighEntropyToken(s):
			out[i] = "{token}"
		}
	}
	return strings.Join(out, "/")
}

func defaultPort(scheme, p string) int {
	if p != "" {
		if n, err := strconv.Atoi(p); err == nil {
			return n
		}
	}
	switch scheme {
	case "https":
		return 443
	case "http":
		return 80
	default:
		return 0
	}
}
