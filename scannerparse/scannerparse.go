// Package scannerparse contains pure parsers for scanner artifacts
// (nmap XML, nuclei JSONL, SARIF) and lockfiles (requirements.txt,
// package-lock.json, go.mod/go.sum, Cargo.lock). It has no database or
// server dependencies and uses only the standard library; callers map
// the returned Asset/Finding/PackageDep values onto their own shapes.
package scannerparse

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Asset is one observed host/port service, as reported by a network scan.
type Asset struct {
	Host      string
	Port      int
	Protocol  string
	Service   string
	Product   string
	Version   string
	Hostnames []string
}

// Finding is one vulnerability/result row from any supported scanner.
type Finding struct {
	Source      string
	RuleID      string
	Title       string
	Severity    string // critical|high|medium|low|info|unknown
	Description string
	URL         string
	Host        string
	Port        int
	Evidence    string
	Tags        []string
}

// PackageDep is one pinned (or bare) dependency from a lockfile.
type PackageDep struct {
	Ecosystem string
	Name      string
	Version   string
	Source    string
}

// normalizeSeverity maps a scanner-supplied severity onto the canonical
// set: critical|high|medium|low|info|unknown.
func normalizeSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "critical"
	case "high":
		return "high"
	case "medium", "moderate":
		return "medium"
	case "low":
		return "low"
	case "info", "informational", "information", "none":
		return "info"
	default:
		return "unknown"
	}
}

// severityFromCVSS maps a CVSS base score onto the canonical set.
func severityFromCVSS(score float64) string {
	switch {
	case score >= 9.0:
		return "critical"
	case score >= 7.0:
		return "high"
	case score >= 4.0:
		return "medium"
	case score > 0:
		return "low"
	default:
		return "info"
	}
}

var cveRe = regexp.MustCompile(`(?i)CVE-\d{4}-\d{4,}`)

// extractCVEs returns the CVE ids mentioned in text, deduplicated and in
// order of first appearance, preserving the case found in the text.
func extractCVEs(text string) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range cveRe.FindAllString(text, -1) {
		key := strings.ToUpper(m)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

// splitHostPort splits a "host:port" string. A bare host yields port 0;
// a bracketed IPv6 literal without a port has its brackets stripped.
func splitHostPort(host string) (string, int) {
	h := strings.TrimSpace(host)
	if h == "" {
		return "", 0
	}
	if name, portStr, err := net.SplitHostPort(h); err == nil {
		port, _ := strconv.Atoi(portStr)
		return name, port
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		return h[1 : len(h)-1], 0
	}
	return h, 0
}
