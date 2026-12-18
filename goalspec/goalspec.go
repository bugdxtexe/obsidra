// Package goalspec derives executable goal drafts from a task/program description.
// It is the deterministic fallback for goal creation: when the LLM decomposer returns
// nothing (or the task is description-only), the description's own targets, test plans
// and evidence requirements become goals instead of one generic hunt goal.
package goalspec

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Draft is one structured goal derived from prose.
type Draft struct {
	Text            string
	Target          []string
	SuccessCriteria string
	ProofRequired   string
}

// platformHosts are program-marketplace hosts that are never the target themselves.
var platformHosts = []string{"hackerone.com", "bugcrowd.com", "yeswehack.com", "intigriti.com", "hackenproof.com", "openbugbounty.org"}

var (
	urlRE    = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.\-]*[a-z0-9])(/[A-Za-z0-9._\-/{}$]*)?`)
	bareHost = regexp.MustCompile(`(?i)\b((?:[a-z0-9][a-z0-9\-]*\.)+(?:com|net|org|io|app|co|ai|systems|test|local)(?:\.[a-z]{2})?)\b`)
)

func isPlatform(host string) bool {
	host = strings.ToLower(host)
	for _, p := range platformHosts {
		if host == p || strings.HasSuffix(host, "."+p) {
			return true
		}
	}
	return false
}

// tree keeps the first path segment so /DCPAdmin and /paynow on one host stay distinct.
func tree(host, path string) string {
	path = strings.Trim(path, "/")
	if path == "" {
		return host
	}
	seg := strings.Split(path, "/")[0]
	return strings.ToLower(host + "/" + seg)
}

// Derive returns one structured goal per distinct in-scope target tree found in the
// description, enriched with the proof bar the text states (test accounts, headers,
// two-account cross-tenant requirements).
func Derive(description string) []Draft {
	text := strings.TrimSpace(description)
	if text == "" {
		return nil
	}
	lower := strings.ToLower(text)
	usesTestPlan := strings.Contains(lower, "test plan") || strings.Contains(lower, "test account") ||
		strings.Contains(lower, "credentials") || strings.Contains(lower, "plaid") || strings.Contains(lower, "finicity")
	needsHeader := strings.Contains(lower, "x-hackerone-research") || strings.Contains(lower, "researcher header")
	crossTenant := strings.Contains(lower, "two test account") || strings.Contains(lower, "cross-tenant") ||
		strings.Contains(lower, "another user") || strings.Contains(lower, "another organization")
	proof := "reproducible PoC with recorded HTTP evidence and demonstrated impact"
	if usesTestPlan {
		proof += "; use the program-provided test plan accounts/credentials"
	}
	if needsHeader {
		proof += "; send the program-required research header"
	}
	if crossTenant {
		proof += "; prove cross-account/cross-tenant impact, not own-account-only access"
	}

	seen := map[string]bool{}
	targets := []string{}
	for _, m := range urlRE.FindAllStringSubmatch(text, -1) {
		host := strings.ToLower(m[1])
		if isPlatform(host) || strings.Contains(host, "example") {
			continue
		}
		t := tree(host, m[2])
		if !seen[t] {
			seen[t] = true
			targets = append(targets, t)
		}
	}
	for _, m := range bareHost.FindAllStringSubmatchIndex(text, -1) {
		if m[0] > 0 && text[m[0]-1] == '@' {
			continue // email address, not an asset
		}
		host := strings.ToLower(text[m[2]:m[3]])
		if isPlatform(host) || strings.Contains(host, "example") || seen[host] {
			continue
		}
		// A bare host seen inside a URL already is not a new tree.
		covered := false
		for t := range seen {
			if t == host || strings.HasPrefix(t, host+"/") {
				covered = true
				break
			}
		}
		if covered {
			continue
		}
		seen[host] = true
		targets = append(targets, host)
	}
	sort.Strings(targets)
	if len(targets) > 12 {
		targets = targets[:12]
	}
	drafts := make([]Draft, 0, len(targets))
	for _, t := range targets {
		drafts = append(drafts, Draft{
			Text:   "On " + t + ", demonstrate and reproduce at least one exploitable vulnerability (highest severity reachable) with a complete proof of concept and recorded impact.",
			Target: []string{t},
			SuccessCriteria: "A verified finding on " + t + " reproduced with recorded traffic and demonstrated impact" +
				" (cross-account where the surface is authenticated).",
			ProofRequired: proof,
		})
	}
	return drafts
}

// rootOf groups hosts by their registrable-ish suffix (last two labels); path-bearing
// targets stay distinct because a path tree is its own surface.
func rootOf(target string) string {
	if strings.Contains(target, "/") {
		return target
	}
	parts := strings.Split(target, ".")
	if len(parts) <= 2 {
		return target
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// severityQualifier derives the severity wording a program's policy asks for.
func severityQualifier(description string) string {
	d := strings.ToLower(description)
	crit := strings.Contains(d, "critical")
	high := strings.Contains(d, "high severity") || strings.Contains(d, "high-severity")
	switch {
	case crit && high:
		return "critical and high-severity"
	case crit:
		return "critical-severity"
	case high:
		return "high-severity"
	}
	return "exploitable"
}

// DeriveAreaGoals is description-aware grouping: one goal per product area with the
// program's severity wording (BugBunny-style "Find critical-severity vulnerabilities in
// <area> (<entrypoint>)").
func DeriveAreaGoals(hosts []string, description string) []Draft {
	qual := severityQualifier(description)
	drafts := DeriveFromHosts(hosts)
	for i := range drafts {
		drafts[i].Target = prioritizeTargets(drafts[i].Target)
		area := drafts[i].Text
		const prefix = "Find critical-severity vulnerabilities in the "
		if strings.HasPrefix(area, prefix) {
			rest := strings.TrimPrefix(area, prefix)
			if len(drafts[i].Target) > 0 {
				if j := strings.Index(rest, " product area reachable through "); j >= 0 {
					rest = rest[:j] + " product area reachable through " + drafts[i].Target[0] + "."
				}
			}
			drafts[i].Text = "Find " + qual + " vulnerabilities in the " + rest
		}
	}
	// BugBunny audits average ~2.5 goals (max 7); one goal per tiny root domain is
	// over-fragmentation. Keep the material areas and fold the tail into one
	// "remaining in-scope assets" goal.
	if len(drafts) > 5 {
		sort.SliceStable(drafts, func(i, j int) bool {
			if len(drafts[i].Target) != len(drafts[j].Target) {
				return len(drafts[i].Target) > len(drafts[j].Target)
			}
			return len(drafts[i].Text) < len(drafts[j].Text)
		})
		kept := drafts[:4]
		rest := drafts[4:]
		var exemplars []string
		for _, d := range rest {
			for _, t := range d.Target {
				if len(exemplars) < 3 && !contains(exemplars, t) {
					exemplars = append(exemplars, t)
				}
			}
		}
		other := Draft{
			Text:            "Find " + qual + " vulnerabilities across the remaining in-scope assets (" + strings.Join(exemplars, ", ") + ", and " + fmt.Sprint(len(rest)-len(exemplars)+3) + " more domains).",
			Target:          exemplars,
			SuccessCriteria: "A verified finding on one of the remaining in-scope domains reproduced with recorded HTTP evidence and demonstrated cross-account impact where authenticated.",
			ProofRequired:   "reproducible PoC + recorded request/response evidence + demonstrated impact",
		}
		drafts = append(kept, other)
	}
	return drafts
}

// prioritizeTargets puts the conventional entrypoints first (www, api, m, one, next,
// apex) so a goal names the primary surface rather than an arbitrary subdomain.
func prioritizeTargets(targets []string) []string {
	rank := func(t string) int {
		prefix := strings.SplitN(t, ".", 2)[0]
		switch prefix {
		case "www":
			return 0
		case "api", "m", "one", "next", "app":
			return 1
		}
		if !strings.Contains(t, "/") && strings.Count(t, ".") <= 1 {
			return 2
		}
		return 3
	}
	out := append([]string(nil), targets...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

// DeriveFromHosts groups declared hosts into product-area goals the way a human triager
// scopes a program: one goal per product/domain family, at most three representative
// targets, no vulnerability-class lists (classes belong to checks/intents).
func DeriveFromHosts(hosts []string) []Draft {
	groups := map[string][]string{}
	order := []string{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || isPlatform(h) {
			continue
		}
		r := rootOf(h)
		if _, ok := groups[r]; !ok {
			order = append(order, r)
		}
		if !contains(groups[r], h) {
			groups[r] = append(groups[r], h)
		}
	}
	if len(order) > 15 {
		order = order[:15]
	}
	drafts := make([]Draft, 0, len(order))
	for _, r := range order {
		targets := prioritizeTargets(groups[r])
		if len(targets) > 3 {
			targets = targets[:3]
		}
		primary := targets[0]
		if strings.Contains(r, "/") {
			primary = r
		}
		drafts = append(drafts, Draft{
			Text:            "Find critical-severity vulnerabilities in the " + r + " product area reachable through " + primary + ".",
			Target:          targets,
			SuccessCriteria: "A verified finding on " + r + " reproduced with recorded HTTP evidence and demonstrated cross-account/cross-tenant impact where the surface is authenticated.",
			ProofRequired:   "reproducible PoC + recorded request/response evidence + demonstrated impact (no own-account-only or theoretical findings)",
		})
	}
	return drafts
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}
