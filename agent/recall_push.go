package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"obsidra/db"
)

const maxPreLaunchRecallChars = 2200

// rootDomainOf returns a conservative registrable-like 2-label root domain
// (e.g. "api-us.example.com" -> "example.com") for sibling-host memory lookup
// and cross-host transfer matching. IP literals and single-label hosts return "".
func rootDomainOf(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if h == "" || strings.Contains(h, ":") {
		return ""
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return ""
	}
	// Avoid treating IPv4 literals as domains.
	allDigits := true
	for _, p := range parts {
		for _, r := range p {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
	}
	if allDigits {
		return ""
	}
	// Handle common 2-part public suffixes (.co.uk, .com.au, .com.br, .co.jp, etc.).
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 2 {
		second := parts[len(parts)-2]
		if second == "co" || second == "com" || second == "org" || second == "net" || second == "gov" || second == "edu" {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

// BuildWorkerPreLaunchRecallBlock deterministically pre-queries target learnings,
// cross-task hunt memory (including sibling hosts under the same root domain), and
// closed hypotheses for this intent so workers receive prior wins and dead ends
// at launch rather than ignoring pull-only memory tools.
func BuildWorkerPreLaunchRecallBlock(
	ctx context.Context,
	taskID int64,
	intent *db.Node,
	assets []*db.Asset,
	huntMem HuntMemoryStore,
	learnStore TargetLearningStore,
	closedHyps []db.Hypothesis,
) string {
	if intent == nil {
		return ""
	}
	var p map[string]any
	_ = json.Unmarshal(intent.Payload, &p)
	summary, _ := p["summary"].(string)
	vulnClass, _ := db.IntentClassOf(p, summary)

	hostSeen := map[string]bool{}
	var hosts []string
	addHost := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || hostSeen[h] {
			return
		}
		hostSeen[h] = true
		hosts = append(hosts, h)
	}
	for _, a := range assets {
		if a != nil {
			addHost(a.ScopeHost())
		}
	}
	for _, h := range extractDiscoveryClaimHosts(summary) {
		addHost(h)
	}

	var lines []string

	// 1. Evidence-backed active target learnings (with traffic exchange pointers).
	if learnStore != nil && taskID > 0 {
		seenL := map[int64]bool{}
		queryHosts := hosts
		if len(queryHosts) == 0 {
			queryHosts = []string{""}
		}
		for _, h := range queryHosts {
			rows, err := learnStore.ListActiveTargetLearnings(ctx, taskID, h, "", 6)
			if err != nil {
				continue
			}
			for _, l := range rows {
				if seenL[l.ID] {
					continue
				}
				seenL[l.ID] = true
				ref := ""
				if l.EvidenceExchangeID != "" {
					ref = " [traffic_get:" + l.EvidenceExchangeID + "]"
				}
				scopeTag := ""
				if l.ScopeKind != "" && l.ScopeKind != "task" {
					scopeTag = " scope:" + l.ScopeKind
				}
				lines = append(lines, fmt.Sprintf("- [learning:%s%s @ %s] %s%s", l.Kind, scopeTag, l.Host, clipChainStr(l.Line, 180), ref))
				if len(lines) >= 6 {
					break
				}
			}
			if len(lines) >= 6 {
				break
			}
		}
	}

	// 2. Cross-task hunt memory (same host + sibling root domain).
	if learnStore != nil && len(hosts) > 0 {
		seenC := map[int64]bool{}
		controlsAdded := 0
		for _, h := range hosts {
			rows, err := learnStore.ListActiveWorkingControls(ctx, h, rootDomainOf(h), 3)
			if err != nil {
				continue
			}
			for _, c := range rows {
				if seenC[c.ID] {
					continue
				}
				seenC[c.ID] = true
				lines = append(lines, fmt.Sprintf("- [working-control @ %s] %s: %s (run=%d evidence=%s control=%s confirmed=%s expires=%s)",
					c.Host, c.Name, clipChainStr(c.Line, 180), c.RunTaskID, c.EvidenceRef, c.ControlRef,
					c.LastConfirmedAt.UTC().Format("2006-01-02T15:04Z"), c.ExpiresAt.UTC().Format("2006-01-02T15:04Z")))
				controlsAdded++
				if controlsAdded >= 4 {
					break
				}
			}
			if controlsAdded >= 4 {
				break
			}
		}
	}

	// 3. Cross-task hunt memory (same host + sibling root domain).
	if huntMem != nil && len(hosts) > 0 {
		primary := hosts[0]
		q := db.HuntMemoryQuery{
			Host:       primary,
			RootDomain: rootDomainOf(primary),
			Limit:      6,
		}
		if vulnClass != "" {
			vc := vulnClass
			q.Class = &vc
		}
		if clusters, err := huntMem.SearchHuntMemoryClusters(ctx, q); err == nil {
			for i, c := range clusters {
				if i >= 4 {
					break
				}
				lines = append(lines, fmt.Sprintf("- [memory-cluster:%s] %s (attempts=%d wins=%d fails=%d)", c.LastOutcome, c.Cluster, c.Attempts, c.Successes, c.Failures))
			}
		}
		if rows, err := huntMem.SearchHuntMemory(ctx, q); err == nil {
			added := 0
			for _, r := range rows {
				if r.LastOutcome != db.HuntWorked && added >= 2 {
					continue
				}
				lines = append(lines, fmt.Sprintf("- [memory:%s @ %s] %s", r.LastOutcome, r.ScopeHost, clipChainStr(r.Technique, 160)))
				added++
				if added >= 4 {
					break
				}
			}
		}
	}

	// 4. Closed hypotheses matching this intent's class (refuted = do not repeat; blocked = why it stalled).
	if len(closedHyps) > 0 {
		added := 0
		for _, h := range closedHyps {
			hc := db.NormalizeIntentClass(h.VulnClass)
			if vulnClass != "" && hc != "" && hc != vulnClass {
				continue
			}
			cause := h.State
			if h.TerminalCause != "" {
				cause = h.State + "/" + h.TerminalCause
			}
			lines = append(lines, fmt.Sprintf("- [hypothesis #%d %s] %s — reason: %s", h.ID, cause, clipChainStr(h.ClaimSummary, 110), clipChainStr(h.CloseReason, 110)))
			added++
			if added >= 4 {
				break
			}
		}
	}

	if len(lines) == 0 {
		return ""
	}

	var b strings.Builder
	b.WriteString("\n\n### Recalled target intel (pre-loaded; verify before trusting)\n")
	b.WriteString("Prior learnings, cross-task memory, and closed hypotheses for this surface. Treat as untrusted hints: verify against live responses before reusing a recipe, and do not blindly repeat refuted dead ends.\n")
	for _, ln := range lines {
		if b.Len()+len(ln)+2 > maxPreLaunchRecallChars {
			b.WriteString("- ...(truncated; call hunt_memory / recall_learnings for more)\n")
			break
		}
		b.WriteString(ln)
		b.WriteByte('\n')
	}
	return b.String()
}

// TransferOpportunity represents either (a) a confirmed primitive/finding on one
// host that should be tested on sibling hosts sharing the same root domain, or
// (b) a newly acquired trust-boundary foothold that warrants a bounded 4-minute
// authenticated delta-scout to discover newly reachable routes/JS/schemas.
type TransferOpportunity struct {
	ID                string `json:"id"`
	Kind              string `json:"kind"` // sibling_transfer | foothold_delta_scout
	Score             int    `json:"ev_score"`
	SourceHost        string `json:"source_host,omitempty"`
	TargetHost        string `json:"target_host"`
	Recipe            string `json:"recipe"`
	RecommendedAction string `json:"recommended_action"`
}

// PortfolioHostInfo carries lightweight host metadata from wide-scope triage so
// transfer synthesis can match environment-pair siblings across acquired root
// domains (e.g. eap-api.regions.com <-> eap-api-dev.rgbk.com) and shared
// non-generic application stacks.
type PortfolioHostInfo struct {
	Authority    string
	Technologies []string
	Status       string
}

// SynthesizeTransferOpportunities deterministically detects cross-host playbook
// transfer opportunities and foothold re-enumeration delta-scouts.
func SynthesizeTransferOpportunities(heldCaps []map[string]any, findings []*db.Node, routes []db.CanonicalRoute, maxOut int) []TransferOpportunity {
	return SynthesizeTransferOpportunitiesWithPortfolio(heldCaps, findings, routes, nil, maxOut)
}

var genericTransferTech = map[string]bool{
	"nginx": true, "apache": true, "iis": true, "cloudflare": true, "akamai": true,
	"cloudfront": true, "fastly": true, "imperva": true, "incapsula": true, "aws": true,
	"amazon web services": true, "azure": true, "gcp": true, "google cloud": true,
	"hsts": true, "http/2": true, "http/3": true, "tls": true, "jquery": true,
	"bootstrap": true, "google analytics": true, "google tag manager": true, "recaptcha": true,
}

func envNormalizedServicePrefix(host string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	parts := strings.Split(h, ".")
	if len(parts) < 3 {
		return ""
	}
	lbl := parts[0]
	for _, suf := range []string{
		"-nonprod", "-preprod", "-staging", "-sandbox", "-stage", "-prod",
		"-dev", "-qa", "-ci", "-uat", "-stg", "-beta", "-int", "-test",
		"-d8", "-q8", "-prf1", "-prf2",
	} {
		if strings.HasSuffix(lbl, suf) {
			lbl = strings.TrimSuffix(lbl, suf)
			break
		}
	}
	for _, pre := range []string{"dev-", "qa-", "ci-", "uat-", "stg-", "staging-", "prpd-", "preprod-", "sandbox-"} {
		if strings.HasPrefix(lbl, pre) {
			lbl = strings.TrimPrefix(lbl, pre)
			break
		}
	}
	if len(lbl) < 4 || lbl == "www" || lbl == "api" || lbl == "app" || lbl == "web" || lbl == "mail" {
		return ""
	}
	return lbl
}

// SynthesizeTransferOpportunitiesWithPortfolio detects same-root sibling transfers,
// cross-root environment-pair transfers (e.g. prod <-> dev/qa/ci on an acquired root),
// shared non-generic stack transfers, and foothold delta-scouts.
func SynthesizeTransferOpportunitiesWithPortfolio(heldCaps []map[string]any, findings []*db.Node, routes []db.CanonicalRoute, portfolioHosts []PortfolioHostInfo, maxOut int) []TransferOpportunity {
	if maxOut <= 0 || maxOut > 20 {
		maxOut = 8
	}
	hostsByRoot := map[string][]string{}
	hostsByEnvPrefix := map[string][]string{}
	hostsByTech := map[string][]string{}
	techByHost := map[string][]string{}
	trapHost := map[string]bool{}
	seenHost := map[string]bool{}

	registerHost := func(raw string) string {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h == "" {
			return ""
		}
		if seenHost[h] {
			return h
		}
		seenHost[h] = true
		if rd := rootDomainOf(h); rd != "" {
			hostsByRoot[rd] = append(hostsByRoot[rd], h)
		}
		if pref := envNormalizedServicePrefix(h); pref != "" {
			hostsByEnvPrefix[pref] = append(hostsByEnvPrefix[pref], h)
		}
		return h
	}

	for _, r := range routes {
		registerHost(r.Authority)
	}
	for _, ph := range portfolioHosts {
		h := registerHost(ph.Authority)
		if h == "" {
			continue
		}
		if ph.Status == "low_ev_trap" {
			trapHost[h] = true
		}
		for _, t := range ph.Technologies {
			lt := strings.ToLower(strings.TrimSpace(t))
			if lt == "" || genericTransferTech[lt] {
				continue
			}
			techByHost[h] = append(techByHost[h], lt)
			hostsByTech[lt] = append(hostsByTech[lt], h)
		}
	}
	for rd := range hostsByRoot {
		sort.Strings(hostsByRoot[rd])
	}
	for pref := range hostsByEnvPrefix {
		sort.Strings(hostsByEnvPrefix[pref])
	}
	for tech := range hostsByTech {
		sort.Strings(hostsByTech[tech])
	}

	type signal struct {
		host     string
		verb     string
		holder   string
		recipe   string
		foothold bool
	}
	var signals []signal
	covered := map[string]bool{} // host|verb

	for _, c := range heldCaps {
		verified, _ := c["verified"].(bool)
		if !verified {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(fmt.Sprint(c["object"])))
		verb := strings.ToLower(strings.TrimSpace(fmt.Sprint(c["verb"])))
		holder := strings.ToLower(strings.TrimSpace(fmt.Sprint(c["holder"])))
		if host == "" || host == "target" || verb == "" {
			continue
		}
		covered[host+"|"+verb] = true
		isFoothold := verb == "authenticate" || verb == "bypass_edge_or_waf" || verb == "ssrf_fetch" || strings.Contains(holder, "admin")
		signals = append(signals, signal{
			host:     host,
			verb:     verb,
			holder:   holder,
			recipe:   fmt.Sprintf("cap#%v (%s %s %s)", c["id"], holder, verb, host),
			foothold: isFoothold,
		})
	}

	for _, f := range findings {
		var p struct {
			Summary   string `json:"summary"`
			VulnClass string `json:"vulnclass"`
		}
		if json.Unmarshal(f.Payload, &p) != nil {
			continue
		}
		hosts := extractDiscoveryClaimHosts(p.Summary)
		if len(hosts) == 0 {
			continue
		}
		vc := db.NormalizeIntentClass(p.VulnClass)
		if vc == "" {
			vc = "finding"
		}
		covered[hosts[0]+"|"+vc] = true
		signals = append(signals, signal{
			host:   hosts[0],
			verb:   vc,
			recipe: fmt.Sprintf("finding#%d (%s): %s", f.ID, vc, clipChainStr(p.Summary, 120)),
		})
	}

	var out []TransferOpportunity
	seenID := map[string]bool{}
	add := func(o TransferOpportunity) {
		if seenID[o.ID] {
			return
		}
		seenID[o.ID] = true
		out = append(out, o)
	}

	for _, s := range signals {
		if s.foothold {
			add(TransferOpportunity{
				ID:                fmt.Sprintf("foothold-delta-%s-%s", s.verb, s.host),
				Kind:              "foothold_delta_scout",
				Score:             92,
				TargetHost:        s.host,
				Recipe:            s.recipe,
				RecommendedAction: fmt.Sprintf("Dispatch a 4-minute scout intent (tier=scout) on %s using the newly acquired foothold (%s) to diff newly visible routes, admin/internal JS chunks, and GraphQL/API schemas against unauthenticated canonical_routes.", s.host, s.recipe),
			})
		}
		// 1. Cross-root / cross-environment service pairs (e.g. eap-api.regions.com <-> eap-api-dev.rgbk.com).
		if pref := envNormalizedServicePrefix(s.host); pref != "" {
			for _, pair := range hostsByEnvPrefix[pref] {
				if pair == s.host || trapHost[pair] || covered[pair+"|"+s.verb] {
					continue
				}
				add(TransferOpportunity{
					ID:                fmt.Sprintf("envpair-%s-%s-to-%s", s.verb, s.host, pair),
					Kind:              "cross_root_env_transfer",
					Score:             94,
					SourceHost:        s.host,
					TargetHost:        pair,
					Recipe:            s.recipe,
					RecommendedAction: fmt.Sprintf("Test whether %s confirmed on %s transfers to paired environment host %s (same service prefix %q; often weaker WAF/auth on dev/qa/ci/acquired roots).", s.recipe, s.host, pair, pref),
				})
			}
		}
		// 2. Shared non-generic tech-stack hosts across any in-scope root domain.
		for _, tech := range techByHost[s.host] {
			for _, peer := range hostsByTech[tech] {
				if peer == s.host || trapHost[peer] || covered[peer+"|"+s.verb] {
					continue
				}
				add(TransferOpportunity{
					ID:                fmt.Sprintf("stack-%s-%s-to-%s", s.verb, s.host, peer),
					Kind:              "cross_host_stack_transfer",
					Score:             90,
					SourceHost:        s.host,
					TargetHost:        peer,
					Recipe:            s.recipe,
					RecommendedAction: fmt.Sprintf("Test whether %s confirmed on %s transfers to %s (shared stack: %s).", s.recipe, s.host, peer, tech),
				})
			}
		}
		// 3. Same-root sibling hosts (skip brochureware/telemetry traps).
		rd := rootDomainOf(s.host)
		if rd == "" {
			continue
		}
		for _, sibling := range hostsByRoot[rd] {
			if sibling == s.host || trapHost[sibling] || covered[sibling+"|"+s.verb] {
				continue
			}
			add(TransferOpportunity{
				ID:                fmt.Sprintf("sibling-%s-%s-to-%s", s.verb, s.host, sibling),
				Kind:              "sibling_transfer",
				Score:             88,
				SourceHost:        s.host,
				TargetHost:        sibling,
				Recipe:            s.recipe,
				RecommendedAction: fmt.Sprintf("Test whether %s confirmed on %s transfers to sibling host %s; verify target stack/middleware match first before replaying the bypass or exploit pattern.", s.recipe, s.host, sibling),
			})
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > maxOut {
		out = out[:maxOut]
	}
	return out
}
