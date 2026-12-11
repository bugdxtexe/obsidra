package db

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// DB-15 portfolio load caps: the portfolio view is a ranking aid, not an
// export — bounding what it loads keeps a pathological task (100k findings /
// hosts) from making every planner turn pay for the full graph.
const (
	maxPortfolioHosts    = 5000
	maxPortfolioAssets   = 5000
	maxPortfolioFindings = 2000
)

// WildcardHostScore summarizes one host (or collapsed host cluster) across
// canonical routes, unprobed assets, live HTTP fingerprints, host-level intent
// spend, and finding yield so wide-scope hunts focus on custom high-EV apps
// rather than marketing brochureware, third-party SaaS, or saturated flagships.
type WildcardHostScore struct {
	Authority         string   `json:"authority"`
	ClusterKey        string   `json:"cluster_key,omitempty"`
	ClusterSize       int      `json:"cluster_size,omitempty"`
	TotalRoutes       int      `json:"total_routes"`
	NoiseRoutes       int      `json:"noise_routes,omitempty"`
	AppRoutes         int      `json:"app_routes,omitempty"`
	AuthRoutes        int      `json:"auth_routes"`
	MutatingRoutes    int      `json:"mutating_routes,omitempty"`
	APIRoutes         int      `json:"api_routes,omitempty"`
	TotalInputs       int      `json:"total_inputs"`
	UntestedInputs    int      `json:"untested_inputs"`
	ObjectIDInputs    int      `json:"object_id_inputs"`
	HasLiveService    bool     `json:"has_live_service,omitempty"`
	HTTPStatus        int      `json:"http_status,omitempty"`
	NonStandardPorts  []int    `json:"non_standard_ports,omitempty"`
	Technologies      []string `json:"technologies,omitempty"`
	PageTitle         string   `json:"page_title,omitempty"`
	IntentsSpent      int      `json:"intents_spent,omitempty"`
	ConfirmedFindings int      `json:"confirmed_findings,omitempty"`
	Verdict           string   `json:"verdict,omitempty"`
	IsSecondaryRoot   bool     `json:"is_secondary_root,omitempty"`
	NoveltyTags       []string `json:"novelty_tags,omitempty"`
	TrapTags          []string `json:"trap_tags,omitempty"`
	Status            string   `json:"status,omitempty"` // commit_priority | unprobed_scout | active | saturated | low_ev_trap | blocked
	Score             int      `json:"score"`
}

// WildcardHostPortfolio partitions a multi-host task's entire authorized scope
// (including unprobed domains/subdomains that have zero canonical routes yet)
// into actionable planner buckets.
type WildcardHostPortfolio struct {
	IsWideScope             bool                `json:"is_wide_scope"`
	TotalHostsInScope       int                 `json:"total_hosts_in_scope"`
	DistinctClusters        int                 `json:"distinct_clusters"`
	ProbedHosts             int                 `json:"probed_hosts"`
	UnprobedHosts           int                 `json:"unprobed_hosts"`
	DistinctRootDomains     int                 `json:"distinct_root_domains"`
	PrimaryRootDomain       string              `json:"primary_root_domain,omitempty"`
	TotalHostIntentsSpent   int                 `json:"total_host_intents_spent"`
	TopHostSpendSharePct    int                 `json:"top_host_spend_share_pct,omitempty"`
	TopHostBySpend          string              `json:"top_host_by_spend,omitempty"`
	TrapIntentsSpent        int                 `json:"trap_intents_spent,omitempty"`
	CommitTargets           []WildcardHostScore `json:"commit_targets,omitempty"`
	UnprobedScoutCandidates []WildcardHostScore `json:"unprobed_scout_candidates,omitempty"`
	SaturatedHosts          []WildcardHostScore `json:"saturated_hosts,omitempty"`
	LowEVTraps              []WildcardHostScore `json:"low_ev_traps,omitempty"`
	CollapsedClusters       []string            `json:"collapsed_clusters,omitempty"`
	RankedAll               []WildcardHostScore `json:"-"`
}

var wildcardNoveltyKeywords = []string{
	"staging", "stage", "stg", "dev", "sandbox", "preprod", "prpd", "uat", "qa", "ci", "beta",
	"internal", "int", "admin", "portal", "console", "api", "graphql", "auth", "sso", "oauth", "oidc",
	"test", "gateway", "gw", "rpc", "bff", "partner", "dealer", "merchant", "developer", "pay",
	"billing", "loan", "crm", "account", "vault", "webhook", "mobile", "v1", "v2", "v3", "v4", "v5", "v6",
	"legacy", "old", "origin", "backoffice", "ops", "b2b", "corp", "extranet", "intranet",
	"swagger", "jenkins", "argocd", "grafana", "kibana", "debug", "mgmt",
}

var wildcardNonProdKeywords = map[string]bool{
	"staging": true, "stage": true, "stg": true, "dev": true, "sandbox": true,
	"preprod": true, "prpd": true, "uat": true, "qa": true, "ci": true, "beta": true, "test": true, "int": true,
}

var wildcardTrapKeywords = map[string]string{
	"careers": "careers_saas", "career": "careers_saas", "jobs": "careers_saas", "talent": "careers_saas",
	"blog": "marketing_blog", "news": "marketing_blog", "newsroom": "marketing_blog", "press": "marketing_blog",
	"ir": "investor_relations", "investor": "investor_relations", "investors": "investor_relations",
	"promo": "marketing_promo", "promos": "marketing_promo", "campaign": "marketing_promo",
	"survey": "survey_marketing", "surveys": "survey_marketing",
	"smetrics": "telemetry_analytics", "metrics": "telemetry_analytics", "analytics": "telemetry_analytics",
	"telemetry": "telemetry_analytics", "behavioral": "telemetry_analytics", "pixel": "telemetry_analytics",
	"beacon": "telemetry_analytics", "track": "telemetry_analytics", "tracking": "telemetry_analytics",
	"status": "status_page", "help": "help_docs", "support": "help_docs", "docs": "help_docs",
	"community": "community_forum", "forum": "community_forum", "events": "marketing_events",
	"marketing": "marketing_brochure", "cdn": "static_cdn", "static": "static_cdn",
	"assets": "static_cdn", "media": "static_cdn", "fonts": "static_cdn", "img": "static_cdn",
	"images": "static_cdn", "mail": "mail_infra", "autodiscover": "mail_infra",
}

var brochurewareTechPatterns = []string{
	"wordpress", "phenom", "hubspot", "sitecore", "marketo", "adobe experience manager",
	"squarespace", "wix", "webflow", "ghost", "drupal", "contentful", "pardot", "zendesk",
}

// staticCDNHostSuffixes identify shared CDN/static-asset hostnames that flood
// canonical_routes with hundreds of GET static/cache URLs.
var staticCDNHostSuffixes = []string{
	".cloudfront.net", ".akamaized.net", ".akamaihd.net", ".fastly.net",
	".edgekey.net", ".edgesuite.net", ".azureedge.net", ".cdn77.org",
	".kxcdn.com", ".stackpathdns.com", ".b-cdn.net",
}

// thirdPartyNoiseRoots are OSS license/documentation/tracker/third-party domains
// frequently scraped from JS bundles that must never appear in a program's wide-scope
// portfolio unless explicitly declared in task_scope.
var thirdPartyNoiseRoots = map[string]bool{
	"opensource.org": true, "w3.org": true, "schema.org": true, "ietf.org": true,
	"mozilla.org": true, "apache.org": true, "gnu.org": true, "creativecommons.org": true,
	"feross.org": true, "github.com": true, "npmjs.org": true, "npmjs.com": true,
	"sentry.io": true, "sentry-cdn.com": true, "spotlightjs.com": true,
	"google.com": true, "googleapis.com": true, "gstatic.com": true,
	"googletagmanager.com": true, "google-analytics.com": true, "doubleclick.net": true,
	"facebook.com": true, "twitter.com": true, "x.com": true, "linkedin.com": true,
	"youtube.com": true, "instagram.com": true, "tiktok.com": true, "apple.com": true,
	"microsoft.com": true, "cloudflare.com": true, "shop.app": true, "defisafety.com": true,
}

// hardTrapCategories are host classes that should NEVER enter commit_priority
// unless they prove BOTH real authentication (>=3 auth routes) and real mutation (>=5 mutating routes).
var hardTrapCategories = map[string]bool{
	"careers_saas": true, "marketing_blog": true, "investor_relations": true,
	"marketing_promo": true, "survey_marketing": true, "telemetry_analytics": true,
	"status_page": true, "help_docs": true, "community_forum": true,
	"marketing_events": true, "static_cdn": true, "static_brochureware": true,
	"mail_infra": true,
}

var (
	reNonProdEnvSuffix  = regexp.MustCompile(`(?i)(?:^|[-_])(d[0-9]|q[0-9]|qa[0-9]?|ci[0-9]?|dev[0-9]?|uat[0-9]?|stg[0-9]?|prf[0-9]?|nonprod)$`)
	reTrailingDigits    = regexp.MustCompile(`^([a-z][a-z0-9_-]*?)([0-9]+)$`)
	reCloudRegionLabel  = regexp.MustCompile(`^(?:api-)?(us|eu|ap|ca|sa|me|af)-(east|west|north|south|central|vir|fra|lon|tok|syd|sin)[0-9]*(?:-[a-z0-9]+)*$`)
	reRegionPrefixLabel = regexp.MustCompile(`^(us|eu|ap|ca|sa|me|af)-(east|west|north|south|central|vir|fra|lon|tok|syd|sin)[0-9]*-(.+)$`)
	reEphemeralTenant   = regexp.MustCompile(`^(developerdemo|demo|sandbox|trial|preview|review|tenant|store|shop)[a-z0-9]{4,}$`)
	reRandomHashSuffix  = regexp.MustCompile(`^([a-z][a-z0-9-]{2,})[-_]([a-f0-9]{6,}|[0-9]{4,})$`)
)

// HostClusterKey normalizes ephemeral tenant clones (developerdemo*.retail.lightspeed.app),
// regional replicas (api-us-east-1-a.idea.regions.com, us-vir2-orders.ecwid.com), and
// numbered shard duplicates (behavioral3.regions.com, dotcom-prf1.bupa.com.au) into one
// canonical cluster key so wide-scope triage does not burn parallel budgets on clones.
func HostClusterKey(authority string) string {
	host := strings.ToLower(strings.TrimSuffix(stripHostPort(authority), "."))
	if host == "" {
		return ""
	}
	parts := strings.Split(host, ".")
	if len(parts) < 3 {
		return host
	}
	first := parts[0]
	rest := strings.Join(parts[1:], ".")

	if m := reEphemeralTenant.FindStringSubmatch(first); len(m) == 2 {
		return m[1] + "*." + rest
	}
	if reCloudRegionLabel.MatchString(first) {
		if strings.HasPrefix(first, "api-") {
			return "api-region-*." + rest
		}
		return "region-*." + rest
	}
	if m := reRegionPrefixLabel.FindStringSubmatch(first); len(m) == 4 {
		return "*-" + m[3] + "." + rest
	}
	if m := reRandomHashSuffix.FindStringSubmatch(first); len(m) == 3 {
		return m[1] + "-*." + rest
	}
	if m := reTrailingDigits.FindStringSubmatch(first); len(m) == 3 {
		prefix := m[1]
		// Collapse numbered telemetry/perf/shard replicas (behavioral3..6, prf1..2, web01..04)
		// while preserving distinct versioned APIs (v1, v2) and non-prod bank envs (d8 vs q8).
		if len(prefix) >= 4 && !strings.HasSuffix(prefix, "-v") && !strings.HasSuffix(prefix, "-d") && !strings.HasSuffix(prefix, "-q") {
			return prefix + "*." + rest
		}
	}
	return host
}

func rootDomainForTriage(host string) string {
	h := strings.ToLower(strings.TrimSuffix(stripHostPort(host), "."))
	if h == "" {
		return ""
	}
	if rd, ok := RootDomain(h); ok && rd != "" {
		return strings.ToLower(rd)
	}
	parts := strings.Split(h, ".")
	if len(parts) < 2 {
		return h
	}
	if len(parts) >= 3 && len(parts[len(parts)-1]) == 2 {
		s := parts[len(parts)-2]
		if s == "co" || s == "com" || s == "org" || s == "net" || s == "gov" || s == "edu" {
			return strings.Join(parts[len(parts)-3:], ".")
		}
	}
	return strings.Join(parts[len(parts)-2:], ".")
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// ScoreWildcardHost computes a deterministic wide-scope EV score for one host.
// It rewards real authenticated/mutating/API surfaces, non-prod/acquired-brand
// novelty, and unprobed high-signal hosts while penalizing static brochureware,
// third-party careers/blog/telemetry traps, flagship www bias, and host saturation.
func ScoreWildcardHost(h *WildcardHostScore) int {
	low := strings.ToLower(strings.TrimSuffix(stripHostPort(h.Authority), "."))
	if h.ClusterKey == "" {
		h.ClusterKey = HostClusterKey(low)
	}
	if h.ClusterSize <= 0 {
		h.ClusterSize = 1
	}
	if h.AppRoutes == 0 && h.TotalRoutes > h.NoiseRoutes {
		h.AppRoutes = h.TotalRoutes - h.NoiseRoutes
	}

	// Extract subdomain portion (exclude root domain labels from novelty/trap matching
	// so a root like "api-company.com" doesn't skew every host, unless apex-only).
	rd := rootDomainForTriage(low)
	subPart := low
	if rd != "" && strings.HasSuffix(low, "."+rd) {
		subPart = strings.TrimSuffix(low, "."+rd)
	} else if rd == low {
		// Apex host (e.g. doingmoretoday.com)
		subPart = strings.Split(low, ".")[0]
	}

	labels := strings.FieldsFunc(subPart, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	seenNov := map[string]bool{}
	seenTrap := map[string]bool{}
	var novTags []string
	var trapTags []string
	hasNonProd := false

	addNov := func(tag string) {
		if !seenNov[tag] {
			seenNov[tag] = true
			novTags = append(novTags, tag)
		}
	}
	addTrap := func(tag string) {
		if !seenTrap[tag] {
			seenTrap[tag] = true
			trapTags = append(trapTags, tag)
		}
	}

	for _, lbl := range labels {
		// Strip trailing digits for trap detection (behavioral3 -> behavioral).
		baseLbl := lbl
		if m := reTrailingDigits.FindStringSubmatch(lbl); len(m) == 3 && len(m[1]) >= 4 {
			baseLbl = m[1]
		}
		if trapKind, ok := wildcardTrapKeywords[baseLbl]; ok {
			addTrap(trapKind)
		}
		for _, kw := range wildcardNoveltyKeywords {
			if lbl == kw {
				addNov(kw)
				if wildcardNonProdKeywords[kw] {
					hasNonProd = true
				}
			}
		}
		if reNonProdEnvSuffix.MatchString(lbl) {
			hasNonProd = true
			addNov("nonprod")
		}
	}
	// Check embedded compound tokens (e.g. "olbauth", "mobileauth", "onepassauth", "eap-api", "onlinebankingregionsci").
	for _, sub := range []struct {
		needle string
		tag    string
		np     bool
	}{
		{"auth", "auth", false},
		{"login", "auth", false},
		{"signin", "auth", false},
		{"banking", "banking_app", false},
		{"wallet", "fintech_app", false},
		{"checkout", "checkout_app", false},
		{"payment", "payment_app", false},
		{"resourcecenter", "portal", false},
		{"securecenter", "portal", false},
		{"regionsci", "ci", true},
		{"regionsq8", "qa", true},
		{"regionsdev", "dev", true},
		{"regionsqa", "qa", true},
	} {
		if strings.Contains(subPart, sub.needle) {
			addNov(sub.tag)
			if sub.np {
				hasNonProd = true
			}
		}
	}

	// Shared CDN distribution hostnames (e.g. d34ikvsdm2rlij.cloudfront.net).
	for _, suf := range staticCDNHostSuffixes {
		if strings.HasSuffix(low, suf) && h.MutatingRoutes == 0 {
			addTrap("static_cdn")
			break
		}
	}

	// Flagship www.* detection: public brochureware frontends with no real auth and
	// low mutation ratio (<10% mutating routes) should never bully custom APIs/non-prod apps.
	isFlagshipWWW := strings.HasPrefix(low, "www.")
	if isFlagshipWWW && h.AuthRoutes == 0 && (h.MutatingRoutes == 0 || (h.AppRoutes >= 30 && h.MutatingRoutes*10 < h.AppRoutes)) {
		addTrap("flagship_www")
	}

	// Static/brochureware dominance detection (e.g. www.sabal.com 495/697 static, 0 mutating).
	if h.TotalRoutes >= 15 && h.NoiseRoutes*100 >= h.TotalRoutes*45 && h.MutatingRoutes == 0 && h.AuthRoutes == 0 {
		addTrap("static_brochureware")
	}

	// Brochureware CMS / third-party SaaS technology cues when no real mutating/auth API exists.
	if len(h.Technologies) > 0 && h.MutatingRoutes <= 3 && h.AuthRoutes == 0 {
		for _, tech := range h.Technologies {
			lt := strings.ToLower(tech)
			for _, pat := range brochurewareTechPatterns {
				if strings.Contains(lt, pat) {
					addTrap("brochureware_cms")
					break
				}
			}
		}
	}

	// Pure-GET or near-read-only large CMS on an apex/www marketing domain.
	if (isFlagshipWWW || low == rd) && h.AppRoutes >= 40 && h.AuthRoutes == 0 && h.MutatingRoutes*15 < h.AppRoutes && h.APIRoutes*5 < h.AppRoutes {
		addTrap("marketing_brochure")
	}

	// Telemetry/behavioral hosts even when they accept POST beacons.
	if seenTrap["telemetry_analytics"] {
		// Telemetry beacons are POST-heavy but not business logic APIs.
		h.MutatingRoutes = 0
		h.APIRoutes = 0
	}

	hasHardTrap := false
	for _, t := range trapTags {
		if hardTrapCategories[t] {
			hasHardTrap = true
			break
		}
	}

	if len(h.NonStandardPorts) > 0 && !hasHardTrap {
		addNov("non_standard_port")
	}

	h.NoveltyTags = novTags
	h.TrapTags = trapTags

	// Capped surface components so a 600-page CMS never overwhelms a 25-route custom API.
	appRoutes := h.AppRoutes
	if appRoutes < 0 {
		appRoutes = 0
	}
	score := minInt(h.MutatingRoutes, 40)*6 +
		minInt(h.AuthRoutes, 40)*6 +
		minInt(h.APIRoutes, 40)*4 +
		minInt(h.ObjectIDInputs, 40)*5 +
		minInt(h.UntestedInputs, 60)*2 +
		minInt(appRoutes, 50)

	if len(novTags) > 0 && !hasHardTrap {
		score += 28 + minInt(len(novTags), 5)*7
	}
	if len(h.NonStandardPorts) > 0 && len(trapTags) == 0 {
		// Uncontested non-80/443 services (8080/8443/9443/etc.) are prime hidden gems.
		score += 40 + minInt(len(h.NonStandardPorts), 3)*8
	}
	if hasNonProd && len(trapTags) == 0 {
		score += 22
	}
	if h.IsSecondaryRoot && len(trapTags) == 0 {
		score += 20
	}
	if h.HasLiveService && h.HTTPStatus >= 200 && h.HTTPStatus < 500 && len(trapTags) == 0 {
		score += 12
	}

	// Unprobed high-signal host boost: hosts in scope/assets with 0 routes yet MUST
	// appear in the triage funnel so the planner scouts them instead of fixating on host #1.
	isUnprobed := h.TotalRoutes == 0 && h.IntentsSpent == 0
	if isUnprobed && len(trapTags) == 0 && (len(novTags) > 0 || h.IsSecondaryRoot || h.HasLiveService || len(h.NonStandardPorts) > 0) {
		floor := 55 + minInt(len(novTags), 4)*10
		if len(h.NonStandardPorts) > 0 {
			floor += 35
		}
		if hasNonProd {
			floor += 18
		}
		if h.IsSecondaryRoot {
			floor += 15
		}
		if score < floor {
			score = floor
		}
	}

	// Apply trap penalties.
	isEffectiveHardTrap := hasHardTrap && !(h.AuthRoutes >= 3 && h.MutatingRoutes >= 5)
	if len(trapTags) > 0 {
		penalty := 55 + (len(trapTags)-1)*25
		if seenTrap["telemetry_analytics"] || seenTrap["static_cdn"] || seenTrap["mail_infra"] {
			penalty += 80
		}
		if seenTrap["careers_saas"] || seenTrap["static_brochureware"] || seenTrap["brochureware_cms"] || seenTrap["help_docs"] {
			penalty += 60
		}
		if seenTrap["flagship_www"] && seenTrap["marketing_brochure"] {
			penalty += 180
		}
		score -= penalty
		if isEffectiveHardTrap && score > 35 {
			score = 35
		}
	}

	// Apply host-level saturation & verdict penalties.
	isBlocked := h.Verdict == VerdictBlocked
	isSaturated := h.Verdict == VerdictOutOfBudget ||
		(h.IntentsSpent >= 10 && h.ConfirmedFindings == 0) ||
		h.IntentsSpent >= 30

	if isBlocked {
		score -= 120
	} else if isSaturated {
		extra := 0
		if h.IntentsSpent > 10 {
			extra = (h.IntentsSpent - 10) * 5
		}
		score -= 75 + minInt(extra, 120)
	} else if h.IntentsSpent >= 6 && h.ConfirmedFindings == 0 {
		// Mild diminishing-return decay before hard saturation.
		score -= (h.IntentsSpent - 5) * 6
	}

	// Classify status bucket.
	switch {
	case isBlocked:
		h.Status = "blocked"
	case isSaturated:
		h.Status = "saturated"
	case isEffectiveHardTrap || (len(trapTags) > 0 && score < 50):
		h.Status = "low_ev_trap"
	case isUnprobed:
		h.Status = "unprobed_scout"
	case score >= 80:
		h.Status = "commit_priority"
	default:
		h.Status = "active"
	}

	h.Score = score
	return score
}

// ListWildcardHostTriage ranks distinct authorized host clusters for a task.
// Delegates to ListWildcardHostPortfolio so callers receive the noise-filtered,
// saturation-aware, unprobed-inclusive ranking.
func (d *DB) ListWildcardHostTriage(ctx context.Context, taskID int64, limit int) ([]WildcardHostScore, error) {
	if limit <= 0 || limit > 50 {
		limit = 15
	}
	p, err := d.ListWildcardHostPortfolio(ctx, taskID)
	if err != nil || p == nil {
		return nil, err
	}
	out := p.RankedAll
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// ListWildcardHostPortfolio builds the complete wide-scope host triage view by
// unifying canonical_routes, unprobed domain/subdomain/service assets, explicit
// task_scope entries, aggregated per-host surface_spend, surface_verdict, and
// confirmed findings.
func (d *DB) ListWildcardHostPortfolio(ctx context.Context, taskID int64) (*WildcardHostPortfolio, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}

	byHost := map[string]*WildcardHostScore{}
	ensureHost := func(raw string) *WildcardHostScore {
		h := strings.ToLower(strings.TrimSuffix(stripHostPort(raw), "."))
		if h == "" || strings.Contains(h, "*") || strings.ContainsAny(h, " /\\") {
			return nil
		}
		if cur, ok := byHost[h]; ok {
			return cur
		}
		// DB-15: cap the in-memory host set; a pathological task (100k hosts)
		// must not make the portfolio build unbounded. Hosts beyond the cap
		// are dropped from THIS view only (routes/assets stay in the DB).
		if len(byHost) >= maxPortfolioHosts {
			return nil
		}
		item := &WildcardHostScore{Authority: h}
		byHost[h] = item
		return item
	}

	// 1. Canonical routes & inputs (counting ONLY real auth_scheme, separating static/WAF noise,
	//    and measuring mutating verbs + API path density).
	rows, err := d.QueryContext(ctx, `
SELECT lower(r.authority) AS authority,
       COUNT(DISTINCT r.id) AS total_routes,
       COUNT(DISTINCT r.id) FILTER (
           WHERE r.path_template ~* '\.(css|png|jpg|jpeg|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|mp3|pdf|map|js|mjs)$'
              OR r.path_template ~* '^/(_incapsula_resource|cdn-cgi/|robots\.txt$|favicon\.ico$)'
       ) AS noise_routes,
       COUNT(DISTINCT r.id) FILTER (WHERE COALESCE(r.auth_scheme, '') NOT IN ('', 'unknown', 'none')) AS auth_routes,
       COUNT(DISTINCT r.id) FILTER (
           WHERE r.method IN ('POST','PUT','PATCH','DELETE')
             AND NOT (r.path_template ~* '^/(_incapsula_resource|cdn-cgi/)')
       ) AS mutating_routes,
       COUNT(DISTINCT r.id) FILTER (
           WHERE r.path_template ~* '/(api|graphql|v[0-9]+|oauth|oidc|auth|login|token|admin|internal|rpc|rest|service|account|user|order|payment|upload|export|webhook|debug|actuator|swagger|openapi)'
       ) AS api_routes,
       COUNT(i.id) AS total_inputs,
       COUNT(i.id) FILTER (WHERE COALESCE(array_length(i.tested_classes, 1), 0) = 0) AS untested_inputs,
       COUNT(i.id) FILTER (WHERE i.is_object_id) AS object_id_inputs
FROM canonical_routes r
LEFT JOIN canonical_inputs i ON i.route_id = r.id
WHERE r.task_id = $1 AND r.authority <> ''
GROUP BY lower(r.authority)`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var auth string
		var tot, noise, authR, mutR, apiR, totIn, untIn, oidIn int
		if err := rows.Scan(&auth, &tot, &noise, &authR, &mutR, &apiR, &totIn, &untIn, &oidIn); err != nil {
			rows.Close()
			return nil, err
		}
		if cur := ensureHost(auth); cur != nil {
			cur.TotalRoutes = tot
			cur.NoiseRoutes = noise
			cur.AppRoutes = tot - noise
			cur.AuthRoutes = authR
			cur.MutatingRoutes = mutR
			cur.APIRoutes = apiR
			cur.TotalInputs = totIn
			cur.UntestedInputs = untIn
			cur.ObjectIDInputs = oidIn
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// 2. Task-linked assets (subdomains, root domains, HTTP services with status/tech/title).
	// DB-15: bounded load, and asset id -> host is retained for finding
	// attribution via asset links (step 6) instead of text substring scans.
	assetHostByID := map[int64]string{}
	aRows, err := d.QueryContext(ctx, `
SELECT a.id, a.type, COALESCE(a.domain,''), COALESCE(a.url,''), COALESCE(a.status_code, 0),
       COALESCE(a.page_title,''), COALESCE(a.technologies, '{}'::text[])
FROM task_asset_links l
JOIN assets a ON a.id = l.asset_id
WHERE l.task_id = $1 AND a.type IN ('root_domain','subdomain','service')
ORDER BY a.id LIMIT $2`, taskID, maxPortfolioAssets)
	if err == nil {
		for aRows.Next() {
			var assetID int64
			var typ, dom, rawURL, title string
			var status int
			var techs stringArray
			if aRows.Scan(&assetID, &typ, &dom, &rawURL, &status, &title, &techs) != nil {
				continue
			}
			host := dom
			if host == "" && rawURL != "" {
				if u, uerr := url.Parse(rawURL); uerr == nil {
					host = u.Hostname()
				}
			}
			if h := strings.ToLower(strings.TrimSuffix(stripHostPort(host), ".")); h != "" {
				assetHostByID[assetID] = h
			}
			cur := ensureHost(host)
			if cur == nil {
				continue
			}
			if typ == "service" {
				cur.HasLiveService = true
				if rawURL != "" {
					if u, uerr := url.Parse(rawURL); uerr == nil {
						if ps := u.Port(); ps != "" {
							if p, perr := strconv.Atoi(ps); perr == nil && p > 0 && p != 80 && p != 443 {
								dup := false
								for _, ep := range cur.NonStandardPorts {
									if ep == p {
										dup = true
										break
									}
								}
								if !dup {
									cur.NonStandardPorts = append(cur.NonStandardPorts, p)
								}
							}
						}
					}
				}
				if status > 0 && cur.HTTPStatus == 0 {
					cur.HTTPStatus = status
				}
				if title != "" && cur.PageTitle == "" {
					cur.PageTitle = title
				}
				if len(techs) > 0 {
					seenT := map[string]bool{}
					for _, t := range cur.Technologies {
						seenT[strings.ToLower(t)] = true
					}
					for _, t := range techs {
						if t != "" && !seenT[strings.ToLower(t)] {
							seenT[strings.ToLower(t)] = true
							cur.Technologies = append(cur.Technologies, t)
						}
					}
				}
			}
		}
		aRows.Close()
	}

	// 3. Explicit task_scope hosts (so unprobed scope subdomains enter the scout queue on turn 1).
	scopeRootCounts := map[string]int{}
	explicitScopeRoots := map[string]bool{}
	explicitScopeHosts := map[string]bool{}
	sRows, err := d.QueryContext(ctx, `
SELECT kind, COALESCE(domain,'')
FROM task_scope
WHERE task_id = $1 AND kind IN ('root_domain','subdomain') AND COALESCE(domain,'') <> '' AND COALESCE(source,'') <> 'auto'`, taskID)
	if err == nil {
		for sRows.Next() {
			var kind, dom string
			if sRows.Scan(&kind, &dom) != nil {
				continue
			}
			dom = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "*."))
			if dom == "" {
				continue
			}
			explicitScopeHosts[dom] = true
			if rd := rootDomainForTriage(dom); rd != "" {
				scopeRootCounts[rd]++
				explicitScopeRoots[rd] = true
			}
			// Always include explicit subdomains; include apex root_domain only if no subdomains exist yet.
			if kind == "subdomain" {
				ensureHost(dom)
			}
		}
		sRows.Close()
	}

	// 4. Host-level intent spend aggregated across ALL path prefixes in surface_spend.
	spRows, err := d.QueryContext(ctx, `
SELECT split_part(lower(surface), '/', 1) AS host, SUM(intents)::int
FROM surface_spend
WHERE task_id = $1 AND surface <> ''
GROUP BY split_part(lower(surface), '/', 1)`, taskID)
	if err == nil {
		for spRows.Next() {
			var host string
			var spent int
			if spRows.Scan(&host, &spent) != nil {
				continue
			}
			if cur := ensureHost(host); cur != nil {
				cur.IntentsSpent += spent
			}
		}
		spRows.Close()
	}

	// 5. Host-level verdicts from surface_verdict (exact host match).
	vRows, err := d.QueryContext(ctx, `
SELECT lower(surface), verdict
FROM surface_verdict
WHERE task_id = $1 AND position('/' in surface) = 0`, taskID)
	if err == nil {
		for vRows.Next() {
			var host, verdict string
			if vRows.Scan(&host, &verdict) != nil {
				continue
			}
			if cur, ok := byHost[strings.ToLower(stripHostPort(host))]; ok {
				cur.Verdict = verdict
			}
		}
		vRows.Close()
	}

	// 6. Confirmed findings per host.
	// DB-15: attribute via the finding's asset links first (asset_ids ->
	// assetHostByID) — exact, O(findings x assets-per-finding). The old code
	// did an O(hosts x findings) substring scan over name+summary text. The
	// text fallback remains ONLY for findings with no resolvable asset link.
	// The load is capped so a task with 100k findings cannot blow up memory.
	fRows, err := d.QueryContext(ctx, `
SELECT COALESCE(asset_ids,'[]'::jsonb)::text, lower(COALESCE(name,'') || ' ' || COALESCE(summary,''))
FROM findings
WHERE task_id = $1 AND status = 'confirmed'
ORDER BY id DESC LIMIT $2`, taskID, maxPortfolioFindings)
	if err == nil {
		type findingText struct {
			assetIDs []int64
			text     string
		}
		var findings []findingText
		dec := decodeDiscarder{op: "wideScopeTriage confirmed findings asset_ids"}
		for fRows.Next() {
			var aidsJSON, txt string
			if fRows.Scan(&aidsJSON, &txt) != nil {
				continue
			}
			var ft findingText
			ft.text = txt
			dec.note(json.Unmarshal([]byte(aidsJSON), &ft.assetIDs))
			findings = append(findings, ft)
		}
		dec.flush()
		fRows.Close()
		for _, ft := range findings {
			attributed := map[string]bool{}
			for _, aid := range ft.assetIDs {
				if host, ok := assetHostByID[aid]; ok {
					attributed[host] = true
				}
			}
			if len(attributed) > 0 {
				for host := range attributed {
					if cur, ok := byHost[host]; ok {
						cur.ConfirmedFindings++
					}
				}
				continue
			}
			if ft.text == "" {
				continue
			}
			for host, cur := range byHost {
				if strings.Contains(ft.text, host) {
					cur.ConfirmedFindings++
				}
			}
		}
	}

	// Filter unauthorized/excluded hosts and determine primary vs secondary root domains.
	as := d.Assets()
	// DB-15: snapshot the authorized scope ONCE for the whole loop instead of
	// re-scanning task_scope (plus company/icp subqueries) per host. When the
	// snapshot cannot decide (company/icp rows or no declared rows), fall
	// back to the per-host authoritative check below.
	var scopeSnap *authorizedScopeSnapshot
	if as != nil {
		if snap, snapErr := as.authorizedScopeSnapshot(taskID); snapErr == nil {
			scopeSnap = snap
		}
	}
	rootCounts := map[string]int{}
	for rd, c := range scopeRootCounts {
		rootCounts[rd] += c
	}
	authorized := make([]*WildcardHostScore, 0, len(byHost))
	for _, h := range byHost {
		hostOnly := stripHostPort(h.Authority)
		rd := rootDomainForTriage(hostOnly)
		// Drop truncated JS artifacts (e.g. "www.de" where the label is "www" + 2-letter TLD)
		// and OSS/license/third-party noise roots unless explicitly declared in task_scope.
		if !explicitScopeHosts[hostOnly] && !explicitScopeRoots[rd] {
			if thirdPartyNoiseRoots[rd] || strings.HasPrefix(hostOnly, "www.") && strings.Count(hostOnly, ".") == 1 && len(hostOnly) <= 6 {
				continue
			}
		}
		if as != nil {
			// Fail closed (DB-1): a failed lookup skips the host like a denial.
			var ok bool
			var lookupErr error
			if scopeSnap != nil && scopeSnap.decided {
				ok = scopeSnap.allowsHost(hostOnly)
			} else {
				ok, lookupErr = as.TaskAllowsHostAuthorized(taskID, hostOnly)
			}
			if !scopeDecisionAllows(ok, lookupErr) {
				if lookupErr != nil {
					log.Printf("[wide-scope] task %d: skipped %s: scope lookup failed: %v", taskID, hostOnly, lookupErr)
				}
				continue
			}
		}
		if rd != "" {
			rootCounts[rd]++
		}
		authorized = append(authorized, h)
	}

	// Primary root = root domain with the highest host count (ties broken lexicographically).
	primaryRoot := ""
	maxRootCnt := 0
	for rd, cnt := range rootCounts {
		if cnt > maxRootCnt || (cnt == maxRootCnt && (primaryRoot == "" || rd < primaryRoot)) {
			primaryRoot = rd
			maxRootCnt = cnt
		}
	}

	// Collapse ephemeral tenant clones and regional replicas by HostClusterKey.
	type clusterAgg struct {
		key     string
		members []*WildcardHostScore
		spend   int
		finds   int
	}
	clusters := map[string]*clusterAgg{}
	totalProbed := 0
	totalUnprobed := 0
	totalSpend := 0
	topSpend := 0
	topSpendHost := ""

	for _, h := range authorized {
		if len(rootCounts) >= 2 {
			if rd := rootDomainForTriage(h.Authority); rd != "" && rd != primaryRoot {
				h.IsSecondaryRoot = true
			}
		}
		h.ClusterKey = HostClusterKey(h.Authority)
		ScoreWildcardHost(h)

		if h.TotalRoutes > 0 || h.IntentsSpent > 0 {
			totalProbed++
		} else {
			totalUnprobed++
		}
		totalSpend += h.IntentsSpent
		if h.IntentsSpent > topSpend {
			topSpend = h.IntentsSpent
			topSpendHost = h.Authority
		}

		c := clusters[h.ClusterKey]
		if c == nil {
			c = &clusterAgg{key: h.ClusterKey}
			clusters[h.ClusterKey] = c
		}
		c.members = append(c.members, h)
		c.spend += h.IntentsSpent
		c.finds += h.ConfirmedFindings
	}

	reps := make([]WildcardHostScore, 0, len(clusters))
	var collapsedNotes []string
	trapSpend := 0

	for _, c := range clusters {
		sort.Slice(c.members, func(i, j int) bool {
			if c.members[i].Score != c.members[j].Score {
				return c.members[i].Score > c.members[j].Score
			}
			if c.members[i].TotalRoutes != c.members[j].TotalRoutes {
				return c.members[i].TotalRoutes > c.members[j].TotalRoutes
			}
			return c.members[i].Authority < c.members[j].Authority
		})
		rep := *c.members[0]
		rep.ClusterSize = len(c.members)
		if len(c.members) > 1 {
			// Share cluster-wide spend & findings so 4 ephemeral tenant clones don't reset spend to 0.
			rep.IntentsSpent = c.spend
			rep.ConfirmedFindings = c.finds
			ScoreWildcardHost(&rep)
			note := fmt.Sprintf("%s (%d hosts", c.key, len(c.members))
			if c.spend > 0 {
				note += fmt.Sprintf(", %d intents", c.spend)
			}
			note += ")"
			collapsedNotes = append(collapsedNotes, note)
		}
		if rep.Status == "low_ev_trap" || len(rep.TrapTags) > 0 {
			trapSpend += rep.IntentsSpent
		}
		reps = append(reps, rep)
	}
	sort.Strings(collapsedNotes)
	if len(collapsedNotes) > 8 {
		collapsedNotes = collapsedNotes[:8]
	}

	sort.Slice(reps, func(i, j int) bool {
		if reps[i].Score != reps[j].Score {
			return reps[i].Score > reps[j].Score
		}
		return reps[i].Authority < reps[j].Authority
	})

	portfolio := &WildcardHostPortfolio{
		IsWideScope:           len(authorized) >= 4 || len(rootCounts) >= 2,
		TotalHostsInScope:     len(authorized),
		DistinctClusters:      len(reps),
		ProbedHosts:           totalProbed,
		UnprobedHosts:         totalUnprobed,
		DistinctRootDomains:   len(rootCounts),
		PrimaryRootDomain:     primaryRoot,
		TotalHostIntentsSpent: totalSpend,
		TopHostBySpend:        topSpendHost,
		TrapIntentsSpent:      trapSpend,
		CollapsedClusters:     collapsedNotes,
		RankedAll:             reps,
	}
	if totalSpend > 0 {
		portfolio.TopHostSpendSharePct = (topSpend * 100) / totalSpend
	}

	for _, r := range reps {
		switch r.Status {
		case "commit_priority", "active":
			if len(portfolio.CommitTargets) < 5 {
				portfolio.CommitTargets = append(portfolio.CommitTargets, r)
			}
		case "unprobed_scout":
			if len(portfolio.UnprobedScoutCandidates) < 8 {
				portfolio.UnprobedScoutCandidates = append(portfolio.UnprobedScoutCandidates, r)
			}
		case "saturated", "blocked":
			if len(portfolio.SaturatedHosts) < 8 {
				portfolio.SaturatedHosts = append(portfolio.SaturatedHosts, r)
			}
		case "low_ev_trap":
			if len(portfolio.LowEVTraps) < 8 {
				portfolio.LowEVTraps = append(portfolio.LowEVTraps, r)
			}
		}
	}

	return portfolio, nil
}
