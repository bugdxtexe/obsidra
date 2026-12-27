package server

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"obsidra/agent"
	"obsidra/netguard"
	"obsidra/requestpolicy"
)

func sanitizeUntrustedShortText(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if hits := agent.DetectPromptInjection(s); len(hits) > 0 {
		return fmt.Sprintf("[redacted-prompt-injection-text:%s]", strings.Join(hits, ","))
	}
	return s
}

var (
	htmlLinkTagRe     = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	htmlAttrRelRe     = regexp.MustCompile(`(?i)\brel\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
	htmlAttrHrefRe    = regexp.MustCompile(`(?i)\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s>]+))`)
	htmlTitleRe       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	gtmIDRe           = regexp.MustCompile(`(?i)\bGTM-[A-Z0-9]{4,12}\b`)
	ga4IDRe           = regexp.MustCompile(`\bG-[A-Z0-9]{6,12}\b`)
	uaIDRe            = regexp.MustCompile(`\bUA-\d{4,10}-\d{1,4}\b`)
	awIDRe            = regexp.MustCompile(`\bAW-\d{6,12}\b`)
	cspHostTokenRe    = regexp.MustCompile(`(?i)(?:https?://)?(?:\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)`)
	gtmURLHostRe      = regexp.MustCompile(`(?i)https?://([a-z0-9][a-z0-9.-]+\.[a-z]{2,24})`)
	gtmAPIPathRe      = regexp.MustCompile(`["'](/api/[a-zA-Z0-9_./-]{2,80})["']`)
	spfIP4Re          = regexp.MustCompile(`(?i)\bip4:([0-9./]+)`)
	spfIncludeRe      = regexp.MustCompile(`(?i)\b(?:include|redirect)[:=]([a-z0-9._-]+\.[a-z]{2,24})`)
	dmarcMailDomainRe = regexp.MustCompile(`(?i)mailto:[^@,\s;]+@([a-z0-9.-]+\.[a-z]{2,24})`)
	lameNSProviders   = []string{"awsdns-", "cloudflare.com", "azure-dns.", "nsone.net", "digitalocean.com", "googledomains.com"}
	cdnCNAMEHints     = []string{
		"cloudflare", "akamai", "akamaiedge", "edgesuite", "edgekey", "fastly",
		"cloudfront.net", "imperva", "incapdns", "edgecast", "azureedge",
		"azurefd.net", "cdn77", "stackpath", "vercel-dns", "netlify", "sucuri",
	}
	cdnHeaderKeys = []string{"cf-ray", "x-akamai-transformed", "x-fastly-request-id", "x-amz-cf-id", "x-iinfo", "x-cdn", "x-vercel-id"}
)

// --- 1. Smart HTML Favicon Extractor (<link rel="icon"> + MMH3 + MD5) -------

func discoverFaviconURLFromHTML(pageURL, htmlBody string) string {
	base, err := url.Parse(strings.TrimSpace(pageURL))
	if err != nil || base.Host == "" {
		return ""
	}
	fallback := base.Scheme + "://" + base.Host + "/favicon.ico"
	for _, tag := range htmlLinkTagRe.FindAllString(htmlBody, 60) {
		relM := htmlAttrRelRe.FindStringSubmatch(tag)
		if len(relM) == 0 {
			continue
		}
		rel := strings.ToLower(firstNonEmpty(relM[1], relM[2], relM[3]))
		if !strings.Contains(rel, "icon") {
			continue
		}
		hrefM := htmlAttrHrefRe.FindStringSubmatch(tag)
		if len(hrefM) == 0 {
			continue
		}
		href := strings.TrimSpace(firstNonEmpty(hrefM[1], hrefM[2], hrefM[3]))
		if href == "" || strings.HasPrefix(strings.ToLower(href), "data:") {
			continue
		}
		if ref, rerr := url.Parse(href); rerr == nil {
			resolved := base.ResolveReference(ref)
			if resolved.Scheme == "http" || resolved.Scheme == "https" {
				return resolved.String()
			}
		}
	}
	return fallback
}

func fetchFaviconHashes(ctx context.Context, client *http.Client, pageURL, userAgent string, checkURL func(string) error) (iconURL string, mmh3Hash *int32, md5Hex string) {
	pageURL = strings.TrimSpace(pageURL)
	if pageURL == "" || checkURL == nil || checkURL(pageURL) != nil {
		return "", nil, ""
	}
	// First inspect HTML for <link rel="icon"> so modern SPAs with hashed icon paths work.
	candidateURL := ""
	if req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil); err == nil {
		if userAgent != "" {
			req.Header.Set("User-Agent", userAgent)
		}
		if resp, rerr := client.Do(req); rerr == nil {
			htmlRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
			_ = resp.Body.Close()
			if resp.StatusCode >= 200 && resp.StatusCode < 400 {
				candidateURL = discoverFaviconURLFromHTML(pageURL, string(htmlRaw))
			}
		}
	}
	u, err := url.Parse(pageURL)
	if err != nil || u.Host == "" {
		return "", nil, ""
	}
	defaultIcon := u.Scheme + "://" + u.Host + "/favicon.ico"
	tryList := []string{}
	if candidateURL != "" {
		tryList = append(tryList, candidateURL)
	}
	if candidateURL != defaultIcon {
		tryList = append(tryList, defaultIcon)
	}
	for _, uStr := range tryList {
		if checkURL(uStr) != nil {
			continue
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, uStr, nil)
		if err != nil {
			continue
		}
		if userAgent != "" {
			req.Header.Set("User-Agent", userAgent)
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		_ = resp.Body.Close()
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if resp.StatusCode == 200 && len(raw) > 0 && !strings.Contains(ct, "text/html") {
			h := shodanFaviconMMH3(raw)
			sum := md5.Sum(raw)
			return uStr, &h, hex.EncodeToString(sum[:])
		}
	}
	return "", nil, ""
}

// --- 2. Real Google / Search-Engine Dorking (Serper -> Brave -> Tavily -> URLScan/Wayback; ZERO DDG) ---

type dorkHit struct {
	Category string `json:"category"`
	Query    string `json:"query"`
	URL      string `json:"url"`
	Title    string `json:"title,omitempty"`
	Snippet  string `json:"snippet,omitempty"`
	Engine   string `json:"engine"`
}

func (s *Server) serperAPIKey() string {
	if k := strings.TrimSpace(os.Getenv("SERPER_API_KEY")); k != "" {
		return k
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("serper_api_key"); ok {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func querySerperGoogle(ctx context.Context, client *http.Client, apiKey, query string, num int) ([]dorkHit, error) {
	if num <= 0 || num > 20 {
		num = 10
	}
	body, _ := json.Marshal(map[string]any{"q": query, "num": num})
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, "https://google.serper.dev/search", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-API-KEY", apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("serper HTTP %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var parsed struct {
		Organic []struct {
			Title   string `json:"title"`
			Link    string `json:"link"`
			Snippet string `json:"snippet"`
		} `json:"organic"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]dorkHit, 0, len(parsed.Organic))
	for _, o := range parsed.Organic {
		if o.Link == "" {
			continue
		}
		out = append(out, dorkHit{Query: query, URL: o.Link, Title: o.Title, Snippet: o.Snippet, Engine: "serper_google"})
	}
	return out, nil
}

func queryBraveSearch(ctx context.Context, client *http.Client, apiKey, query string, count int) ([]dorkHit, error) {
	if count <= 0 || count > 20 {
		count = 10
	}
	u := "https://api.search.brave.com/res/v1/web/search?q=" + url.QueryEscape(query) + "&count=" + strconv.Itoa(count)
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Subscription-Token", apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("brave HTTP %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var parsed struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]dorkHit, 0, len(parsed.Web.Results))
	for _, r := range parsed.Web.Results {
		if r.URL == "" {
			continue
		}
		out = append(out, dorkHit{Query: query, URL: r.URL, Title: r.Title, Snippet: r.Description, Engine: "brave"})
	}
	return out, nil
}

func queryTavilySearch(ctx context.Context, client *http.Client, apiKey, query string, maxResults int) ([]dorkHit, error) {
	if maxResults <= 0 || maxResults > 15 {
		maxResults = 10
	}
	body, _ := json.Marshal(map[string]any{"api_key": apiKey, "query": query, "max_results": maxResults, "search_depth": "basic"})
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, "https://api.tavily.com/search", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("tavily HTTP %d", resp.StatusCode)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var parsed struct {
		Results []struct {
			Title   string `json:"title"`
			URL     string `json:"url"`
			Content string `json:"content"`
		} `json:"results"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, err
	}
	out := make([]dorkHit, 0, len(parsed.Results))
	for _, r := range parsed.Results {
		if r.URL == "" {
			continue
		}
		snip := r.Content
		if len(snip) > 200 {
			snip = snip[:200]
		}
		out = append(out, dorkHit{Query: query, URL: r.URL, Title: r.Title, Snippet: snip, Engine: "tavily"})
	}
	return out, nil
}

func buildPureReconDorks(rootDomain string) []struct{ Category, Query string } {
	return []struct{ Category, Query string }{
		{"hidden_subdomains", fmt.Sprintf("site:*.%s -site:www.%s", rootDomain, rootDomain)},
		{"admin_and_api_paths", fmt.Sprintf("site:%s (inurl:admin OR inurl:staging OR inurl:dev OR inurl:portal OR inurl:internal OR inurl:swagger OR inurl:api-docs OR inurl:graphql)", rootDomain)},
		{"sensitive_artifacts", fmt.Sprintf("site:%s (filetype:json OR filetype:yaml OR filetype:yml OR filetype:xml OR filetype:wsdl OR filetype:env OR filetype:bak OR filetype:sql OR filetype:log)", rootDomain)},
		{"external_saas_and_code", fmt.Sprintf(`(site:github.com OR site:gitlab.com OR site:postman.com OR site:atlassian.net OR site:trello.com) "%s"`, rootDomain)},
	}
}

func (s *Server) reconActionDorkRecon(ctx context.Context, taskID int64, rootDomain string, customDorks []string) (map[string]any, error) {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootLow == "" {
		return nil, errors.New("root_domain is required for action=dork_recon")
	}
	client := &http.Client{Timeout: 15 * time.Second}

	// Pick best real search engine (Serper real Google -> Brave -> Tavily; NEVER DDG HTML).
	engine := ""
	apiKey := ""
	if k := s.serperAPIKey(); k != "" {
		engine, apiKey = "serper_google", k
	} else if s != nil && s.m != nil {
		_, _, braveKey, tavilyKey, _ := s.m.WebSearch()
		if strings.TrimSpace(braveKey) != "" {
			engine, apiKey = "brave", strings.TrimSpace(braveKey)
		} else if strings.TrimSpace(tavilyKey) != "" {
			engine, apiKey = "tavily", strings.TrimSpace(tavilyKey)
		}
	}

	queries := buildPureReconDorks(rootLow)
	for _, cd := range customDorks {
		if cd = strings.TrimSpace(cd); cd != "" {
			queries = append(queries, struct{ Category, Query string }{"custom", cd})
		}
	}

	var inScopeHits, externalLeads []dorkHit
	seenURL := map[string]bool{}
	discoveredSubs := map[string]bool{}
	var engineErrors []string

	if engine != "" {
		for _, q := range queries {
			if ctx.Err() != nil {
				break
			}
			var hits []dorkHit
			var err error
			switch engine {
			case "serper_google":
				hits, err = querySerperGoogle(ctx, client, apiKey, q.Query, 10)
			case "brave":
				hits, err = queryBraveSearch(ctx, client, apiKey, q.Query, 10)
			case "tavily":
				hits, err = queryTavilySearch(ctx, client, apiKey, q.Query, 10)
			}
			if err != nil {
				engineErrors = append(engineErrors, q.Category+": "+err.Error())
				continue
			}
			for _, h := range hits {
				if seenURL[h.URL] {
					continue
				}
				seenURL[h.URL] = true
				h.Category = q.Category
				h.Title = sanitizeUntrustedShortText(h.Title)
				h.Snippet = sanitizeUntrustedShortText(h.Snippet)
				u, uerr := url.Parse(h.URL)
				if uerr == nil && u.Hostname() != "" {
					host := strings.ToLower(u.Hostname())
					if host == rootLow || strings.HasSuffix(host, "."+rootLow) {
						discoveredSubs[host] = true
						inScopeHits = append(inScopeHits, h)
						continue
					}
				}
				externalLeads = append(externalLeads, h)
			}
		}
	}

	// Always supplement with zero-key Wayback CDX archived high-signal paths & subdomains!
	waybackHosts, waybackURLs := queryWaybackCDXHighSignal(ctx, client, rootLow)
	for _, h := range waybackHosts {
		discoveredSubs[h] = true
	}

	subs := make([]string, 0, len(discoveredSubs))
	for h := range discoveredSubs {
		subs = append(subs, h)
	}
	sort.Strings(subs)
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(subs))

	note := ""
	if engine == "" {
		note = "No Serper/Brave/Tavily search API key configured (add serper_api_key for real Google SERP dorking or enable Brave/Tavily in Settings -> Web Search); returned Wayback CDX indexed URLs & subdomains."
	}

	return map[string]any{
		"action":                    "dork_recon",
		"root_domain":               rootLow,
		"search_engine_used":        engine,
		"queries_planned":           len(queries),
		"discovered_subdomains":     subs,
		"in_scope_hits":             inScopeHits,
		"external_saas_leads":       externalLeads,
		"wayback_high_signal":       waybackURLs,
		"engine_errors":             engineErrors,
		"note":                      note,
		"auto_persisted_subdomains": persisted,
	}, nil
}

func queryWaybackCDXHighSignal(ctx context.Context, client *http.Client, rootDomain string) (hosts []string, urls []string) {
	cdxURL := "https://web.archive.org/cdx/search/cdx?url=*." + url.QueryEscape(rootDomain) + "/*&output=json&fl=original,statuscode&filter=statuscode:200&collapse=urlkey&limit=120"
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, cdxURL, nil)
	if err != nil {
		return nil, nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var rows [][]string
	if json.Unmarshal(raw, &rows) != nil || len(rows) <= 1 {
		return nil, nil
	}
	seenH := map[string]bool{}
	seenU := map[string]bool{}
	interestingRe := regexp.MustCompile(`(?i)(/api/|/v[0-9]+/|admin|swagger|openapi|graphql|internal|staging|config|actuator|\.js\.map|\.json|\.yml|\.yaml|\.wsdl|\.bak|\.sql)`)
	for _, r := range rows[1:] {
		if len(r) == 0 {
			continue
		}
		orig := strings.TrimSpace(r[0])
		u, err := url.Parse(orig)
		if err != nil || u.Hostname() == "" {
			continue
		}
		h := strings.ToLower(u.Hostname())
		if (h == rootDomain || strings.HasSuffix(h, "."+rootDomain)) && !seenH[h] {
			seenH[h] = true
			hosts = append(hosts, h)
		}
		if interestingRe.MatchString(orig) && !seenU[orig] && len(urls) < 40 {
			seenU[orig] = true
			urls = append(urls, orig)
		}
	}
	sort.Strings(hosts)
	return hosts, urls
}

// --- 3. CSP, GTM/Analytics, SPF/DMARC, NS/AXFR, PTR, OTX & HackerTarget Estate Pivot ---

func parseCSPDomains(cspHeader string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range cspHostTokenRe.FindAllStringSubmatch(cspHeader, 120) {
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if h == "" || strings.HasPrefix(h, "nonce-") || strings.HasPrefix(h, "sha256-") || seen[h] {
			continue
		}
		// Skip single-label or obviously non-domain tokens.
		if !strings.Contains(h, ".") {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

func extractAnalyticsIDsFromHTML(html string) (gtm, ga4, ua, aw []string) {
	dedup := func(re *regexp.Regexp) []string {
		seen := map[string]bool{}
		var out []string
		for _, m := range re.FindAllString(html, 20) {
			up := strings.ToUpper(m)
			if !seen[up] {
				seen[up] = true
				out = append(out, up)
			}
		}
		sort.Strings(out)
		return out
	}
	return dedup(gtmIDRe), dedup(ga4IDRe), dedup(uaIDRe), dedup(awIDRe)
}

func inspectGTMContainerJS(ctx context.Context, client *http.Client, gtmID string) (domains []string, chainedGTMs []string, apiPaths []string) {
	u := "https://www.googletagmanager.com/gtm.js?id=" + url.QueryEscape(gtmID)
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, nil, nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, nil, nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	body := string(raw)

	seenD := map[string]bool{}
	for _, m := range gtmURLHostRe.FindAllStringSubmatch(body, 100) {
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if h == "" || strings.HasSuffix(h, "googletagmanager.com") || strings.HasSuffix(h, "google-analytics.com") || strings.HasSuffix(h, "doubleclick.net") || seenD[h] {
			continue
		}
		seenD[h] = true
		domains = append(domains, h)
	}
	seenG := map[string]bool{strings.ToUpper(gtmID): true}
	for _, g := range gtmIDRe.FindAllString(body, 15) {
		up := strings.ToUpper(g)
		if !seenG[up] {
			seenG[up] = true
			chainedGTMs = append(chainedGTMs, up)
		}
	}
	seenP := map[string]bool{}
	for _, m := range gtmAPIPathRe.FindAllStringSubmatch(body, 30) {
		if !seenP[m[1]] {
			seenP[m[1]] = true
			apiPaths = append(apiPaths, m[1])
		}
	}
	sort.Strings(domains)
	sort.Strings(chainedGTMs)
	sort.Strings(apiPaths)
	return domains, chainedGTMs, apiPaths
}

func parseSPFAndDMARC(txtRecords, dmarcRecords []string) (cidrs []string, includes []string, dmarcDomains []string) {
	seenC, seenI, seenD := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, rec := range txtRecords {
		if !strings.Contains(strings.ToLower(rec), "v=spf1") {
			continue
		}
		for _, m := range spfIP4Re.FindAllStringSubmatch(rec, 30) {
			if !seenC[m[1]] {
				seenC[m[1]] = true
				cidrs = append(cidrs, m[1])
			}
		}
		for _, m := range spfIncludeRe.FindAllStringSubmatch(rec, 30) {
			d := strings.ToLower(strings.TrimSuffix(m[1], "."))
			if !seenI[d] {
				seenI[d] = true
				includes = append(includes, d)
			}
		}
	}
	for _, rec := range dmarcRecords {
		for _, m := range dmarcMailDomainRe.FindAllStringSubmatch(rec, 15) {
			d := strings.ToLower(strings.TrimSuffix(m[1], "."))
			if !seenD[d] {
				seenD[d] = true
				dmarcDomains = append(dmarcDomains, d)
			}
		}
	}
	sort.Strings(cidrs)
	sort.Strings(includes)
	sort.Strings(dmarcDomains)
	return cidrs, includes, dmarcDomains
}

func queryOTXAndHackerTargetPassiveDNS(ctx context.Context, client *http.Client, rootDomain string) []string {
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h != "" && (h == rootDomain || strings.HasSuffix(h, "."+rootDomain)) && !strings.Contains(h, "*") {
			seen[h] = true
		}
	}
	// 1. AlienVault OTX passive_dns (zero-key)
	cctx1, cancel1 := context.WithTimeout(ctx, 10*time.Second)
	if req, err := http.NewRequestWithContext(cctx1, http.MethodGet, "https://otx.alienvault.com/api/v1/indicators/domain/"+url.PathEscape(rootDomain)+"/passive_dns", nil); err == nil {
		if resp, rerr := client.Do(req); rerr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 {
				var otx struct {
					PassiveDNS []struct {
						Hostname string `json:"hostname"`
					} `json:"passive_dns"`
				}
				if json.Unmarshal(raw, &otx) == nil {
					for _, e := range otx.PassiveDNS {
						add(e.Hostname)
					}
				}
			}
		}
	}
	cancel1()

	// 2. HackerTarget hostsearch (zero-key CSV)
	cctx2, cancel2 := context.WithTimeout(ctx, 10*time.Second)
	if req, err := http.NewRequestWithContext(cctx2, http.MethodGet, "https://api.hackertarget.com/hostsearch/?q="+url.QueryEscape(rootDomain), nil); err == nil {
		if resp, rerr := client.Do(req); rerr == nil {
			raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
			_ = resp.Body.Close()
			if resp.StatusCode == 200 && !strings.Contains(strings.ToLower(string(raw)), "api count exceeded") {
				for _, line := range strings.Split(string(raw), "\n") {
					if parts := strings.Split(line, ","); len(parts) >= 1 {
						add(parts[0])
					}
				}
			}
		}
	}
	cancel2()

	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

// queryCertSpotterIssuances pulls hostnames from CertSpotter's free CT API
// (api.certspotter.com/v1/issuances?domain=...&include_subdomains=true&expand=dns_names).
func queryCertSpotterIssuances(ctx context.Context, client *http.Client, rootDomain string) []string {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u := "https://api.certspotter.com/v1/issuances?domain=" + url.QueryEscape(rootDomain) + "&include_subdomains=true&expand=dns_names"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	var entries []map[string]any
	if json.Unmarshal(raw, &entries) != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		names, _ := e["dns_names"].([]any)
		for _, n := range names {
			h, ok := n.(string)
			if !ok {
				continue
			}
			h = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "*."))
			if h == "" || seen[h] || strings.ContainsAny(h, " ") {
				continue
			}
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

// queryRapidDNS scrapes the public RapidDNS HTML search (zero-key).
func queryRapidDNS(ctx context.Context, client *http.Client, rootDomain string) []string {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	u := "https://rapiddns.io/subdomain/" + url.PathEscape(rootDomain) + "?full=1"
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, u, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	re := regexp.MustCompile(`(?i)([a-z0-9][a-z0-9._-]*\.` + regexp.QuoteMeta(rootDomain) + `)`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(string(raw), 1500) {
		h := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(m), "*."))
		if h == "" || seen[h] || strings.HasPrefix(h, ".") {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	if len(out) > 200 {
		out = out[:200]
	}
	return out
}

func (s *Server) reconActionEstatePivot(ctx context.Context, taskID int64, rootDomain, targetURL string) (map[string]any, error) {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootLow == "" && strings.TrimSpace(targetURL) != "" {
		if u, err := url.Parse(strings.TrimSpace(targetURL)); err == nil {
			rootLow = strings.ToLower(u.Hostname())
		}
	}
	if rootLow == "" {
		return nil, errors.New("root_domain or target_url is required for action=estate_pivot")
	}
	if strings.TrimSpace(targetURL) == "" {
		targetURL = "https://" + rootLow
	}

	httpClient := s.buildWorkbenchHTTPClient(taskID, nil, true, 12*time.Second)
	ua := s.taskUserAgent(taskID)
	directClient := &http.Client{Timeout: 12 * time.Second}

	// 1. Single passive GET -> CSP domains + GTM/GA4/UA IDs
	var cspDomains, gtmIDs, ga4IDs, uaIDs, awIDs []string
	if s.checkTaskURL(taskID, targetURL) == nil {
		if req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil); err == nil {
			req.Header.Set("User-Agent", ua)
			if resp, rerr := httpClient.Do(req); rerr == nil {
				htmlRaw, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
				_ = resp.Body.Close()
				csp := resp.Header.Get("Content-Security-Policy") + " " + resp.Header.Get("Content-Security-Policy-Report-Only")
				cspDomains = parseCSPDomains(csp)
				gtmIDs, ga4IDs, uaIDs, awIDs = extractAnalyticsIDsFromHTML(string(htmlRaw))
			}
		}
	}

	// 2. Inspect GTM containers (touches Google only!) + FOFA pivot on GTM IDs
	gtmContainers := map[string]any{}
	gtmFOFAPivot := map[string]any{}
	for i, gid := range gtmIDs {
		if i >= 3 || ctx.Err() != nil {
			break
		}
		doms, chained, paths := inspectGTMContainerJS(ctx, directClient, gid)
		gtmContainers[gid] = map[string]any{
			"embedded_domains": doms,
			"chained_gtms":     chained,
			"api_paths":        paths,
		}
		if s != nil && s.m != nil && s.m.pg != nil {
			if out, ferr := s.serviceIntelQuery(ctx, "fofa", fmt.Sprintf(`body="%s"`, gid), 20); ferr == nil && len(out.Sample) > 0 {
				gtmFOFAPivot[gid] = out.Sample
			}
		}
	}

	// 3. DNS Infrastructure Pivot: SPF/TXT CIDRs + DMARC + NS + AXFR + PTR
	res := net.DefaultResolver
	dctx, dcancel := context.WithTimeout(ctx, 8*time.Second)
	txtRecs, _ := res.LookupTXT(dctx, rootLow)
	dmarcRecs, _ := res.LookupTXT(dctx, "_dmarc."+rootLow)
	nsRecs, _ := res.LookupNS(dctx, rootLow)
	aRecs, _ := res.LookupHost(dctx, rootLow)
	dcancel()
	spfCIDRs, spfIncludes, dmarcDomains := parseSPFAndDMARC(txtRecs, dmarcRecs)

	var nameservers []string
	var axfrHits []string
	for _, ns := range nsRecs {
		h := strings.ToLower(strings.TrimSuffix(ns.Host, "."))
		if h == "" {
			continue
		}
		nameservers = append(nameservers, h)
		if digBin, derr := exec.LookPath("dig"); derr == nil && len(nameservers) <= 4 {
			actx, acancel := context.WithTimeout(ctx, 4*time.Second)
			out, _ := exec.CommandContext(actx, digBin, "+time=3", "+tries=1", "axfr", "@"+h, rootLow).CombinedOutput()
			acancel()
			txt := string(out)
			if strings.Contains(txt, "XFR size:") && !strings.Contains(txt, "Transfer failed") {
				axfrHits = append(axfrHits, h)
			}
		}
	}

	// PTR reverse-DNS on resolved A records.
	ptrMap := map[string][]string{}
	for i, ip := range aRecs {
		if i >= 6 {
			break
		}
		pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
		ptrs, _ := res.LookupAddr(pctx, ip)
		pcancel()
		if len(ptrs) > 0 {
			ptrMap[ip] = ptrs
		}
	}

	// 4. Zero-key OTX + HackerTarget + CertSpotter CT + RapidDNS passive DNS union.
	passiveSubs := queryOTXAndHackerTargetPassiveDNS(ctx, directClient, rootLow)
	seenPassive := map[string]bool{}
	for _, h := range passiveSubs {
		seenPassive[h] = true
	}
	for _, h := range append(queryCertSpotterIssuances(ctx, directClient, rootLow), queryRapidDNS(ctx, directClient, rootLow)...) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" && !seenPassive[h] {
			seenPassive[h] = true
			passiveSubs = append(passiveSubs, h)
		}
	}
	sort.Strings(passiveSubs)
	if len(passiveSubs) > 300 {
		passiveSubs = passiveSubs[:300]
	}

	estateHosts := make([]string, 0, len(passiveSubs)+len(cspDomains))
	estateHosts = append(estateHosts, passiveSubs...)
	estateHosts = append(estateHosts, cspDomains...)
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(estateHosts))

	return map[string]any{
		"action":                    "estate_pivot",
		"root_domain":               rootLow,
		"csp_domains":               cspDomains,
		"gtm_ids":                   gtmIDs,
		"ga4_ids":                   ga4IDs,
		"ua_ids":                    uaIDs,
		"aw_ids":                    awIDs,
		"gtm_containers":            gtmContainers,
		"gtm_fofa_pivot":            gtmFOFAPivot,
		"spf_ip4_cidrs":             spfCIDRs,
		"spf_includes":              spfIncludes,
		"dmarc_domains":             dmarcDomains,
		"nameservers":               nameservers,
		"axfr_vulnerable":           axfrHits,
		"ptr_reverse_dns":           ptrMap,
		"otx_hackertarget":          passiveSubs,
		"auto_persisted_subdomains": persisted,
	}, nil
}

// --- 4. Direct Origin-IP Confirmation Behind CDN/WAF (hakoriginfinder style) ---

func extractHTMLTitle(body string) string {
	m := htmlTitleRe.FindStringSubmatch(body)
	if len(m) < 2 {
		return ""
	}
	t := strings.Join(strings.Fields(strings.TrimSpace(m[1])), " ")
	if len(t) > 120 {
		t = t[:120]
	}
	return t
}

func detectCDNFromHeadersOrCNAME(hdr http.Header, cnames []string) (bool, string) {
	for _, cn := range cnames {
		low := strings.ToLower(cn)
		for _, hint := range cdnCNAMEHints {
			if strings.Contains(low, hint) {
				return true, hint
			}
		}
	}
	if hdr != nil {
		for _, k := range cdnHeaderKeys {
			if hdr.Get(k) != "" {
				return true, k
			}
		}
		srv := strings.ToLower(hdr.Get("Server"))
		for _, hint := range []string{"cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "vercel", "netlify"} {
			if strings.Contains(srv, hint) {
				return true, hint
			}
		}
	}
	return false, ""
}

func compareOriginResponse(baselineStatus int, baselineTitle string, baselineLen int, candStatus int, candTitle string, candLen int) (bool, string) {
	if candStatus != baselineStatus {
		return false, "status_mismatch"
	}
	if baselineTitle != "" && strings.EqualFold(baselineTitle, candTitle) {
		return true, "matching_status_and_title"
	}
	if baselineLen > 200 {
		diff := candLen - baselineLen
		if diff < 0 {
			diff = -diff
		}
		if diff*100 <= baselineLen*15 {
			return true, "matching_status_and_body_length_within_15pct"
		}
	}
	return false, "content_mismatch"
}

func (s *Server) reconActionOriginCheck(ctx context.Context, taskID int64, domain string, candidateIPs []string) (map[string]any, error) {
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
	if domain == "" || len(candidateIPs) == 0 {
		return nil, errors.New("root_domain and hosts (candidate_ips) are required for action=origin_check")
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
		if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, domain); err != nil || !ok {
			return nil, fmt.Errorf("domain %q is outside authorized task scope", domain)
		}
	}
	baseURL := "https://" + domain + "/"
	if err := netguard.Policy(baseURL); err != nil {
		return nil, err
	}
	// Route baseline & origin probes through the task's proxy (per-task WARP Gateway
	// or capture proxy) so Gateway-only targets never leak raw VPS egress, while
	// allowing custom SNI on raw-IP TLS handshakes.
	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)
	ua := s.taskUserAgent(taskID)
	if tr, ok := client.Transport.(*http.Transport); ok {
		cloned := tr.Clone()
		if cloned.TLSClientConfig == nil {
			cloned.TLSClientConfig = &tls.Config{}
		}
		cloned.TLSClientConfig.InsecureSkipVerify = true
		client.Transport = cloned
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("baseline fetch %s: %w", baseURL, err)
	}
	baseBody, _ := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	_ = resp.Body.Close()
	baseTitle := sanitizeUntrustedShortText(extractHTMLTitle(string(baseBody)))
	isCDN, cdnVendor := detectCDNFromHeadersOrCNAME(resp.Header, nil)

	var confirmed []map[string]any
	var checked int
	for _, rawIP := range candidateIPs {
		if checked >= 15 || ctx.Err() != nil {
			break
		}
		ip := net.ParseIP(strings.TrimSpace(rawIP))
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		checked++
		ipURL := "https://" + ip.String() + "/"
		ipClient := s.buildWorkbenchHTTPClient(taskID, nil, false, 8*time.Second)
		if tr, ok := ipClient.Transport.(*http.Transport); ok {
			cloned := tr.Clone()
			if cloned.TLSClientConfig == nil {
				cloned.TLSClientConfig = &tls.Config{}
			}
			cloned.TLSClientConfig.ServerName = domain
			cloned.TLSClientConfig.InsecureSkipVerify = true
			ipClient.Transport = cloned
		}
		creq, cerr := http.NewRequestWithContext(ctx, http.MethodGet, ipURL, nil)
		if cerr != nil {
			continue
		}
		creq.Host = domain
		creq.Header.Set("User-Agent", ua)
		cresp, derr := ipClient.Do(creq)
		if derr != nil {
			continue
		}
		cBody, _ := io.ReadAll(io.LimitReader(cresp.Body, 128<<10))
		_ = cresp.Body.Close()
		cCDN, _ := detectCDNFromHeadersOrCNAME(cresp.Header, nil)
		cTitle := sanitizeUntrustedShortText(extractHTMLTitle(string(cBody)))
		matched, reason := compareOriginResponse(resp.StatusCode, baseTitle, len(baseBody), cresp.StatusCode, cTitle, len(cBody))
		if matched && !cCDN {
			confirmed = append(confirmed, map[string]any{
				"ip":         ip.String(),
				"domain":     domain,
				"verdict":    "DIRECT_ORIGIN_CONFIRMED",
				"reason":     reason,
				"status":     cresp.StatusCode,
				"title":      cTitle,
				"body_bytes": len(cBody),
			})
		}
	}
	return map[string]any{
		"action":           "origin_check",
		"domain":           domain,
		"baseline_status":  resp.StatusCode,
		"baseline_title":   baseTitle,
		"baseline_cdn":     isCDN,
		"cdn_vendor":       cdnVendor,
		"ips_checked":      checked,
		"confirmed_origin": confirmed,
	}, nil
}

// --- 5. Odd-One-Out + Haddix Heat-Map Pure Asset Ranking Engine -------------

type assetRankInput struct {
	URL        string
	Host       string
	Port       int
	Status     int
	Title      string
	Server     string
	BodyBytes  int
	CDNFronted bool
	CDNVendor  string
	Source     string // permute | thc | chaos | vhost | gtm | csp | asset
}

type rankedAssetItem struct {
	URL           string   `json:"url"`
	Host          string   `json:"host"`
	Status        int      `json:"status"`
	Title         string   `json:"title,omitempty"`
	Server        string   `json:"server,omitempty"`
	BodyBytes     int      `json:"body_bytes"`
	CDNFronted    bool     `json:"cdn_fronted"`
	CDNVendor     string   `json:"cdn_vendor,omitempty"`
	ClusterSize   int      `json:"cluster_size"`
	IsOddOneOut   bool     `json:"is_odd_one_out"`
	RaritySignals []string `json:"rarity_signals,omitempty"`
	PriorityScore int      `json:"priority_score"`
	Source        string   `json:"source,omitempty"`
}

func assetFingerprintClusterKey(a assetRankInput) string {
	// Bucket body length to ±512B so dynamic CSRF nonces/timestamps still collapse together.
	bucket := a.BodyBytes / 512
	normTitle := strings.ToLower(strings.TrimSpace(a.Title))
	normSrv := strings.ToLower(strings.TrimSpace(a.Server))
	return fmt.Sprintf("%d|%s|%s|%d", a.Status, normTitle, normSrv, bucket)
}

func rankAssetSnapshots(items []assetRankInput) (ranked []rankedAssetItem, collapsedClusters []map[string]any) {
	byCluster := map[string][]assetRankInput{}
	for _, it := range items {
		k := assetFingerprintClusterKey(it)
		byCluster[k] = append(byCluster[k], it)
	}
	highHeatKeywords := []string{
		"swagger", "openapi", "graphql", "graphiql", "actuator", "jenkins", "argocd",
		"grafana", "kibana", "admin", "internal", "staging", "stg", "dev", "uat", "qa",
		"preprod", "legacy", "b2b", "partner", "portal", "console", "upload", "sso", "oauth", "auth", "api",
	}
	trapPrefixes := []string{"www.", "blog.", "docs.", "status.", "help.", "support.", "careers.", "marketing.", "cdn.", "static."}

	for key, group := range byCluster {
		sort.Slice(group, func(i, j int) bool { return group[i].Host < group[j].Host })
		rep := group[0]
		size := len(group)
		score := 40
		var signals []string
		isOdd := size == 1
		if isOdd {
			score += 25
			signals = append(signals, "odd_one_out_singleton")
		} else if size >= 3 {
			score -= 20 + min(size*2, 30)
			signals = append(signals, fmt.Sprintf("template_cluster_x%d", size))
			collapsedClusters = append(collapsedClusters, map[string]any{
				"cluster_key":    key,
				"size":           size,
				"representative": rep.URL,
				"title":          rep.Title,
				"status":         rep.Status,
			})
		}
		if !rep.CDNFronted {
			score += 20
			signals = append(signals, "direct_non_cdn_origin")
		}
		if rep.Port != 0 && rep.Port != 80 && rep.Port != 443 {
			score += 30
			signals = append(signals, fmt.Sprintf("non_standard_port_%d", rep.Port))
		}
		if rep.Status == 401 || rep.Status == 403 {
			score += 12
			signals = append(signals, fmt.Sprintf("auth_gated_%d", rep.Status))
		} else if rep.Status >= 200 && rep.Status < 300 {
			score += 10
		}
		lowMix := strings.ToLower(rep.Host + " " + rep.Title + " " + rep.Server)
		matchedHeat := 0
		for _, kw := range highHeatKeywords {
			if strings.Contains(lowMix, kw) {
				matchedHeat++
				if matchedHeat <= 3 {
					signals = append(signals, "heat:"+kw)
				}
			}
		}
		score += min(matchedHeat, 4) * 10
		for _, tp := range trapPrefixes {
			if strings.HasPrefix(strings.ToLower(rep.Host), tp) {
				score -= 35
				signals = append(signals, "saturated_frontdoor")
				break
			}
		}
		if rep.Source == "permute" || rep.Source == "vhost" || rep.Source == "gtm" || rep.Source == "csp" {
			score += 15
			signals = append(signals, "non_ct_source:"+rep.Source)
		}
		ranked = append(ranked, rankedAssetItem{
			URL:           rep.URL,
			Host:          rep.Host,
			Status:        rep.Status,
			Title:         rep.Title,
			Server:        rep.Server,
			BodyBytes:     rep.BodyBytes,
			CDNFronted:    rep.CDNFronted,
			CDNVendor:     rep.CDNVendor,
			ClusterSize:   size,
			IsOddOneOut:   isOdd,
			RaritySignals: signals,
			PriorityScore: score,
			Source:        rep.Source,
		})
	}
	sort.Slice(ranked, func(i, j int) bool {
		if ranked[i].PriorityScore != ranked[j].PriorityScore {
			return ranked[i].PriorityScore > ranked[j].PriorityScore
		}
		return ranked[i].Host < ranked[j].Host
	})
	return ranked, collapsedClusters
}

func (s *Server) reconActionRankAssets(ctx context.Context, taskID int64, hosts []string) (map[string]any, error) {
	// If hosts not supplied, load up to 40 authorized live/unprobed hosts from task assets.
	candSet := map[string]bool{}
	var targets []string
	addTarget := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if !strings.HasPrefix(strings.ToLower(raw), "http://") && !strings.HasPrefix(strings.ToLower(raw), "https://") {
			raw = "https://" + raw
		}
		if !candSet[raw] && len(targets) < 40 {
			candSet[raw] = true
			targets = append(targets, raw)
		}
	}
	for _, h := range hosts {
		addTarget(h)
	}
	if len(targets) == 0 && taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.QueryContext(ctx, `
SELECT COALESCE(NULLIF(a.url,''), a.domain)
FROM task_asset_links l JOIN assets a ON a.id = l.asset_id
WHERE l.task_id = $1 AND a.type IN ('service','subdomain','root_domain')
  AND COALESCE(NULLIF(a.url,''), a.domain) <> ''
ORDER BY a.id DESC LIMIT 40`, taskID)
		if err == nil {
			for rows.Next() {
				var v string
				if rows.Scan(&v) == nil {
					addTarget(v)
				}
			}
			rows.Close()
		}
	}
	if len(targets) == 0 {
		return nil, errors.New("no hosts provided and no task assets found to rank")
	}

	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 8*time.Second)
	ua := s.taskUserAgent(taskID)
	var (
		snapsMu sync.Mutex
		snaps   []assetRankInput
		wg      sync.WaitGroup
		sem     = make(chan struct{}, 6)
	)
	for _, uStr := range targets {
		if ctx.Err() != nil {
			break
		}
		u, err := url.Parse(uStr)
		if err != nil || u.Hostname() == "" || netguard.Policy(uStr) != nil {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, host); aerr != nil || !ok {
				continue
			}
		}
		wg.Add(1)
		go func(targetURL, targetHost string, parsed *url.URL) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
			if rerr != nil {
				return
			}
			req.Header.Set("User-Agent", ua)
			resp, derr := client.Do(req)
			if derr != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
			_ = resp.Body.Close()
			isCDN, cdnVendor := detectCDNFromHeadersOrCNAME(resp.Header, nil)
			port := 443
			if parsed.Scheme == "http" {
				port = 80
			}
			if ps := parsed.Port(); ps != "" {
				if p, perr := strconv.Atoi(ps); perr == nil {
					port = p
				}
			}
			snapsMu.Lock()
			snaps = append(snaps, assetRankInput{
				URL:        targetURL,
				Host:       targetHost,
				Port:       port,
				Status:     resp.StatusCode,
				Title:      sanitizeUntrustedShortText(extractHTMLTitle(string(body))),
				Server:     resp.Header.Get("Server"),
				BodyBytes:  len(body),
				CDNFronted: isCDN,
				CDNVendor:  cdnVendor,
				Source:     "asset",
			})
			snapsMu.Unlock()
		}(uStr, host, u)
	}
	wg.Wait()
	ranked, collapsed := rankAssetSnapshots(snaps)
	var topOdd []rankedAssetItem
	for _, r := range ranked {
		if r.IsOddOneOut && len(topOdd) < 15 {
			topOdd = append(topOdd, r)
		}
	}
	svcObs := make([]reconServiceObservation, 0, len(snaps))
	for _, snap := range snaps {
		if snap.URL == "" || snap.Status <= 0 {
			continue
		}
		sc := snap.Status
		cl := int64(snap.BodyBytes)
		var techs []string
		if snap.Server != "" {
			techs = append(techs, snap.Server)
		}
		if snap.CDNVendor != "" {
			techs = append(techs, snap.CDNVendor)
		}
		svcObs = append(svcObs, reconServiceObservation{
			URL:           snap.URL,
			StatusCode:    &sc,
			ContentLength: &cl,
			PageTitle:     snap.Title,
			Technologies:  techs,
		})
	}
	persistedSvcs := autoPersistReconHTTPServices(s.reconAssetStoreForTask(taskID), taskID, svcObs)

	return map[string]any{
		"action":                      "rank_assets",
		"hosts_fingerprinted":         len(snaps),
		"top_odd_one_out_gems":        topOdd,
		"ranked_portfolio":            ranked,
		"collapsed_template_clusters": collapsed,
		"auto_persisted_services":     persistedSvcs,
	}, nil
}

// buildMultiLevelNamespacePermutations generates 2nd/3rd-level permutations inside
// discovered sub-namespaces (e.g. "api.cloudcctv.uplus.co.kr" -> "dev.cloudcctv.uplus.co.kr",
// "stg.cloudcctv.uplus.co.kr", "admin.cloudcctv.uplus.co.kr") that 1-level prefix lists miss.
func buildMultiLevelNamespacePermutations(rootDomain string, seeds []string, capLimit int) []string {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootLow == "" {
		return nil
	}
	suffix := "." + rootLow
	namespaces := map[string]bool{}
	for _, s := range seeds {
		s = strings.ToLower(strings.TrimSpace(s))
		if !strings.HasSuffix(s, suffix) {
			continue
		}
		left := strings.TrimSuffix(s, suffix)
		parts := strings.Split(left, ".")
		if len(parts) >= 2 {
			// Take the right-most sub-namespace (e.g. "cloudcctv" from "api.cloudcctv.uplus.co.kr").
			ns := parts[len(parts)-1] + suffix
			if len(parts[len(parts)-1]) >= 2 {
				namespaces[ns] = true
			}
		}
	}
	envTokens := []string{"dev", "stg", "staging", "qa", "uat", "int", "internal", "admin", "api", "v2", "legacy", "preprod"}
	seen := map[string]bool{}
	var out []string
	for ns := range namespaces {
		for _, tok := range envTokens {
			cand := tok + "." + ns
			if !seen[cand] {
				seen[cand] = true
				out = append(out, cand)
				if capLimit > 0 && len(out) >= capLimit {
					sort.Strings(out)
					return out
				}
			}
		}
	}
	sort.Strings(out)
	return out
}

// --- 13. ZoomEye Hidden-Asset Discovery (ported from tools/zoomeye_recon.py, two tiers) ---

// ZoomEye runs two access tiers. The official REST API (api.zoomeye.ai, API-KEY
// header, POST /v2/search with a base64 dork) is the supported path when a
// zoomeye_api_key is configured. The free web endpoint (www.zoomeye.ai/api/search)
// works without a key at 10 requests/minute, optionally raised to 50-result pages
// by a browser Cube-Authorization JWT. Both are passive third-party intel
// sources: queries read ZoomEye's stored scan data and never touch the target.
const (
	zoomEyeAPIBaseURL   = "https://api.zoomeye.ai"
	zoomEyeWebBaseURL   = "https://www.zoomeye.ai"
	zoomEyeUserAgent    = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	zoomEyeRequestDelay = 6500 * time.Millisecond
	zoomEyeSoftBudget   = 4 * time.Minute
)

func (s *Server) zoomEyeJWT() string {
	if v := strings.TrimSpace(os.Getenv("ZE_JWT")); v != "" {
		return v
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, _, _ := s.m.pg.GetSetting("zoomeye_jwt"); v != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func (s *Server) zoomEyeAPIKey() string {
	if v := strings.TrimSpace(os.Getenv("ZOOMEYE_API_KEY")); v != "" {
		return v
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, _, _ := s.m.pg.GetSetting("zoomeye_api_key"); v != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// zoomEyeClient is a rate-limited ZoomEye client. Tier and auth travel only in
// headers and are never included in errors. baseURL is overridden in tests.
type zoomEyeClient struct {
	http    *http.Client
	jwt     string
	apiKey  string
	baseURL string
	mu      sync.Mutex
	last    time.Time
	calls   int
}

func newZoomEyeClient(jwt, apiKey string) *zoomEyeClient {
	return &zoomEyeClient{
		http:    &http.Client{Timeout: 45 * time.Second},
		jwt:     jwt,
		apiKey:  apiKey,
		baseURL: zoomEyeWebBaseURL,
	}
}

// throttle paces requests and returns the wait already applied.
func (z *zoomEyeClient) throttle(ctx context.Context) error {
	z.mu.Lock()
	wait := time.Duration(0)
	if !z.last.IsZero() {
		wait = zoomEyeRequestDelay - time.Since(z.last)
	}
	z.last = time.Now()
	z.calls++
	z.mu.Unlock()
	if wait > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return nil
}

// parseBody decodes one ZoomEye JSON response. A non-JSON body still returns a
// map so status handling can classify it.
func parseZoomEyeBody(raw []byte) map[string]any {
	var parsed map[string]any
	if json.Unmarshal(raw, &parsed) != nil || parsed == nil {
		parsed = map[string]any{}
	}
	return parsed
}

// getWeb performs one throttled free-web-endpoint GET, retrying 429 twice and
// honoring the body's retry_after. An expired JWT (401/403) degrades the whole
// action to anonymous instead of failing it: the credential is dropped once and
// every later request goes out without it.
func (z *zoomEyeClient) getWeb(ctx context.Context, path string, query url.Values) (map[string]any, error) {
	for attempt := 0; ; attempt++ {
		if err := z.throttle(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, z.baseURL+path+"?"+query.Encode(), nil)
		if err != nil {
			return nil, fmt.Errorf("zoomeye: build request: %w", err)
		}
		req.Header.Set("User-Agent", zoomEyeUserAgent)
		req.Header.Set("Accept", "application/json")
		if z.jwt != "" {
			req.Header.Set("Cube-Authorization", z.jwt)
		}
		resp, err := z.http.Do(req)
		if err != nil {
			return nil, fmt.Errorf("zoomeye: request: %w", err)
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		parsed := parseZoomEyeBody(raw)
		switch {
		case (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) && z.jwt != "":
			// Expired or rejected browser JWT: fail open to anonymous.
			z.jwt = ""
			attempt = 0
			continue
		case resp.StatusCode == http.StatusTooManyRequests || parsed["code"] == float64(429):
			if attempt < 2 {
				retry := 6 * time.Second
				if d, ok := parsed["details"].(map[string]any); ok {
					if ra, ok2 := d["retry_after"].(float64); ok2 && ra > 0 {
						retry = time.Duration(ra) * time.Second
					}
				}
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-time.After(retry + time.Second):
				}
				continue
			}
			return nil, errors.New("zoomeye: rate limited (HTTP 429) after retries; anonymous is capped at 10 requests/minute")
		case resp.StatusCode != 200:
			return nil, fmt.Errorf("zoomeye: HTTP %d", resp.StatusCode)
		}
		return parsed, nil
	}
}

// searchV2 calls the official REST API: POST /v2/search with the dork base64
// encoded. code 60000 is success; anything else is an error carrying the
// server's message. pagesize is capped at 100 per call by policy, not by the
// documented API maximum, so one action cannot pull a whole plan's quota.
func (z *zoomEyeClient) searchV2(ctx context.Context, dork string, page, pageSize int) (list []map[string]any, total int64, err error) {
	if err := z.throttle(ctx); err != nil {
		return nil, 0, err
	}
	qb := base64.StdEncoding.EncodeToString([]byte(dork))
	body, _ := json.Marshal(map[string]any{
		"qbase64":  qb,
		"page":     page,
		"pagesize": pageSize,
		"sub_type": "web",
		"fields":   "ip,port,domain,url,title,update_time",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, z.baseURL+"/v2/search", bytes.NewReader(body))
	if err != nil {
		return nil, 0, fmt.Errorf("zoomeye: build v2 request: %w", err)
	}
	req.Header.Set("API-KEY", z.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", zoomEyeUserAgent)
	resp, err := z.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("zoomeye: v2 request: %w", err)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	_ = resp.Body.Close()
	parsed := parseZoomEyeBody(raw)
	code, _ := parsed["code"].(float64)
	if resp.StatusCode == http.StatusTooManyRequests || code == 429 {
		return nil, 0, errors.New("zoomeye: REST API rate limited (429)")
	}
	if resp.StatusCode != 200 || code != 60000 {
		msg, _ := parsed["message"].(string)
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return nil, 0, fmt.Errorf("zoomeye: REST API error: %s", msg)
	}
	data, _ := parsed["data"].(map[string]any)
	if data == nil {
		return nil, 0, errors.New("zoomeye: REST API response has no data object")
	}
	if t, ok := data["total"].(float64); ok {
		total = int64(t)
	}
	items, _ := data["list"].([]any)
	for _, it := range items {
		if m, ok := it.(map[string]any); ok {
			list = append(list, m)
		}
	}
	return list, total, nil
}

// zoomEyeNormHost normalizes one candidate hostname: strip scheme/userinfo/port/
// wildcard, lowercase, drop trailing dot. Bare IPv6 literals are not subdomain
// assets and return "".
func zoomEyeNormHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	h = strings.TrimSuffix(h, ".")
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexAny(h, "/?#"); i >= 0 {
		h = h[:i]
	}
	if i := strings.LastIndex(h, "@"); i >= 0 {
		h = h[i+1:]
	}
	if strings.HasPrefix(h, "[") {
		return ""
	}
	if i := strings.LastIndex(h, ":"); i >= 0 && strings.Count(h, ":") == 1 {
		h = h[:i]
	}
	h = strings.TrimPrefix(h, "*.")
	if h == "" || strings.ContainsAny(h, " \t\r\n") || !strings.Contains(h, ".") {
		return ""
	}
	return h
}

func zoomEyeUnder(h, apex string) bool {
	return h == apex || strings.HasSuffix(h, "."+apex)
}

var (
	zoomEyeWildRegexTmpl = `(?i)\*\.((?:[a-z0-9_-]+\.)*%s)\b`
	zoomEyeHostRegexTmpl = `(?i)\b(?:[a-z0-9_-]+\.)*%s\b`
)

// zoomEyeExtractNames pulls in-apex hostnames and wildcard apexes out of one
// free-text record field (SSL cert, headers, body, title, domains list).
func zoomEyeExtractNames(value any, apex string) (names, wildcards []string) {
	if value == nil {
		return nil, nil
	}
	var text string
	switch v := value.(type) {
	case string:
		text = v
	case []any:
		parts := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				parts = append(parts, s)
			}
		}
		text = strings.Join(parts, " ")
	default:
		raw, _ := json.Marshal(value)
		text = string(raw)
	}
	if text == "" {
		return nil, nil
	}
	escaped := regexp.QuoteMeta(apex)
	wildRe := regexp.MustCompile(fmt.Sprintf(zoomEyeWildRegexTmpl, escaped))
	hostRe := regexp.MustCompile(fmt.Sprintf(zoomEyeHostRegexTmpl, escaped))
	seenN, seenW := map[string]bool{}, map[string]bool{}
	for _, m := range wildRe.FindAllStringSubmatch(text, 200) {
		h := zoomEyeNormHost(m[1])
		if h != "" && !seenW[h] {
			seenW[h] = true
			wildcards = append(wildcards, h)
		}
	}
	text = wildRe.ReplaceAllString(text, " ")
	for _, raw := range hostRe.FindAllString(text, 400) {
		h := zoomEyeNormHost(raw)
		if h == "" || !zoomEyeUnder(h, apex) || seenN[h] {
			continue
		}
		seenN[h] = true
		names = append(names, h)
	}
	return names, wildcards
}

// zoomEyeRowSite pulls the host out of one search row across both tiers: the
// web endpoint names it "site", REST v2 web rows carry "domain" or "url".
func zoomEyeRowSite(rec map[string]any) string {
	for _, key := range []string{"site", "domain", "url"} {
		if v, ok := rec[key].(string); ok && strings.TrimSpace(v) != "" {
			if h := zoomEyeNormHost(v); h != "" {
				return h
			}
		}
	}
	return ""
}

// reconActionZoomEyeLookup discovers in-apex hosts from ZoomEye. With a
// zoomeye_api_key it queries the official REST API (pages of 100, sub_type=web);
// otherwise the free web endpoint (pages of 10, or 50 with a browser JWT). Each
// result's qid is walked through /api/search_info to mine SSL SAN, headers,
// bodies and titles for extra in-apex hosts. Novel in-scope hosts are classified
// against the task's authorized scope and auto-persisted.
func (s *Server) reconActionZoomEyeLookup(ctx context.Context, taskID int64, rootDomain string, customDorks []string, includeNewChanges bool, maxPages, maxDetail int) (map[string]any, error) {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootLow == "" {
		return nil, errors.New("root_domain is required for action=zoomeye_lookup")
	}
	if maxPages <= 0 {
		maxPages = 1
	}
	if maxPages > 5 {
		maxPages = 5
	}
	if maxDetail <= 0 {
		maxDetail = 10
	}
	if maxDetail > 30 {
		maxDetail = 30
	}
	apiKey := s.zoomEyeAPIKey()
	jwt := ""
	if apiKey == "" {
		jwt = s.zoomEyeJWT()
	}
	ze := newZoomEyeClient(jwt, apiKey)
	deadline := time.Now().Add(zoomEyeSoftBudget)
	mode := "web_anonymous"
	pageSize := 10
	switch {
	case apiKey != "":
		mode = "rest_v2"
		ze.baseURL = zoomEyeAPIBaseURL
		pageSize = 100
	case jwt != "":
		mode = "web_jwt"
		pageSize = 50
	}

	type zoomQuery struct{ label, dork string }
	queries := []zoomQuery{
		{"exact", fmt.Sprintf(`domain=%q`, rootLow)},
		{"wildcard", fmt.Sprintf(`domain=%q`, "*."+rootLow)},
	}
	if includeNewChanges {
		queries = append(queries,
			zoomQuery{"new", fmt.Sprintf(`IS_NEW=true && domain=%q`, rootLow)},
			zoomQuery{"changed", fmt.Sprintf(`IS_CHANGED=true && domain=%q`, rootLow)},
		)
	}
	for i, d := range customDorks {
		if d = strings.TrimSpace(d); d != "" {
			queries = append(queries, zoomQuery{fmt.Sprintf("dork%d", i+1), d})
		}
	}

	knownHosts := map[string]bool{rootLow: true}
	prov := map[string][]string{}
	wildcards := map[string]bool{}
	related := map[string]bool{}
	var qids []string
	seenQID := map[string]bool{}
	var engineErrors []string
	searchRows := 0
	var truncatedQueries []string

	note := func(host, source string) {
		host = zoomEyeNormHost(host)
		if host == "" {
			return
		}
		if !zoomEyeUnder(host, rootLow) {
			if len(related) < 100 {
				related[host] = true
			}
			return
		}
		if !knownHosts[host] {
			knownHosts[host] = true
		}
		if len(prov[host]) < 8 {
			prov[host] = append(prov[host], source)
		}
	}

	collectQIDs := func(recs []map[string]any) {
		for _, rec := range recs {
			if q, ok := rec["qid"].(string); ok && q != "" && !seenQID[q] {
				seenQID[q] = true
				qids = append(qids, q)
			}
		}
	}

	for _, q := range queries {
		if ctx.Err() != nil || time.Now().After(deadline) {
			break
		}
		seenRows := 0
		total := int64(-1)
		for page := 1; page <= maxPages; page++ {
			var recs []map[string]any
			if apiKey != "" {
				list, t, err := ze.searchV2(ctx, q.dork, page, pageSize)
				if err != nil {
					engineErrors = append(engineErrors, q.label+": "+err.Error())
					break
				}
				recs, total = list, t
			} else {
				qv := url.Values{}
				qv.Set("q", q.dork)
				qv.Set("t", "web")
				qv.Set("page", strconv.Itoa(page))
				qv.Set("pageSize", strconv.Itoa(pageSize))
				res, err := ze.getWeb(ctx, "/api/search", qv)
				if err != nil {
					engineErrors = append(engineErrors, q.label+": "+err.Error())
					break
				}
				anyList, _ := res["matches"].([]any)
				for _, it := range anyList {
					if m, ok := it.(map[string]any); ok {
						recs = append(recs, m)
					}
				}
				if t, ok := res["total"].(float64); ok {
					total = int64(t)
				}
			}
			if len(recs) == 0 {
				break
			}
			for _, rec := range recs {
				searchRows++
				if site := zoomEyeRowSite(rec); site != "" {
					note(site, q.label)
				}
			}
			collectQIDs(recs)
			seenRows += len(recs)
			if len(recs) < pageSize {
				break
			}
		}
		// The listing is complete only when every reported row was read; a short
		// read commits nothing silently, it is named in the result.
		if total > 0 && int64(seenRows) < total {
			truncatedQueries = append(truncatedQueries, fmt.Sprintf("%s: %d of %d rows", q.label, seenRows, total))
		}
	}

	// qid detail graph (web tier only; REST v2 rows already carry the fields).
	detailCalls := 0
	seenDetail := map[string]bool{}
	if apiKey == "" {
		for _, qid := range qids {
			if detailCalls >= maxDetail || ctx.Err() != nil || time.Now().After(deadline) {
				break
			}
			if seenDetail[qid] {
				continue
			}
			seenDetail[qid] = true
			detailCalls++
			qv := url.Values{}
			qv.Set("qid", qid)
			res, err := ze.getWeb(ctx, "/api/search_info", qv)
			if err != nil {
				engineErrors = append(engineErrors, "detail: "+err.Error())
				continue
			}
			anyList, _ := res["matches"].([]any)
			if len(anyList) == 0 {
				continue
			}
			rec, _ := anyList[0].(map[string]any)
			if rec == nil {
				continue
			}
			for _, field := range []string{"domains", "ssl", "headers", "header", "body", "body_moved", "title", "title_list"} {
				names, wilds := zoomEyeExtractNames(rec[field], rootLow)
				for _, w := range wilds {
					wildcards[w] = true
				}
				for _, h := range names {
					note(h, "detail:"+field)
				}
			}
		}
	}

	// Classify against the task's authorized scope and known assets.
	inScope := make([]string, 0, len(knownHosts))
	for h := range knownHosts {
		if h != rootLow && zoomEyeUnder(h, rootLow) {
			inScope = append(inScope, h)
		}
	}
	sort.Strings(inScope)
	knownAssets := map[string]bool{}
	if taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, qerr := s.m.pg.QueryContext(ctx, `
SELECT DISTINCT lower(COALESCE(a.domain,'')) FROM task_asset_links l
JOIN assets a ON a.id = l.asset_id WHERE l.task_id = $1 AND a.domain <> ''`, taskID)
		if qerr == nil {
			for rows.Next() {
				var d string
				if rows.Scan(&d) == nil && d != "" {
					knownAssets[d] = true
				}
			}
			rows.Close()
		}
	}
	var novelInScope, existingInScope, passiveOther []string
	for _, h := range inScope {
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); aerr != nil || !ok {
				if len(passiveOther) < 100 {
					passiveOther = append(passiveOther, h)
				}
				continue
			}
		}
		if knownAssets[h] {
			existingInScope = append(existingInScope, h)
		} else {
			novelInScope = append(novelInScope, h)
		}
	}
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(novelInScope))
	if len(novelInScope) > 300 {
		novelInScope = novelInScope[:300]
	}

	wildList := make([]string, 0, len(wildcards))
	for w := range wildcards {
		wildList = append(wildList, w)
	}
	sort.Strings(wildList)
	relatedList := make([]string, 0, len(related))
	for r := range related {
		relatedList = append(relatedList, r)
	}
	sort.Strings(relatedList)

	tierNote := ""
	if mode != "rest_v2" {
		tierNote = "Free web tier: anonymous is capped at 10 requests/minute and 1 page per query. Add a zoomeye_api_key (official REST API, pages of 100) or zoomeye_jwt (50-result pages) in Settings for deeper coverage."
	}

	return map[string]any{
		"action":                     "zoomeye_lookup",
		"root_domain":                rootLow,
		"mode":                       mode,
		"queries":                    len(queries),
		"search_rows":                searchRows,
		"detail_calls":               detailCalls,
		"api_requests":               ze.calls,
		"truncated_queries":          truncatedQueries,
		"discovered_subdomains":      inScope,
		"novel_in_scope_hosts":       novelInScope,
		"already_known_count":        len(existingInScope),
		"wildcard_hosts":             wildList,
		"related_out_of_scope_hosts": relatedList,
		"errors":                     engineErrors,
		"note":                       tierNote,
		"auto_persisted_subdomains":  persisted,
	}, nil
}
