package server

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/netguard"
	"obsidra/requestpolicy"
)

const (
	wideScopeTriageToolName      = "wide_scope_triage"
	wideScopeHTTPXMaxOutputBytes = 8 << 20
)

var wideScopeCheckURL = func(ctx context.Context, rawURL string) error {
	allowHost, allowNets := browserReachAllowance(ctx)
	return netguard.CheckURLScoped(rawURL, allowHost, allowNets)
}

func (s *Server) wideScopeProxyForTask(taskID int64) (proxyURL, caPath string) {
	if s == nil || s.m == nil {
		return "", ""
	}
	if taskID > 0 {
		if addr, ca, ok := s.m.TaskProxy(taskID); ok && strings.TrimSpace(addr) != "" {
			return "http://" + strings.TrimSpace(addr), ca
		}
	}
	if tr := s.m.Traffic(); tr != nil && strings.TrimSpace(tr.ProxyAddr()) != "" {
		return s.captureProxyURLForTask(taskID, false), tr.CACertPath()
	}
	if gp := strings.TrimSpace(s.m.GlobalProxy()); gp != "" {
		return gp, ""
	}
	return "", ""
}

func buildWideScopeHTTPClient(proxyRaw, caCertPath string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}
	if proxyRaw != "" {
		if pu, err := url.Parse(proxyRaw); err == nil && pu.Host != "" {
			tr.Proxy = http.ProxyURL(pu)
			if caCertPath != "" {
				if pem, rerr := os.ReadFile(caCertPath); rerr == nil {
					pool, perr := x509.SystemCertPool()
					if perr != nil {
						pool = x509.NewCertPool()
					}
					if pool.AppendCertsFromPEM(pem) {
						tr.TLSClientConfig.RootCAs = pool
					}
				}
			}
		}
	}
	return &http.Client{
		Timeout:   6 * time.Second,
		Transport: tr,
	}
}

// WideScopeProbeResult holds one host's live HTTP fingerprint produced by
// httpx or the native Go fallback prober.
type WideScopeProbeResult struct {
	Host          string   `json:"host"`
	URL           string   `json:"url"`
	StatusCode    int      `json:"status_code"`
	ContentLength int64    `json:"content_length"`
	Title         string   `json:"title,omitempty"`
	Technologies  []string `json:"technologies,omitempty"`
	FaviconMMH3   string   `json:"favicon_mmh3,omitempty"`
	FinalURL      string   `json:"final_url,omitempty"`
	IP            string   `json:"ip,omitempty"`
	ClusterKey    string   `json:"cluster_key,omitempty"`
	Score         int      `json:"score"`
	Status        string   `json:"status,omitempty"`
	NoveltyTags   []string `json:"novelty_tags,omitempty"`
	TrapTags      []string `json:"trap_tags,omitempty"`
}

// WideScopeDuplicateCluster summarizes multiple hosts that returned an identical
// HTTP response fingerprint (parking page, default CDN 403/404, marketing clone).
type WideScopeDuplicateCluster struct {
	Fingerprint string   `json:"fingerprint"`
	Count       int      `json:"count"`
	SampleHosts []string `json:"sample_hosts"`
}

// WideScopeTriageOptions lets tests inject a custom HTTP client or disable httpx.
type WideScopeTriageOptions struct {
	Client       *http.Client
	DisableHTTPX bool
	Scheme       string // optional override for tests (e.g. "http"); default probes https then http
}

func (s *Server) wideScopeTools(options ...WideScopeTriageOptions) []actool.CoreTool {
	opts := WideScopeTriageOptions{}
	if len(options) > 0 {
		opts = options[0]
	}
	return []actool.CoreTool{s.toolWideScopeTriage(opts)}
}

func (s *Server) seedWideScopeTools() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["worker","planner"]`)
	for _, tool := range s.wideScopeTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=false WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[tools] %s: deferred=false update: %v", tool.Name(), err)
		}
	}
	const flag = "wide_scope_triage_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		ok1 := s.m.PG().AddAgentToToolBinding("worker", []string{wideScopeTriageToolName})
		ok2 := s.m.PG().AddAgentToToolBinding("planner", []string{wideScopeTriageToolName})
		if ok1 == nil && ok2 == nil {
			_ = s.m.PG().SetSetting(flag, "true")
		}
	}
}

func (s *Server) toolWideScopeTriage(opts WideScopeTriageOptions) actool.CoreTool {
	return wrTool(wideScopeTriageToolName,
		"Fast deterministic batch HTTP(S) triage across up to 80 in-scope hosts (httpx with native HTTP fallback). Persists live status, titles, tech stacks, and favicon hashes into assets, collapses duplicate parking/CDN/clone responses, and returns ranked unique custom-app candidates in one call.",
		objSchema(map[string]any{
			"hosts": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Optional list of in-scope hosts/URLs to probe (max 80). If omitted, automatically pulls unprobed high-priority hosts from this task's wide_scope_portfolio.",
			},
			"max_hosts": map[string]any{
				"type":        "integer",
				"minimum":     1,
				"maximum":     80,
				"default":     40,
				"description": "Maximum number of authorized hosts to probe in this batch (default 40, max 80).",
			},
			"timeout_seconds": map[string]any{
				"type":        "integer",
				"minimum":     5,
				"maximum":     60,
				"default":     25,
				"description": "Overall batch deadline in seconds (default 25, max 60).",
			},
		}),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Hosts          []string `json:"hosts"`
				MaxHosts       int      `json:"max_hosts"`
				TimeoutSeconds int      `json:"timeout_seconds"`
			}
			if len(bytes.TrimSpace(input)) > 0 {
				if err := json.Unmarshal(input, &args); err != nil {
					return actool.Errorf(fmt.Sprintf("invalid wide_scope_triage input: %v", err)), nil
				}
			}
			if args.MaxHosts <= 0 || args.MaxHosts > 80 {
				args.MaxHosts = 40
			}
			if args.TimeoutSeconds <= 0 || args.TimeoutSeconds > 60 {
				args.TimeoutSeconds = 25
			}
			taskID := agent.RunInfoFrom(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("wide_scope_triage requires an active task context"), nil
			}
			if s == nil || s.m == nil || s.m.PG() == nil {
				return actool.Errorf("database unavailable"), nil
			}

			candidates := args.Hosts
			if len(candidates) == 0 {
				portfolio, err := s.m.PG().ListWildcardHostPortfolio(ctx, taskID)
				if err != nil {
					return actool.Errorf(fmt.Sprintf("load portfolio: %v", err)), nil
				}
				if portfolio != nil {
					for _, u := range portfolio.UnprobedScoutCandidates {
						candidates = append(candidates, u.Authority)
					}
					for _, r := range portfolio.RankedAll {
						if !r.HasLiveService && r.Status != "low_ev_trap" && r.Status != "saturated" && r.Status != "blocked" {
							candidates = append(candidates, r.Authority)
						}
					}
				}
			}

			// Deduplicate, normalize, and fail-closed authorize every target host against task scope.
			as := s.m.Assets()
			seen := map[string]bool{}
			authorized := make([]string, 0, args.MaxHosts)
			rejected := make([]string, 0)
			for _, raw := range candidates {
				target := normalizeTriageTarget(raw)
				if target == "" {
					continue
				}
				hostOnly := extractTriageHostname(target)
				if hostOnly == "" || seen[hostOnly] {
					continue
				}
				seen[hostOnly] = true
				if as != nil {
					ok, err := as.TaskAllowsHostAuthorized(taskID, hostOnly)
					if err != nil || !ok {
						rejected = append(rejected, hostOnly)
						continue
					}
				}
				authorized = append(authorized, target)
				if len(authorized) >= args.MaxHosts {
					break
				}
			}

			if len(authorized) == 0 {
				return jsonResult(map[string]any{
					"probed":                0,
					"live":                  0,
					"rejected_out_of_scope": rejected,
					"note":                  "No unprobed authorized hosts available to triage.",
				})
			}

			probeCtx, cancel := context.WithTimeout(ctx, time.Duration(args.TimeoutSeconds)*time.Second)
			defer cancel()

			proxyURL, caPath := s.wideScopeProxyForTask(taskID)

			var results []WideScopeProbeResult
			engine := "go-http"
			if !opts.DisableHTTPX && opts.Client == nil && opts.Scheme == "" {
				if httpxBin, err := exec.LookPath("httpx"); err == nil && httpxBin != "" {
					if r, herr := runHTTPXBatch(probeCtx, httpxBin, authorized, proxyURL); herr == nil {
						results = r
						engine = "httpx"
					}
				}
			}
			if engine == "go-http" {
				goClient := opts.Client
				if goClient == nil && proxyURL != "" {
					goClient = buildWideScopeHTTPClient(proxyURL, caPath)
				}
				results = runGoHTTPBatch(probeCtx, goClient, opts.Scheme, authorized)
			}

			// Persist live HTTP services into PostgreSQL assets so subsequent
			// ListWildcardHostPortfolio and worker launches immediately have live tech/status.
			persisted := 0
			for i := range results {
				r := &results[i]
				if as != nil && r.URL != "" && r.StatusCode > 0 {
					sc := r.StatusCode
					cl := r.ContentLength
					if _, err := as.UpsertHTTPService(db.UpsertHTTPServiceReq{
						URL:           r.URL,
						Technologies:  r.Technologies,
						StatusCode:    &sc,
						ContentLength: &cl,
						PageTitle:     r.Title,
						FaviconMMH3:   r.FaviconMMH3,
						IP:            r.IP,
						TaskID:        taskID,
					}); err == nil {
						persisted++
					}
				}
				ws := db.WildcardHostScore{
					Authority:      r.Host,
					HasLiveService: r.StatusCode > 0,
					HTTPStatus:     r.StatusCode,
					Technologies:   r.Technologies,
					PageTitle:      r.Title,
				}
				db.ScoreWildcardHost(&ws)
				r.ClusterKey = ws.ClusterKey
				r.Score = ws.Score
				r.Status = ws.Status
				r.NoveltyTags = ws.NoveltyTags
				r.TrapTags = ws.TrapTags
			}

			uniqueRanked, dupClusters := clusterDuplicateProbeResponses(results)

			return jsonResult(map[string]any{
				"engine":                      engine,
				"probed":                      len(authorized),
				"live":                        len(results),
				"persisted_services":          persisted,
				"rejected_out_of_scope":       rejected,
				"unique_ranked_candidates":    uniqueRanked,
				"duplicate_response_clusters": dupClusters,
				"note":                        "Live services have been persisted into the task asset graph. Dispatch cheap tier=\"scout\" or deep intents onto the highest-scoring non-trap unique_ranked_candidates; skip duplicate_response_clusters.",
			})
		})
}

func normalizeTriageTarget(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			return u.Scheme + "://" + strings.ToLower(u.Host)
		}
		return ""
	}
	s = strings.ToLower(strings.TrimPrefix(strings.TrimSuffix(s, "/"), "*."))
	if strings.ContainsAny(s, " /\\*?@") {
		return ""
	}
	return s
}

func extractTriageHostname(target string) string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		if u, err := url.Parse(target); err == nil {
			return strings.ToLower(u.Hostname())
		}
		return ""
	}
	if host, _, ok := strings.Cut(target, ":"); ok {
		return strings.ToLower(host)
	}
	return strings.ToLower(target)
}

func runHTTPXBatch(ctx context.Context, httpxBin string, targets []string, proxyURL string) ([]WideScopeProbeResult, error) {
	args := []string{
		"-silent", "-json", "-no-color",
		"-status-code", "-title", "-tech-detect", "-content-length",
		"-follow-redirects", "-max-redirects", "3",
		"-favicon", "-timeout", "6", "-retries", "0", "-threads", "20",
	}
	if strings.TrimSpace(proxyURL) != "" {
		args = append(args, "-http-proxy", strings.TrimSpace(proxyURL))
	}
	cmd := exec.CommandContext(ctx, httpxBin, args...)
	cmd.Stdin = strings.NewReader(strings.Join(targets, "\n") + "\n")
	stdout := &limitedBuffer{limit: wideScopeHTTPXMaxOutputBytes}
	stderr := &limitedBuffer{limit: wideScopeHTTPXMaxOutputBytes}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	// httpx may return non-zero on partial timeout while still having valid JSONL lines on stdout.
	if err != nil && stdout.Len() == 0 {
		return nil, fmt.Errorf("httpx: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}

	var out []WideScopeProbeResult
	sc := bufio.NewScanner(bytes.NewReader(stdout.Bytes()))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var rec struct {
			URL           string   `json:"url"`
			Input         string   `json:"input"`
			Host          string   `json:"host"`
			StatusCode    int      `json:"status_code"`
			ContentLength int64    `json:"content_length"`
			Title         string   `json:"title"`
			Tech          []string `json:"tech"`
			Favicon       string   `json:"favicon"`
			FinalURL      string   `json:"final_url"`
		}
		if json.Unmarshal(line, &rec) != nil || rec.URL == "" {
			continue
		}
		host := extractTriageHostname(rec.URL)
		if host == "" {
			host = extractTriageHostname(rec.Input)
		}
		out = append(out, WideScopeProbeResult{
			Host:          host,
			URL:           rec.URL,
			StatusCode:    rec.StatusCode,
			ContentLength: rec.ContentLength,
			Title:         strings.TrimSpace(rec.Title),
			Technologies:  rec.Tech,
			FaviconMMH3:   strings.TrimSpace(rec.Favicon),
			FinalURL:      rec.FinalURL,
			IP:            rec.Host,
		})
	}
	return out, nil
}

var reHTMLTitle = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

func runGoHTTPBatch(ctx context.Context, client *http.Client, forceScheme string, targets []string) []WideScopeProbeResult {
	var localClient http.Client
	if client == nil {
		localClient = http.Client{
			Timeout: 6 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
		}
	} else {
		localClient = *client
	}
	prevRedirect := localClient.CheckRedirect
	localClient.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("too many redirects")
		}
		if err := wideScopeCheckURL(r.Context(), r.URL.String()); err != nil {
			return err
		}
		if prevRedirect != nil {
			return prevRedirect(r, via)
		}
		return nil
	}
	sem := make(chan struct{}, 16)
	var mu sync.Mutex
	var out []WideScopeProbeResult
	var wg sync.WaitGroup

	for _, tgt := range targets {
		wg.Add(1)
		go func(target string) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				return
			}
			urlsToTry := []string{}
			if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
				urlsToTry = append(urlsToTry, target)
			} else if forceScheme != "" {
				urlsToTry = append(urlsToTry, forceScheme+"://"+target)
			} else {
				urlsToTry = append(urlsToTry, "https://"+target, "http://"+target)
			}
			for _, u := range urlsToTry {
				if err := wideScopeCheckURL(ctx, u); err != nil {
					continue
				}
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
				if err != nil {
					continue
				}
				req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
				resp, err := localClient.Do(req)
				if err != nil {
					continue
				}
				body, _ := io.ReadAll(io.LimitReader(resp.Body, 32*1024))
				resp.Body.Close()
				cl := resp.ContentLength
				if cl < 0 {
					cl = int64(len(body))
				}
				title := ""
				if m := reHTMLTitle.FindSubmatch(body); len(m) == 2 {
					title = strings.TrimSpace(strings.Join(strings.Fields(string(m[1])), " "))
					if len(title) > 120 {
						title = title[:120]
					}
				}
				var techs []string
				if srv := strings.TrimSpace(resp.Header.Get("Server")); srv != "" {
					techs = append(techs, srv)
				}
				if xpb := strings.TrimSpace(resp.Header.Get("X-Powered-By")); xpb != "" {
					techs = append(techs, xpb)
				}
				bodyLow := strings.ToLower(string(body))
				for sig, label := range map[string]string{
					"wp-content": "WordPress",
					"/_next/":    "Next.js",
					"swagger-ui": "Swagger",
					"graphql":    "GraphQL",
					"phenom":     "Phenom People",
					"sitecore":   "Sitecore",
				} {
					if strings.Contains(bodyLow, sig) {
						techs = append(techs, label)
					}
				}
				finalURL := u
				if resp.Request != nil && resp.Request.URL != nil {
					finalURL = resp.Request.URL.String()
				}
				mu.Lock()
				out = append(out, WideScopeProbeResult{
					Host:          extractTriageHostname(u),
					URL:           u,
					StatusCode:    resp.StatusCode,
					ContentLength: cl,
					Title:         title,
					Technologies:  techs,
					FinalURL:      finalURL,
				})
				mu.Unlock()
				return
			}
		}(tgt)
	}
	wg.Wait()
	return out
}

// clusterDuplicateProbeResponses collapses hosts sharing the exact same
// (status, title, ~512B content-length bucket, favicon) fingerprint so 15 parked
// or default-CDN hosts don't crowd out unique custom applications.
func clusterDuplicateProbeResponses(results []WideScopeProbeResult) ([]WideScopeProbeResult, []WideScopeDuplicateCluster) {
	type grp struct {
		fp      string
		members []WideScopeProbeResult
	}
	groups := map[string]*grp{}
	for _, r := range results {
		lenBucket := r.ContentLength / 512
		fp := fmt.Sprintf("status=%d|title=%s|len~%d|fav=%s",
			r.StatusCode, strings.ToLower(strings.TrimSpace(r.Title)), lenBucket, r.FaviconMMH3)
		g := groups[fp]
		if g == nil {
			g = &grp{fp: fp}
			groups[fp] = g
		}
		g.members = append(g.members, r)
	}

	unique := make([]WideScopeProbeResult, 0, len(groups))
	var dups []WideScopeDuplicateCluster
	for _, g := range groups {
		sort.Slice(g.members, func(i, j int) bool {
			if g.members[i].Score != g.members[j].Score {
				return g.members[i].Score > g.members[j].Score
			}
			return g.members[i].Host < g.members[j].Host
		})
		unique = append(unique, g.members[0])
		if len(g.members) >= 2 {
			samples := make([]string, 0, min(len(g.members), 5))
			for i := 0; i < len(g.members) && i < 5; i++ {
				samples = append(samples, g.members[i].Host)
			}
			dups = append(dups, WideScopeDuplicateCluster{
				Fingerprint: g.fp,
				Count:       len(g.members),
				SampleHosts: samples,
			})
		}
	}
	sort.Slice(unique, func(i, j int) bool {
		if unique[i].Score != unique[j].Score {
			return unique[i].Score > unique[j].Score
		}
		return unique[i].Host < unique[j].Host
	})
	sort.Slice(dups, func(i, j int) bool {
		if dups[i].Count != dups[j].Count {
			return dups[i].Count > dups[j].Count
		}
		return dups[i].Fingerprint < dups[j].Fingerprint
	})
	return unique, dups
}
