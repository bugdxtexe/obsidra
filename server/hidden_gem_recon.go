package server

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/bits"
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

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/netguard"
	"obsidra/requestpolicy"
	"obsidra/runctx"
)

const hiddenGemReconToolName = "hidden_gem_recon"

var defaultNonStandardWebPorts = "8080,8443,8000,8008,8888,9000,9090,9443,3000,4000,5000,7001,7443,10443"

var defaultVhostPrefixes = []string{
	"admin", "internal", "staging", "stg", "dev", "qa", "uat", "preprod",
	"backoffice", "ops", "portal", "api-internal", "api-dev", "api-stg",
	"console", "grafana", "kibana", "swagger", "jenkins", "argocd",
	"legacy", "old", "beta", "v2", "partner", "b2b",
}

var defaultSpecPaths = []string{
	"/.well-known/openid-configuration",
	"/.well-known/jwks.json",
	"/swagger.json",
	"/swagger/v1/swagger.json",
	"/v2/api-docs",
	"/v3/api-docs",
	"/v3/api-docs/swagger-config",
	"/openapi.json",
	"/api/openapi.json",
	"/graphql",
	"/api/graphql",
	"/graphiql",
	"/actuator",
	"/actuator/env",
	"/actuator/mappings",
	"/actuator/health",
	"/actuator/heapdump",
	"/debug/vars",
	"/metrics",
	"/api/docs",
	"/.git/HEAD",
	"/robots.txt",
	"/sitemap.xml",
}

var (
	jsS3VhostRe      = regexp.MustCompile(`(?i)\b([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\b`)
	jsS3PathRe       = regexp.MustCompile(`(?i)(?:^|[^a-z0-9.\-])s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9\-\.]{1,61}[a-z0-9])\b`)
	ansiEscapeRe     = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]|\x1b[@-Z\\-_][0-?]*[ -/]*[@-~]|\x1b\([AB0-2]`)
	thcRateLimitRe   = regexp.MustCompile(`You can make (\d+)`)
	jsS3URIRe        = regexp.MustCompile(`(?i)\bs3://([a-z0-9][a-z0-9\-\.]{1,61}[a-z0-9])\b`)
	jsGCSBucketRe    = regexp.MustCompile(`(?i)(?:storage\.googleapis\.com/|gs://)([a-z0-9][a-z0-9._\-]{1,61}[a-z0-9])\b`)
	jsAzureBlobRe    = regexp.MustCompile(`(?i)\b([a-z0-9]{3,24})\.blob\.core\.windows\.net/([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])`)
	jsFirebaseRe     = regexp.MustCompile(`(?i)https://([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])\.firebaseio\.com\b`)
	jsRFC1918Re      = regexp.MustCompile(`\b(?:10\.(?:[0-9]{1,3}\.){2}[0-9]{1,3}|172\.(?:1[6-9]|2[0-9]|3[0-1])\.[0-9]{1,3}\.[0-9]{1,3}|192\.168\.[0-9]{1,3}\.[0-9]{1,3})\b`)
	jsHiddenRouteRe  = regexp.MustCompile(`["'](/[a-zA-Z0-9_/-]*(?:admin|internal|private|debug|manage|config|actuator|swagger|openapi|graphql|api/v[0-9]|backoffice)[a-zA-Z0-9_/-]*)["']`)
	bucketMissingSig = []string{
		"NoSuchBucket",
		"The specified bucket does not exist",
		"ContainerNotFound",
		"The specified container does not exist",
		"BucketNotFound",
	}
	takeoverBodySigs = []string{
		"NoSuchBucket",
		"There isn't a GitHub Pages site here",
		"Fastly error: unknown domain",
		"No such app",
		"The specified bucket does not exist",
		"ContainerNotFound",
		"404 Web Site not found",
		"Sorry, this shop is currently unavailable",
		"Repository not found",
	}
)

var takeoverCNAMESuffixes = []string{
	".s3.amazonaws.com", ".s3-website", ".cloudfront.net",
	".azurewebsites.net", ".cloudapp.azure.com", ".trafficmanager.net",
	".github.io", ".herokudns.com", ".herokuapp.com", ".fastly.net",
	".zendesk.com", ".pantheonsite.io", ".netlify.app", ".vercel.app",
	".myshopify.com", ".readme.io", ".bitbucket.io", ".surge.sh",
}

// shodanFaviconMMH3 computes the exact signed 32-bit MurmurHash3 value that
// Shodan (`http.favicon.hash:<val>`) and FOFA (`icon_hash="<val>"`) index:
// standard base64 with '\n' inserted every 76 characters plus a trailing '\n'
// (matching Python's codecs.encode(raw, "base64")).
func shodanFaviconMMH3(raw []byte) int32 {
	b64 := base64.StdEncoding.EncodeToString(raw)
	var wrapped bytes.Buffer
	for i := 0; i < len(b64); i += 76 {
		end := i + 76
		if end > len(b64) {
			end = len(b64)
		}
		wrapped.WriteString(b64[i:end])
		wrapped.WriteByte('\n')
	}
	return int32(murmurHash3_32(wrapped.Bytes(), 0))
}

// murmurHash3_32 implements standard MurmurHash3 x86 32-bit (Austin Appleby).
func murmurHash3_32(data []byte, seed uint32) uint32 {
	const (
		c1 uint32 = 0xcc9e2d51
		c2 uint32 = 0x1b873593
	)
	h1 := seed
	nblocks := len(data) / 4
	for i := 0; i < nblocks; i++ {
		k1 := binary.LittleEndian.Uint32(data[i*4:])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
		h1 = bits.RotateLeft32(h1, 13)
		h1 = h1*5 + 0xe6546b64
	}
	tail := data[nblocks*4:]
	var k1 uint32
	switch len(tail) {
	case 3:
		k1 ^= uint32(tail[2]) << 16
		fallthrough
	case 2:
		k1 ^= uint32(tail[1]) << 8
		fallthrough
	case 1:
		k1 ^= uint32(tail[0])
		k1 *= c1
		k1 = bits.RotateLeft32(k1, 15)
		k1 *= c2
		h1 ^= k1
	}
	h1 ^= uint32(len(data))
	h1 ^= h1 >> 16
	h1 *= 0x85ebca6b
	h1 ^= h1 >> 13
	h1 *= 0xc2b2ae35
	h1 ^= h1 >> 16
	return h1
}

type dnsxRecord struct {
	Host  string   `json:"host"`
	A     []string `json:"a"`
	CNAME []string `json:"cname"`
}

type danglingCNAMEHit struct {
	Host     string `json:"host"`
	CNAME    string `json:"cname"`
	Provider string `json:"provider"`
	HasA     bool   `json:"has_a"`
}

func classifyDanglingCNAME(host string, cnames, addrs []string) *danglingCNAMEHit {
	if len(cnames) == 0 {
		return nil
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, cn := range cnames {
		low := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(cn), "."))
		// Guard against wildcard self-reference trap (s3Scan rule).
		if low == "" || low == normHost {
			continue
		}
		for _, suf := range takeoverCNAMESuffixes {
			if strings.HasSuffix(low, suf) || strings.Contains(low, suf) {
				if len(addrs) == 0 {
					return &danglingCNAMEHit{
						Host:     normHost,
						CNAME:    low,
						Provider: strings.TrimPrefix(suf, "."),
						HasA:     false,
					}
				}
			}
		}
	}
	return nil
}

// --- Action 6: JS Source Maps + Cloud Bucket (s3Scan structural validation) + Internal IP/Route Mining ---

type cloudBucketRef struct {
	Provider string `json:"provider"` // s3 | gcs | azure | firebase
	Bucket   string `json:"bucket"`
	ProbeURL string `json:"probe_url"`
	Source   string `json:"source"`
}

type cloudBucketFinding struct {
	Provider string `json:"provider"`
	Bucket   string `json:"bucket"`
	ProbeURL string `json:"probe_url"`
	Status   int    `json:"status"`
	Finding  string `json:"finding"` // PUBLIC_LIST | TAKEOVER_CANDIDATE | FIREBASE_PUBLIC_READ | EXISTS_PRIVATE
	Evidence string `json:"evidence"`
	Source   string `json:"source"`
}

func extractCloudAndHiddenIntelFromJS(sourceURL, body string) (buckets []cloudBucketRef, internalIPs []string, hiddenRoutes []string) {
	seenB := map[string]bool{}
	addB := func(prov, name, probe string) {
		name = strings.ToLower(strings.TrimSpace(name))
		key := prov + "|" + name
		if name == "" || seenB[key] {
			return
		}
		seenB[key] = true
		buckets = append(buckets, cloudBucketRef{Provider: prov, Bucket: name, ProbeURL: probe, Source: sourceURL})
	}
	for _, m := range jsS3VhostRe.FindAllStringSubmatch(body, 20) {
		addB("s3", m[1], "https://"+m[1]+".s3.amazonaws.com/")
	}
	for _, m := range jsS3PathRe.FindAllStringSubmatch(body, 20) {
		addB("s3", m[1], "https://"+m[1]+".s3.amazonaws.com/")
	}
	for _, m := range jsS3URIRe.FindAllStringSubmatch(body, 20) {
		addB("s3", m[1], "https://"+m[1]+".s3.amazonaws.com/")
	}
	for _, m := range jsGCSBucketRe.FindAllStringSubmatch(body, 20) {
		addB("gcs", m[1], "https://storage.googleapis.com/"+m[1]+"/")
	}
	for _, m := range jsAzureBlobRe.FindAllStringSubmatch(body, 20) {
		addB("azure", m[1]+"/"+m[2], "https://"+m[1]+".blob.core.windows.net/"+m[2]+"?restype=container&comp=list")
	}
	for _, m := range jsFirebaseRe.FindAllStringSubmatch(body, 20) {
		addB("firebase", m[1], "https://"+m[1]+".firebaseio.com/.json?shallow=true")
	}

	seenIP := map[string]bool{}
	for _, ip := range jsRFC1918Re.FindAllString(body, 30) {
		if !seenIP[ip] {
			seenIP[ip] = true
			internalIPs = append(internalIPs, ip)
		}
	}
	seenR := map[string]bool{}
	for _, m := range jsHiddenRouteRe.FindAllStringSubmatch(body, 40) {
		r := m[1]
		if len(r) >= 4 && len(r) <= 120 && !seenR[r] {
			seenR[r] = true
			hiddenRoutes = append(hiddenRoutes, r)
		}
	}
	return buckets, internalIPs, hiddenRoutes
}

// classifyCloudBucketResponse applies s3Scan's strict structural confirmation rules
// (zero false positives: requires <ListBucketResult / <EnumerationResults for LIST,
// explicit missing-bucket provider error on 404/400 for TAKEOVER, and real JSON for Firebase).
func classifyCloudBucketResponse(ref cloudBucketRef, status int, body string) *cloudBucketFinding {
	if ref.Provider == "firebase" {
		trimmed := strings.TrimSpace(body)
		if status == 200 && len(trimmed) > 2 && (strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[")) &&
			!strings.Contains(strings.ToLower(trimmed), "permission denied") && trimmed != "null" {
			return &cloudBucketFinding{
				Provider: ref.Provider, Bucket: ref.Bucket, ProbeURL: ref.ProbeURL, Status: status,
				Finding: "FIREBASE_PUBLIC_READ", Evidence: "HTTP 200 non-empty JSON on /.json?shallow=true", Source: ref.Source,
			}
		}
		return nil
	}
	if status == 200 && (strings.Contains(body, "<ListBucketResult") || strings.Contains(body, "<EnumerationResults")) {
		marker := "<ListBucketResult>"
		if strings.Contains(body, "<EnumerationResults") {
			marker = "<EnumerationResults>"
		}
		return &cloudBucketFinding{
			Provider: ref.Provider, Bucket: ref.Bucket, ProbeURL: ref.ProbeURL, Status: status,
			Finding: "PUBLIC_LIST", Evidence: "HTTP 200 containing structural XML marker " + marker, Source: ref.Source,
		}
	}
	if status == 404 || status == 400 {
		for _, sig := range bucketMissingSig {
			if strings.Contains(body, sig) {
				return &cloudBucketFinding{
					Provider: ref.Provider, Bucket: ref.Bucket, ProbeURL: ref.ProbeURL, Status: status,
					Finding: "TAKEOVER_CANDIDATE", Evidence: fmt.Sprintf("HTTP %d with explicit provider error %q", status, sig), Source: ref.Source,
				}
			}
		}
	}
	return nil
}

func (s *Server) reconActionCloudAndMaps(ctx context.Context, taskID int64, jsURLs []string) (map[string]any, error) {
	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)

	// Load up to 40 persisted task js_files (disk bodies + URLs) plus any caller-provided jsURLs.
	type jsEntry struct {
		URL  string
		Path string
	}
	var entries []jsEntry
	seenURL := map[string]bool{}
	for _, u := range jsURLs {
		u = strings.TrimSpace(u)
		if u != "" && !seenURL[u] {
			seenURL[u] = true
			entries = append(entries, jsEntry{URL: u})
		}
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.QueryContext(ctx, `
SELECT url, COALESCE(path,'') FROM js_files
WHERE task_id = $1 AND url <> ''
ORDER BY bytes DESC LIMIT 40`, taskID)
		if err == nil {
			for rows.Next() {
				var u, p string
				if rows.Scan(&u, &p) == nil && u != "" && !seenURL[u] {
					seenURL[u] = true
					entries = append(entries, jsEntry{URL: u, Path: p})
				}
			}
			rows.Close()
		}
	}

	var exposedMaps []map[string]any
	var allBuckets []cloudBucketRef
	seenB := map[string]bool{}
	seenIP := map[string]bool{}
	var internalIPs []string
	seenR := map[string]bool{}
	var hiddenRoutes []string

	for i, e := range entries {
		if ctx.Err() != nil {
			break
		}
		// 1. Check .js.map sourcemap exposure (KingOfBugBountyTips exact sourcesContent check) on first 20 bundles.
		if i < 20 && strings.HasSuffix(strings.ToLower(strings.Split(e.URL, "?")[0]), ".js") {
			mapURL := strings.Split(e.URL, "?")[0] + ".map"
			if netguard.Policy(mapURL) == nil {
				if u, uerr := url.Parse(mapURL); uerr == nil && u.Hostname() != "" {
					allowed := true
					if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
						if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname()); aerr != nil || !ok {
							allowed = false
						}
					}
					if allowed {
						if req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, mapURL, nil); rerr == nil {
							if resp, derr := client.Do(req); derr == nil {
								raw, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
								_ = resp.Body.Close()
								if resp.StatusCode == 200 && strings.Contains(string(raw), `"sourcesContent"`) {
									exposedMaps = append(exposedMaps, map[string]any{
										"url": mapURL, "status": 200, "evidence": "HTTP 200 containing sourcesContent",
									})
								}
							}
						}
					}
				}
			}
		}

		// 2. Mine local JS body for S3/GCS/Azure/Firebase buckets, RFC1918 IPs, and hidden admin/API routes.
		if e.Path != "" {
			if raw, rerr := os.ReadFile(e.Path); rerr == nil && len(raw) > 0 {
				if len(raw) > 2<<20 {
					raw = raw[:2<<20]
				}
				bks, ips, routes := extractCloudAndHiddenIntelFromJS(e.URL, string(raw))
				for _, bk := range bks {
					k := bk.Provider + "|" + bk.Bucket
					if !seenB[k] {
						seenB[k] = true
						allBuckets = append(allBuckets, bk)
					}
				}
				for _, ip := range ips {
					if !seenIP[ip] && len(internalIPs) < 30 {
						seenIP[ip] = true
						internalIPs = append(internalIPs, ip)
					}
				}
				for _, r := range routes {
					if !seenR[r] && len(hiddenRoutes) < 50 {
						seenR[r] = true
						hiddenRoutes = append(hiddenRoutes, r)
					}
				}
			}
		}
	}

	// 3. Read-only structural verification (LIST / TAKEOVER / FIREBASE_PUBLIC_READ) on discovered buckets (max 15).
	directClient := &http.Client{Timeout: 8 * time.Second}
	var bucketFindings []cloudBucketFinding
	for i, bk := range allBuckets {
		if i >= 15 || ctx.Err() != nil {
			break
		}
		if netguard.Policy(bk.ProbeURL) != nil {
			continue
		}
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, bk.ProbeURL, nil)
		if rerr != nil {
			continue
		}
		resp, derr := directClient.Do(req)
		if derr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
		_ = resp.Body.Close()
		if f := classifyCloudBucketResponse(bk, resp.StatusCode, string(body)); f != nil {
			bucketFindings = append(bucketFindings, *f)
		}
	}

	return map[string]any{
		"action":           "cloud_and_maps",
		"js_files_scanned": len(entries),
		"exposed_maps":     exposedMaps,
		"buckets_found":    allBuckets,
		"bucket_findings":  bucketFindings,
		"internal_ips":     internalIPs,
		"hidden_js_routes": hiddenRoutes,
	}, nil
}

func randomCanaryLabel() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return "obsidra-wc-" + hex.EncodeToString(b[:])
}

func detectWildcardDNSIPs(ctx context.Context, rootDomain string) map[string]bool {
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootDomain == "" {
		return nil
	}
	wc := map[string]bool{}
	res := net.DefaultResolver
	for i := 0; i < 2; i++ {
		cctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		ips, err := res.LookupHost(cctx, randomCanaryLabel()+"."+rootDomain)
		cancel()
		if err == nil {
			for _, ip := range ips {
				wc[ip] = true
			}
		}
	}
	return wc
}

func filterWildcardDNSRecords(records []dnsxRecord, wildcardIPs map[string]bool) (live []dnsxRecord, dangling []danglingCNAMEHit, wildcardDropped int) {
	seen := map[string]bool{}
	for _, r := range records {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Host), "."))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		if hit := classifyDanglingCNAME(h, r.CNAME, r.A); hit != nil {
			dangling = append(dangling, *hit)
		}
		if len(r.A) == 0 {
			continue
		}
		allWC := len(wildcardIPs) > 0
		for _, ip := range r.A {
			if !wildcardIPs[ip] {
				allWC = false
				break
			}
		}
		if allWC {
			wildcardDropped++
			continue
		}
		r.Host = h
		live = append(live, r)
	}
	return live, dangling, wildcardDropped
}

// --- Action 1: Pattern-Learned DNS Permutations (alterx + dnsx) -------------

func (s *Server) reconActionPermute(ctx context.Context, taskID int64, rootDomain string, seeds []string, maxCandidates int) (map[string]any, error) {
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootDomain == "" {
		return nil, errors.New("root_domain is required for action=permute")
	}
	if maxCandidates <= 0 || maxCandidates > 2500 {
		maxCandidates = 1200
	}
	// Pull existing known subdomains for this task so we learn the org's naming grammar
	// AND explicitly tag brand-new discoveries not already in assets.
	known := map[string]bool{}
	seedSet := map[string]bool{}
	addSeed := func(h string) {
		h = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(h), "*."))
		if h == "" || strings.ContainsAny(h, " /\\*") {
			return
		}
		if h == rootDomain || strings.HasSuffix(h, "."+rootDomain) {
			seedSet[h] = true
		}
	}
	for _, sd := range seeds {
		addSeed(sd)
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, err := s.m.pg.QueryContext(ctx, `
SELECT DISTINCT lower(COALESCE(NULLIF(a.domain,''), ''))
FROM task_asset_links l JOIN assets a ON a.id = l.asset_id
WHERE l.task_id = $1 AND a.type IN ('root_domain','subdomain') AND a.domain <> ''
LIMIT 400`, taskID)
		if err == nil {
			for rows.Next() {
				var d string
				if rows.Scan(&d) == nil && d != "" {
					known[d] = true
					addSeed(d)
				}
			}
			rows.Close()
		}
	}
	// Always include a minimal high-value seed grammar if the task only has the apex so far.
	if len(seedSet) < 3 {
		for _, p := range []string{"api", "app", "admin", "dev", "stg", "staging", "portal", "internal", "auth", "b2b"} {
			seedSet[p+"."+rootDomain] = true
		}
	}
	seedLines := make([]string, 0, len(seedSet))
	for h := range seedSet {
		seedLines = append(seedLines, h)
	}
	sort.Strings(seedLines)

	wildcardIPs := detectWildcardDNSIPs(ctx, rootDomain)

	// Generate permutations with alterx (fallback to deterministic high-value matrix if alterx unavailable).
	candSet := map[string]bool{}
	if alterxBin, err := exec.LookPath("alterx"); err == nil {
		actx, cancel := context.WithTimeout(ctx, 25*time.Second)
		cmd := exec.CommandContext(actx, alterxBin, "-silent", "-limit", strconv.Itoa(maxCandidates))
		cmd.Stdin = strings.NewReader(strings.Join(seedLines, "\n") + "\n")
		out, _ := cmd.Output()
		cancel()
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			h := strings.ToLower(strings.TrimSpace(sc.Text()))
			if h != "" && strings.HasSuffix(h, "."+rootDomain) && !known[h] {
				candSet[h] = true
			}
		}
	}
	// Supplement with high-value non-CT staging/dev/internal/v2/partner prefixes on the root
	// AND multi-level recursive namespace permutations (e.g. dev.cloudcctv.uplus.co.kr).
	for _, p := range defaultVhostPrefixes {
		h := p + "." + rootDomain
		if !known[h] {
			candSet[h] = true
		}
	}
	for _, h := range buildMultiLevelNamespacePermutations(rootDomain, seedLines, 300) {
		if !known[h] {
			candSet[h] = true
		}
	}
	candidates := make([]string, 0, len(candSet))
	for h := range candSet {
		// Enforce task scope authorization before resolving.
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); err != nil || !ok {
				continue
			}
		}
		candidates = append(candidates, h)
		if len(candidates) >= maxCandidates {
			break
		}
	}
	sort.Strings(candidates)

	var records []dnsxRecord
	if len(candidates) > 0 {
		if dnsxBin, err := exec.LookPath("dnsx"); err == nil {
			dctx, cancel := context.WithTimeout(ctx, 60*time.Second)
			cmd := exec.CommandContext(dctx, dnsxBin, "-silent", "-a", "-cname", "-resp", "-json", "-t", "50", "-retry", "1")
			cmd.Stdin = strings.NewReader(strings.Join(candidates, "\n") + "\n")
			out, _ := cmd.Output()
			cancel()
			sc := bufio.NewScanner(bytes.NewReader(out))
			sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
			for sc.Scan() {
				var rec dnsxRecord
				if json.Unmarshal(sc.Bytes(), &rec) == nil && rec.Host != "" {
					records = append(records, rec)
				}
			}
		}
	}

	live, dangling, wcDropped := filterWildcardDNSRecords(records, wildcardIPs)
	wcList := make([]string, 0, len(wildcardIPs))
	for ip := range wildcardIPs {
		wcList = append(wcList, ip)
	}
	sort.Strings(wcList)

	// Persist only wildcard-filtered, task-authorized resolutions. Without this
	// the model saw the hosts in JSON but had to re-type them into insert_assets,
	// so large wildcard sweeps silently lost almost everything.
	store := s.reconAssetStoreForTask(taskID)
	observations := make([]reconSubdomainObservation, 0, len(live)+len(dangling))
	for _, rec := range live {
		observations = append(observations, reconSubdomainObservation{
			Host:        rec.Host,
			RecordType:  "A",
			RecordValue: rec.A,
		})
	}
	for _, hit := range dangling {
		observations = append(observations, reconSubdomainObservation{
			Host:        hit.Host,
			RecordType:  "CNAME",
			RecordValue: []string{hit.CNAME},
		})
	}
	persisted := autoPersistReconSubdomains(store, taskID, observations)

	return map[string]any{
		"action":                    "permute",
		"root_domain":               rootDomain,
		"seeds_used":                len(seedLines),
		"candidates_generated":      len(candidates),
		"wildcard_ips_detected":     wcList,
		"wildcard_hosts_filtered":   wcDropped,
		"novel_live_hosts":          live,
		"dangling_cnames":           dangling,
		"auto_persisted_subdomains": persisted,
	}, nil
}

// --- Action 2: Non-Standard Ports + Live TLS SAN Extraction -----------------

func extractTLSSANs(ctx context.Context, host string, port int) []string {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(6 * time.Second))
	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: true, // passive cert inspection only
	})
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return nil
	}
	state := tlsConn.ConnectionState()
	seen := map[string]bool{}
	var sans []string
	for _, cert := range state.PeerCertificates {
		for _, n := range cert.DNSNames {
			n = strings.ToLower(strings.TrimSpace(n))
			if n != "" && !seen[n] {
				seen[n] = true
				sans = append(sans, n)
			}
		}
		if cn := strings.ToLower(strings.TrimSpace(cert.Subject.CommonName)); cn != "" && strings.Contains(cn, ".") && !seen[cn] {
			seen[cn] = true
			sans = append(sans, cn)
		}
	}
	sort.Strings(sans)
	return sans
}

func (s *Server) reconActionPortsAndTLS(ctx context.Context, taskID int64, hosts []string, ports string) (map[string]any, error) {
	if len(hosts) == 0 {
		return nil, errors.New("hosts array is required for action=ports_and_tls")
	}
	if strings.TrimSpace(ports) == "" {
		ports = defaultNonStandardWebPorts
	}
	var allowedHosts []string
	var skipped []string
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); err != nil || !ok {
				skipped = append(skipped, h)
				continue
			}
		}
		allowedHosts = append(allowedHosts, h)
		if len(allowedHosts) >= 25 {
			break
		}
	}
	if len(allowedHosts) == 0 {
		return nil, errors.New("no authorized hosts provided for ports_and_tls")
	}

	var openHostPorts []string
	if naabuBin, err := exec.LookPath("naabu"); err == nil {
		nctx, cancel := context.WithTimeout(ctx, 50*time.Second)
		cmd := exec.CommandContext(nctx, naabuBin, "-silent", "-scan-type", "c", "-p", ports, "-rate", "200", "-timeout", "3000", "-retries", "1")
		cmd.Stdin = strings.NewReader(strings.Join(allowedHosts, "\n") + "\n")
		out, naabuErr := cmd.Output()
		cancel()
		if naabuErr != nil {
			// C: discarding this error made a failed/timed-out naabu run
			// indistinguishable from "no open ports". Log it so a silent
			// scan failure is diagnosable from server logs alone.
			log.Printf("[recon] naabu scan failed for %d host(s): %v", len(allowedHosts), naabuErr)
		}
		sc := bufio.NewScanner(bytes.NewReader(out))
		for sc.Scan() {
			if line := strings.TrimSpace(sc.Text()); line != "" {
				openHostPorts = append(openHostPorts, line)
			}
		}
	}

	var liveHTTP []map[string]any
	if len(openHostPorts) > 0 {
		if httpxBin, err := exec.LookPath("httpx"); err == nil {
			hctx, cancel := context.WithTimeout(ctx, 40*time.Second)
			cmd := exec.CommandContext(hctx, httpxBin, "-silent", "-json", "-title", "-status-code", "-tech-detect", "-follow-redirects=false", "-timeout", "6")
			cmd.Stdin = strings.NewReader(strings.Join(openHostPorts, "\n") + "\n")
			out, _ := cmd.Output()
			cancel()
			sc := bufio.NewScanner(bytes.NewReader(out))
			for sc.Scan() {
				var row map[string]any
				if json.Unmarshal(sc.Bytes(), &row) == nil {
					liveHTTP = append(liveHTTP, map[string]any{
						"url":         row["url"],
						"status_code": row["status_code"],
						"title":       row["title"],
						"tech":        row["tech"],
						"webserver":   row["webserver"],
					})
				}
			}
		}
	}

	// Extract TLS SANs on port 443 across up to 12 authorized hosts.
	tlsSANs := map[string][]string{}
	var sanHosts []string
	for i, h := range allowedHosts {
		if i >= 12 || ctx.Err() != nil {
			break
		}
		if sans := extractTLSSANs(ctx, h, 443); len(sans) > 0 {
			tlsSANs[h] = sans
			for _, san := range sans {
				if !strings.HasPrefix(san, "*.") {
					sanHosts = append(sanHosts, san)
				}
			}
		}
	}

	store := s.reconAssetStoreForTask(taskID)
	svcObs := make([]reconServiceObservation, 0, len(liveHTTP))
	for _, row := range liveHTTP {
		uStr, _ := row["url"].(string)
		if uStr == "" {
			continue
		}
		var scPtr *int
		if scF, ok := row["status_code"].(float64); ok && scF > 0 {
			sc := int(scF)
			scPtr = &sc
		}
		title, _ := row["title"].(string)
		var techs []string
		if ws, _ := row["webserver"].(string); ws != "" {
			techs = append(techs, ws)
		}
		if rawTechs, ok := row["tech"].([]any); ok {
			for _, t := range rawTechs {
				if ts, ok := t.(string); ok && ts != "" {
					techs = append(techs, ts)
				}
			}
		}
		svcObs = append(svcObs, reconServiceObservation{
			URL:          uStr,
			StatusCode:   scPtr,
			PageTitle:    sanitizeUntrustedShortText(title),
			Technologies: techs,
		})
	}
	persistedSvcs := autoPersistReconHTTPServices(store, taskID, svcObs)
	persistedSubs := autoPersistReconSubdomains(store, taskID, reconSubdomainObservationsFromHosts(sanHosts))

	return map[string]any{
		"action":                    "ports_and_tls",
		"hosts_probed":              len(allowedHosts),
		"skipped_out_scope":         skipped,
		"ports_scanned":             ports,
		"open_host_ports":           openHostPorts,
		"live_http_services":        liveHTTP,
		"tls_sans":                  tlsSANs,
		"auto_persisted_services":   persistedSvcs,
		"auto_persisted_subdomains": persistedSubs,
	}, nil
}

// --- ProjectDiscovery Chaos Public Dataset & DNS API (chaos.projectdiscovery.io) ---

type chaosIndexEntry struct {
	Name        string `json:"name"`
	ProgramURL  string `json:"program_url"`
	URL         string `json:"URL"`
	Count       int    `json:"count"`
	Change      int    `json:"change"`
	Platform    string `json:"platform"`
	Bounty      bool   `json:"bounty"`
	LastUpdated string `json:"last_updated"`
}

var (
	chaosIndexMu      sync.Mutex
	chaosIndexCache   []chaosIndexEntry
	chaosIndexFetched time.Time
	chaosIndexBaseURL = "https://chaos-data.projectdiscovery.io/index.json"
)

func loadChaosIndex(ctx context.Context, client *http.Client) ([]chaosIndexEntry, error) {
	chaosIndexMu.Lock()
	if len(chaosIndexCache) > 0 && time.Since(chaosIndexFetched) < 30*time.Minute {
		out := append([]chaosIndexEntry(nil), chaosIndexCache...)
		chaosIndexMu.Unlock()
		return out, nil
	}
	chaosIndexMu.Unlock()

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, chaosIndexBaseURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("chaos index HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	var entries []chaosIndexEntry
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, err
	}
	chaosIndexMu.Lock()
	chaosIndexCache = entries
	chaosIndexFetched = time.Now()
	chaosIndexMu.Unlock()
	return entries, nil
}

func matchChaosIndexEntries(entries []chaosIndexEntry, rootDomain, programHint string) []chaosIndexEntry {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	brand := strings.Split(rootLow, ".")[0]
	hintLow := strings.ToLower(strings.TrimSpace(programHint))
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		var b strings.Builder
		for _, r := range s {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	normBrand := norm(brand)
	normHint := norm(hintLow)

	type scored struct {
		entry chaosIndexEntry
		score int
	}
	var hits []scored
	for _, e := range entries {
		if e.URL == "" || e.Count == 0 {
			continue
		}
		nName := norm(e.Name)
		lowURL := strings.ToLower(e.ProgramURL)
		lowZip := strings.ToLower(e.URL)
		sc := 0
		if normHint != "" && (nName == normHint || strings.Contains(lowURL, hintLow)) {
			sc += 10
		}
		if rootLow != "" && strings.Contains(lowURL, rootLow) {
			sc += 9
		}
		if len(normBrand) >= 3 && (nName == normBrand || strings.Contains(lowZip, "/"+normBrand+".zip")) {
			sc += 8
		} else if len(normBrand) >= 4 && (strings.Contains(nName, normBrand) || strings.Contains(lowURL, normBrand)) {
			sc += 4
		}
		if sc > 0 {
			hits = append(hits, scored{entry: e, score: sc})
		}
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].entry.Count > hits[j].entry.Count
	})
	out := make([]chaosIndexEntry, 0, 3)
	for i := 0; i < len(hits) && i < 3; i++ {
		out = append(out, hits[i].entry)
	}
	return out
}

func extractSubdomainsFromChaosZip(zipBytes []byte, rootDomain string, limit int) ([]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, err
	}
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if limit <= 0 {
		limit = 500
	}
	seen := map[string]bool{}
	var hosts []string
	for _, f := range zr.File {
		if f.FileInfo().IsDir() || !strings.HasSuffix(strings.ToLower(f.Name), ".txt") {
			continue
		}
		rc, oerr := f.Open()
		if oerr != nil {
			continue
		}
		sc := bufio.NewScanner(io.LimitReader(rc, 10<<20))
		for sc.Scan() {
			h := strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "*."), "."))
			if h == "" || strings.ContainsAny(h, " \t/*") {
				continue
			}
			if rootLow != "" && h != rootLow && !strings.HasSuffix(h, "."+rootLow) {
				continue
			}
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
				if len(hosts) >= limit {
					break
				}
			}
		}
		_ = rc.Close()
		if len(hosts) >= limit {
			break
		}
	}
	sort.Strings(hosts)
	return hosts, nil
}

func (s *Server) queryChaosAPIOptional(ctx context.Context, client *http.Client, rootDomain string) []string {
	apiKey := strings.TrimSpace(os.Getenv("PDCP_API_KEY"))
	if apiKey == "" && s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, _ := s.m.pg.GetSetting("chaos_api_key"); ok {
			apiKey = strings.TrimSpace(v)
		}
	}
	if apiKey == "" || rootDomain == "" {
		return nil
	}
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, "https://dns.projectdiscovery.io/dns/"+url.PathEscape(rootDomain)+"/subdomains", nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", apiKey)
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	var parsed struct {
		Domain     string   `json:"domain"`
		Subdomains []string `json:"subdomains"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	var out []string
	for _, sub := range parsed.Subdomains {
		sub = strings.ToLower(strings.TrimSpace(sub))
		if sub == "" || strings.Contains(sub, "*") {
			continue
		}
		if sub == rootDomain || strings.HasSuffix(sub, "."+rootDomain) {
			out = append(out, sub)
		} else {
			out = append(out, sub+"."+rootDomain)
		}
	}
	sort.Strings(out)
	return out
}

func (s *Server) reconActionChaosLookup(ctx context.Context, taskID int64, rootDomain, programHint string) (map[string]any, error) {
	rootLow := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if rootLow == "" && strings.TrimSpace(programHint) == "" {
		return nil, errors.New("root_domain or org_query is required for action=chaos_lookup")
	}
	client := &http.Client{Timeout: 20 * time.Second}
	entries, err := loadChaosIndex(ctx, client)
	var matchedPrograms []map[string]any
	seen := map[string]bool{}
	var allHosts []string
	if err == nil {
		for _, m := range matchChaosIndexEntries(entries, rootLow, programHint) {
			matchedPrograms = append(matchedPrograms, map[string]any{
				"name": m.Name, "platform": m.Platform, "count": m.Count,
				"change": m.Change, "last_updated": m.LastUpdated, "program_url": m.ProgramURL,
			})
			cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			req, rerr := http.NewRequestWithContext(cctx, http.MethodGet, m.URL, nil)
			if rerr == nil {
				if resp, derr := client.Do(req); derr == nil {
					zipBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 15<<20))
					_ = resp.Body.Close()
					if resp.StatusCode == 200 && len(zipBytes) > 0 {
						if hs, zerr := extractSubdomainsFromChaosZip(zipBytes, rootLow, 500); zerr == nil {
							for _, h := range hs {
								if !seen[h] {
									seen[h] = true
									allHosts = append(allHosts, h)
								}
							}
						}
					}
				}
			}
			cancel()
		}
	}
	// Supplement with Chaos live DNS API when chaos_api_key / PDCP_API_KEY is configured.
	for _, h := range s.queryChaosAPIOptional(ctx, client, rootLow) {
		if !seen[h] {
			seen[h] = true
			allHosts = append(allHosts, h)
		}
	}
	sort.Strings(allHosts)

	// Split authorized in-scope vs passive out-of-scope and tag brand-new hosts not in task assets.
	known := map[string]bool{}
	if taskID > 0 && s != nil && s.m != nil && s.m.pg != nil {
		rows, qerr := s.m.pg.QueryContext(ctx, `
SELECT DISTINCT lower(COALESCE(a.domain,'')) FROM task_asset_links l
JOIN assets a ON a.id = l.asset_id WHERE l.task_id = $1 AND a.domain <> ''`, taskID)
		if qerr == nil {
			for rows.Next() {
				var d string
				if rows.Scan(&d) == nil && d != "" {
					known[d] = true
				}
			}
			rows.Close()
		}
	}
	var novelInScope, existingInScope, passiveOther []string
	for _, h := range allHosts {
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); aerr != nil || !ok {
				if len(passiveOther) < 100 {
					passiveOther = append(passiveOther, h)
				}
				continue
			}
		}
		if known[h] {
			existingInScope = append(existingInScope, h)
		} else {
			novelInScope = append(novelInScope, h)
		}
	}
	// Persist every authorized novel subdomain into PostgreSQL assets BEFORE
	// truncating the LLM JSON preview to 300 entries so large wildcard scopes
	// populate the full Assets graph & wide_scope_triage automatically.
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(novelInScope))
	if len(novelInScope) > 300 {
		novelInScope = novelInScope[:300]
	}

	return map[string]any{
		"action":                     "chaos_lookup",
		"root_domain":                rootLow,
		"matched_chaos_programs":     matchedPrograms,
		"total_matched_subdomains":   len(allHosts),
		"novel_in_scope_hosts":       novelInScope,
		"already_known_count":        len(existingInScope),
		"passive_out_of_scope_hosts": passiveOther,
		"auto_persisted_subdomains":  persisted,
	}, nil
}

// --- THC Subdomain & Reverse-IP Lookup API (ip.thc.org, inspired by dawgyg/thc_recon) ---

type thcParsedPage struct {
	TotalEntries int
	RateLimit    int
	NextPage     string
	Hosts        []string
}

func parseTHCResponse(raw string) thcParsedPage {
	out := thcParsedPage{RateLimit: -1}
	for _, rawLine := range strings.Split(raw, "\n") {
		line := strings.TrimSpace(ansiEscapeRe.ReplaceAllString(rawLine, ""))
		if line == "" {
			continue
		}
		switch {
		case strings.HasPrefix(line, ";;Entries:"):
			if parts := strings.Split(line, "/"); len(parts) >= 2 {
				fields := strings.Fields(parts[1])
				if len(fields) > 0 {
					if n, err := strconv.Atoi(fields[0]); err == nil {
						out.TotalEntries = n
					}
				}
			}
		case strings.HasPrefix(line, ";;Rate Limit:"):
			if m := thcRateLimitRe.FindStringSubmatch(line); len(m) == 2 {
				if n, err := strconv.Atoi(m[1]); err == nil {
					out.RateLimit = n
				}
			}
		case strings.HasPrefix(line, ";;Next Page:"):
			if idx := strings.Index(line, ":"); idx >= 0 {
				cand := strings.TrimSpace(line[idx+1:])
				if strings.HasPrefix(cand, "https://ip.thc.org/") {
					out.NextPage = cand
				}
			}
		case !strings.HasPrefix(line, ";;"):
			h := strings.ToLower(strings.TrimSuffix(line, "."))
			if h != "" && !strings.ContainsAny(h, " \t") {
				out.Hosts = append(out.Hosts, h)
			}
		}
	}
	return out
}

func queryTHCEndpoint(ctx context.Context, client *http.Client, baseURL string, maxPages int) (hosts []string, totalEntries int) {
	if maxPages <= 0 || maxPages > 5 {
		maxPages = 3
	}
	seen := map[string]bool{}
	nextURL := baseURL + "?l=100"
	for page := 0; page < maxPages && nextURL != "" && ctx.Err() == nil; page++ {
		cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		req, err := http.NewRequestWithContext(cctx, http.MethodGet, nextURL, nil)
		if err != nil {
			cancel()
			break
		}
		req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			break
		}
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode == 404 || resp.StatusCode >= 400 {
			break
		}
		parsed := parseTHCResponse(string(raw))
		if parsed.TotalEntries > totalEntries {
			totalEntries = parsed.TotalEntries
		}
		for _, h := range parsed.Hosts {
			if !seen[h] {
				seen[h] = true
				hosts = append(hosts, h)
			}
		}
		nextURL = parsed.NextPage
		if nextURL != "" {
			delay := 600 * time.Millisecond
			if parsed.RateLimit >= 0 && parsed.RateLimit < 15 {
				delay = 1500 * time.Millisecond
			}
			select {
			case <-ctx.Done():
				return hosts, totalEntries
			case <-time.After(delay):
			}
		}
	}
	sort.Strings(hosts)
	return hosts, totalEntries
}

func (s *Server) reconActionTHCLookup(ctx context.Context, taskID int64, target string, cnamesOnly bool, maxPages int) (map[string]any, error) {
	target = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(target), "*."))
	if target == "" {
		return nil, errors.New("root_domain (domain or IP address) is required for action=thc_lookup")
	}
	client := &http.Client{Timeout: 18 * time.Second}
	isIP := net.ParseIP(target) != nil

	var sbHosts, cnHosts []string
	var sbTotal, cnTotal int
	if !cnamesOnly {
		sbHosts, sbTotal = queryTHCEndpoint(ctx, client, "https://ip.thc.org/sb/"+url.PathEscape(target), maxPages)
	}
	if !isIP {
		cnHosts, cnTotal = queryTHCEndpoint(ctx, client, "https://ip.thc.org/cn/"+url.PathEscape(target), maxPages)
	}

	// Split results cleanly into authorized in-scope vs passive out-of-scope so workers never drift.
	var inScope, passiveOther []string
	seen := map[string]bool{}
	classify := func(list []string) {
		for _, h := range list {
			if seen[h] {
				continue
			}
			seen[h] = true
			if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
				if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, h); err != nil || !ok {
					passiveOther = append(passiveOther, h)
					continue
				}
			}
			inScope = append(inScope, h)
		}
	}
	classify(sbHosts)
	classify(cnHosts)
	sort.Strings(inScope)
	sort.Strings(passiveOther)
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(inScope))
	if len(inScope) > 300 {
		inScope = inScope[:300]
	}
	if len(passiveOther) > 100 {
		passiveOther = passiveOther[:100]
	}

	return map[string]any{
		"action":                     "thc_lookup",
		"target":                     target,
		"mode":                       map[bool]string{true: "reverse_ip", false: "domain_and_cnames"}[isIP],
		"thc_sb_total_available":     sbTotal,
		"thc_cn_total_available":     cnTotal,
		"in_scope_hosts":             inScope,
		"cname_hosts":                cnHosts,
		"passive_out_of_scope_hosts": passiveOther,
		"auto_persisted_subdomains":  persisted,
	}, nil
}

// --- Action 3: MMH3 Favicon + 7-Provider Intel + THC API + Postman Public Network ---

func queryPostmanPublicNetwork(ctx context.Context, client *http.Client, query string) []map[string]any {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil
	}
	payload := map[string]any{
		"service": "search",
		"method":  "POST",
		"path":    "/search-all",
		"body": map[string]any{
			"queryIndices": []string{"runtime.request", "runtime.collection", "collaboration.workspace"},
			"queryText":    query,
			"size":         12,
			"from":         0,
			"domain":       "public",
		},
	}
	bodyBytes, _ := json.Marshal(payload)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://www.postman.com/_api/ws/proxy", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", requestpolicy.ResolveAssessmentUserAgent(""))
	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	resp, err := client.Do(req.WithContext(cctx))
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var parsed struct {
		Data []struct {
			Document struct {
				Name          string `json:"name"`
				ID            string `json:"id"`
				URL           string `json:"url"`
				PublisherName string `json:"publisherName"`
				EntityType    string `json:"entityType"`
			} `json:"document"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(parsed.Data))
	for _, item := range parsed.Data {
		d := item.Document
		if d.Name == "" && d.URL == "" {
			continue
		}
		out = append(out, map[string]any{
			"type":      d.EntityType,
			"name":      d.Name,
			"publisher": d.PublisherName,
			"url":       d.URL,
		})
	}
	return out
}

func (s *Server) reconActionIntelPivot(ctx context.Context, taskID int64, domain, targetURL, orgQuery string) (map[string]any, error) {
	domain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(domain), "*."))
	if domain == "" && strings.TrimSpace(targetURL) == "" && strings.TrimSpace(orgQuery) == "" {
		return nil, errors.New("provide at least one of domain, target_url, or org_query for action=intel_pivot")
	}
	client := s.buildWorkbenchHTTPClient(taskID, nil, true, 12*time.Second)

	// 1. Discover favicon from HTML <link rel="icon"> (falling back to /favicon.ico)
	// and compute BOTH Shodan/FOFA exact MMH3 and MD5 hashes.
	pageForIcon := strings.TrimSpace(targetURL)
	if pageForIcon == "" && domain != "" {
		pageForIcon = "https://" + domain + "/"
	}
	faviconURL, faviconHash, faviconMD5 := fetchFaviconHashes(ctx, client, pageForIcon, s.taskUserAgent(taskID),
		func(raw string) error { return s.checkTaskURL(taskID, raw) })

	// 2. Passive multi-provider pivots using Obsidra's already-configured 7 recon API keys!
	providerHits := map[string]any{}
	providerNotes := map[string]string{}
	runProvider := func(name, query string) {
		if strings.TrimSpace(query) == "" || s == nil || s.m == nil || s.m.pg == nil {
			return
		}
		out, err := s.serviceIntelQuery(ctx, name, query, 25)
		if err != nil {
			providerNotes[name] = err.Error()
			return
		}
		providerHits[name] = out.Sample
	}

	if faviconHash != nil {
		runProvider("shodan", fmt.Sprintf("http.favicon.hash:%d", *faviconHash))
		runProvider("fofa", fmt.Sprintf(`icon_hash="%d"`, *faviconHash))
	} else if domain != "" {
		runProvider("shodan", fmt.Sprintf(`ssl.cert.subject.cn:"%s"`, domain))
		runProvider("fofa", fmt.Sprintf(`cert="%s"`, domain))
	}
	if domain != "" {
		runProvider("securitytrails", domain)
		runProvider("urlscan", "domain:"+domain)
		runProvider("netlas", "domain:"+domain)
		runProvider("leakix", domain)
		runProvider("virustotal", domain)
	}

	// 3. THC Subdomain & CNAME API (ip.thc.org — zero-key high-yield non-CT source, dawgyg/thc_recon).
	var thcSB, thcCN []string
	if domain != "" {
		thcClient := &http.Client{Timeout: 12 * time.Second}
		thcSB, _ = queryTHCEndpoint(ctx, thcClient, "https://ip.thc.org/sb/"+url.PathEscape(domain), 2)
		thcCN, _ = queryTHCEndpoint(ctx, thcClient, "https://ip.thc.org/cn/"+url.PathEscape(domain), 2)
		if len(thcSB) > 150 {
			thcSB = thcSB[:150]
		}
		if len(thcCN) > 100 {
			thcCN = thcCN[:100]
		}
	}

	// 4. ProjectDiscovery Chaos Public Dataset (zero-key bug bounty subdomain archive).
	var chaosNovel []string
	if domain != "" {
		if chRes, cerr := s.reconActionChaosLookup(ctx, taskID, domain, orgQuery); cerr == nil {
			if hs, ok := chRes["novel_in_scope_hosts"].([]string); ok {
				if len(hs) > 150 {
					hs = hs[:150]
				}
				chaosNovel = hs
			}
		}
	}

	// 5. Postman Public Network search for leaked org/domain collections & staging APIs.
	pmQuery := strings.TrimSpace(orgQuery)
	if pmQuery == "" {
		pmQuery = domain
	}
	postmanHits := queryPostmanPublicNetwork(ctx, &http.Client{Timeout: 12 * time.Second}, pmQuery)

	res := map[string]any{
		"action":           "intel_pivot",
		"domain":           domain,
		"provider_hits":    providerHits,
		"provider_notes":   providerNotes,
		"thc_subdomains":   thcSB,
		"thc_cnames":       thcCN,
		"chaos_novel":      chaosNovel,
		"postman_public":   postmanHits,
		"scope_compliance": "Passive intelligence only: verify every discovered host/IP against task scope before active probing.",
	}
	if faviconHash != nil {
		res["favicon_url"] = faviconURL
		res["favicon_mmh3"] = *faviconHash
		if faviconMD5 != "" {
			res["favicon_md5"] = faviconMD5
		}
	}
	return res, nil
}

// --- Action 4: Baseline-Calibrated Virtual-Host Discovery + CNAME Check -----

type vhostProbeFingerprint struct {
	Status int
	Length int
	SHA256 string
}

func probeVhostOne(ctx context.Context, client *http.Client, targetURL, hostHeader, userAgent string) (vhostProbeFingerprint, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return vhostProbeFingerprint{}, "", err
	}
	req.Host = hostHeader
	if strings.TrimSpace(userAgent) == "" {
		userAgent = requestpolicy.ResolveAssessmentUserAgent("")
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client.Do(req)
	if err != nil {
		return vhostProbeFingerprint{}, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	sum := sha256.Sum256(body)
	loc := resp.Header.Get("Location")
	return vhostProbeFingerprint{
		Status: resp.StatusCode,
		Length: len(body),
		SHA256: hex.EncodeToString(sum[:8]),
	}, loc, nil
}

func vhostDiffersFromBaseline(fp vhostProbeFingerprint, baselines []vhostProbeFingerprint) bool {
	if len(baselines) == 0 {
		return true
	}
	for _, b := range baselines {
		if fp.SHA256 == b.SHA256 && fp.Status == b.Status {
			return false
		}
		// Treat near-identical body length (±48 bytes for dynamic nonces/timestamps) + same status as baseline.
		diff := fp.Length - b.Length
		if diff < 0 {
			diff = -diff
		}
		if fp.Status == b.Status && diff <= 48 {
			return false
		}
	}
	return true
}

// newVhostProbeHTTPClient clones an existing client for one virtual-host probe.
// Bare origin IPs commonly present a certificate for the hosted name, so this
// narrow probe path disables chain verification and sets SNI to the candidate
// vhost. Callers must keep this helper scoped to authorized vhost probing; the
// normal HTTP workbench continues to use strict certificate verification.
func newVhostProbeHTTPClient(base *http.Client, serverName string) *http.Client {
	if base == nil {
		base = &http.Client{}
	}
	clone := *base
	var tr *http.Transport
	switch t := base.Transport.(type) {
	case *http.Transport:
		tr = t.Clone()
	case nil:
		tr = http.DefaultTransport.(*http.Transport).Clone()
	default:
		return &clone
	}
	var tlsCfg *tls.Config
	if tr.TLSClientConfig != nil {
		tlsCfg = tr.TLSClientConfig.Clone()
	} else {
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
	}
	tlsCfg.InsecureSkipVerify = true
	tlsCfg.ServerName = strings.TrimSpace(serverName)
	tr.TLSClientConfig = tlsCfg
	clone.Transport = tr
	return &clone
}

func (s *Server) reconActionVhostAndCNAME(ctx context.Context, taskID int64, targetURL, rootDomain string, prefixes []string) (map[string]any, error) {
	targetURL = strings.TrimSpace(targetURL)
	rootDomain = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(rootDomain), "*."))
	if targetURL == "" || rootDomain == "" {
		return nil, errors.New("target_url and root_domain are required for action=vhost_and_cname")
	}
	if err := s.checkTaskURL(taskID, targetURL); err != nil {
		return nil, err
	}
	if len(prefixes) == 0 {
		prefixes = defaultVhostPrefixes
	}
	baseClient := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)
	ua := s.taskUserAgent(taskID)

	// Calibrate default vhost baseline using 2 random nonexistent Host headers.
	// Each probe gets its own SNI server name so a bare origin IP can route to
	// the same virtual host the Host header is asking for.
	var baselines []vhostProbeFingerprint
	for i := 0; i < 2; i++ {
		canary := randomCanaryLabel() + "." + rootDomain
		client := newVhostProbeHTTPClient(baseClient, canary)
		fp, _, err := probeVhostOne(ctx, client, targetURL, canary, ua)
		client.CloseIdleConnections()
		if err == nil {
			baselines = append(baselines, fp)
		}
	}

	var discovered []map[string]any
	for _, pref := range prefixes {
		if ctx.Err() != nil {
			break
		}
		pref = strings.ToLower(strings.TrimSpace(pref))
		if pref == "" {
			continue
		}
		candHost := pref + "." + rootDomain
		if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
			if ok, err := s.m.Assets().TaskAllowsHostAuthorized(taskID, candHost); err != nil || !ok {
				continue
			}
		}
		client := newVhostProbeHTTPClient(baseClient, candHost)
		fp, loc, err := probeVhostOne(ctx, client, targetURL, candHost, ua)
		client.CloseIdleConnections()
		if err != nil {
			continue
		}
		if vhostDiffersFromBaseline(fp, baselines) {
			discovered = append(discovered, map[string]any{
				"host":     candHost,
				"status":   fp.Status,
				"bytes":    fp.Length,
				"sha256":   fp.SHA256,
				"location": loc,
			})
		}
	}
	var discoveredHosts []string
	for _, row := range discovered {
		if h, _ := row["host"].(string); h != "" {
			discoveredHosts = append(discoveredHosts, h)
		}
	}
	persisted := autoPersistReconSubdomains(s.reconAssetStoreForTask(taskID), taskID, reconSubdomainObservationsFromHosts(discoveredHosts))
	return map[string]any{
		"action":                    "vhost_and_cname",
		"target_url":                targetURL,
		"root_domain":               rootDomain,
		"baselines":                 baselines,
		"prefixes_tested":           len(prefixes),
		"discovered_vhost":          discovered,
		"auto_persisted_subdomains": persisted,
	}, nil
}

// --- Action 5: Soft-404-Calibrated API Spec / Debug / Metadata Prober -------

func (s *Server) reconActionSpecsAndHistory(ctx context.Context, taskID int64, baseURL string) (map[string]any, error) {
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if baseURL == "" {
		return nil, errors.New("valid http(s) base_url is required for action=specs_and_history (pass target_url or base_url)")
	}
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, errors.New("valid http(s) base_url is required for action=specs_and_history (pass target_url or base_url)")
	}
	if err := netguard.Policy(baseURL); err != nil {
		return nil, fmt.Errorf("blocked by SSRF/network guard: %w", err)
	}
	if taskID > 0 && s != nil && s.m != nil && s.m.Assets() != nil {
		if ok, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname()); aerr != nil || !ok {
			return nil, fmt.Errorf("host %q is outside authorized task scope", u.Hostname())
		}
	}
	client := s.buildWorkbenchHTTPClient(taskID, nil, false, 10*time.Second)
	ua := s.taskUserAgent(taskID)

	// Calibrate soft-404 baseline on a random nonexistent path.
	var soft404 []vhostProbeFingerprint
	if fp, _, berr := probeVhostOne(ctx, client, baseURL+"/"+randomCanaryLabel(), u.Host, ua); berr == nil {
		soft404 = append(soft404, fp)
	}

	var hits []map[string]any
	for _, p := range defaultSpecPaths {
		if ctx.Err() != nil {
			break
		}
		full := baseURL + p
		method := http.MethodGet
		if strings.HasSuffix(p, "heapdump") {
			// Corben Leo rule: verify /actuator/heapdump via HEAD so we never pull a 500MB dump.
			method = http.MethodHead
		}
		req, rerr := http.NewRequestWithContext(ctx, method, full, nil)
		if rerr != nil {
			continue
		}
		req.Header.Set("User-Agent", ua)
		resp, derr := client.Do(req)
		if derr != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
		_ = resp.Body.Close()
		if resp.StatusCode == 404 || resp.StatusCode == 410 || resp.StatusCode == 429 || resp.StatusCode >= 500 {
			continue
		}
		if p == "/.git/HEAD" && !strings.HasPrefix(strings.TrimSpace(string(body)), "ref: refs/") {
			continue
		}
		if p == "/actuator/heapdump" && resp.StatusCode != 200 {
			continue
		}
		sum := sha256.Sum256(body)
		fp := vhostProbeFingerprint{Status: resp.StatusCode, Length: len(body), SHA256: hex.EncodeToString(sum[:8])}
		if method == http.MethodGet && !vhostDiffersFromBaseline(fp, soft404) {
			continue
		}
		snippet := string(body)
		if len(snippet) > 400 {
			snippet = snippet[:400]
		}
		hits = append(hits, map[string]any{
			"url":          full,
			"status":       resp.StatusCode,
			"content_type": resp.Header.Get("Content-Type"),
			"bytes":        len(body),
			"preview":      agent.WrapUntrustedTargetData("hidden_gem_recon:"+full, snippet),
		})
	}
	return map[string]any{
		"action":        "specs_and_history",
		"base_url":      baseURL,
		"paths_checked": len(defaultSpecPaths),
		"hits":          hits,
	}, nil
}

// --- CoreTool Registration --------------------------------------------------

func (s *Server) toolHiddenGemRecon() actool.CoreTool {
	return wrTool(hiddenGemReconToolName,
		"Deterministic PURE-RECON & ASSET-RANKING engine for wide-scope/wildcard programs (zero exploit testing, zero DAST). Actions:\n"+
			"- permute: multi-level alterx + wildcard-filtered dnsx (-wd) + dangling CNAME detection (finds non-CT staging/dev/internal/v2/3rd-level hosts)\n"+
			"- ports_and_tls: naabu non-standard web/API ports (8080,8443,9443,3000,9090,...) + httpx + live TLS SAN extraction\n"+
			"- intel_pivot: smart HTML <link rel=icon> MMH3+MD5 favicon hash + 7-provider service_intel (Shodan, FOFA, URLScan, SecurityTrails, VirusTotal, LeakIX, Netlas) + THC API + ProjectDiscovery Chaos + Postman Public Network\n"+
			"- thc_lookup: zero-key ip.thc.org /sb/ + /cn/ paginated lookup for root domains or bare IPs\n"+
			"- chaos_lookup: ProjectDiscovery Chaos public index+zip + live Chaos DNS API (returns novel in-scope subdomains)\n"+
			"- zoomeye_lookup: ZoomEye free web-index dorking (domain=\"apex\", wildcard, optional IS_NEW/IS_CHANGED, custom dorks) + qid detail mining of SSL SAN/headers/bodies for extra in-apex hosts (optional zoomeye_jwt raises page size 10 -> 50)\n"+
			"- dork_recon: real Google/search dorking (Serper -> Brave -> Tavily -> Wayback CDX; never DDG) for hidden subdomains, admin/API paths, artifacts, and external SaaS/GitHub/Postman leads\n"+
			"- estate_pivot: horizontal expansion via CSP headers, GTM/GA4/UA containers (gtm.js + FOFA pivot), SPF CIDRs/includes, DMARC domains, NS/AXFR check, PTR reverse-DNS, and OTX/HackerTarget passive DNS\n"+
			"- origin_check: hakoriginfinder-style direct origin-IP confirmation behind Cloudflare/Akamai (pure response fingerprinting)\n"+
			"- vhost_and_cname: baseline-calibrated Host: virtual-host discovery on shared ALB/Nginx IPs\n"+
			"- specs_and_history: soft-404-calibrated inventory of OpenAPI/Swagger, GraphQL, Actuator/metrics, OIDC/JWKS, /.git/HEAD, robots/sitemap\n"+
			"- cloud_and_maps: passive JS bundle mining for .js.map sourcemaps, S3/GCS/Azure/Firebase references, RFC1918 IPs, and unlinked API routes\n"+
			"- rank_assets: odd-one-out fingerprint clustering + CDN vs direct-origin separation + Haddix heat-map priority ranking",
		objSchema(map[string]any{
			"action":              map[string]any{"type": "string", "enum": []string{"permute", "ports_and_tls", "intel_pivot", "thc_lookup", "chaos_lookup", "zoomeye_lookup", "dork_recon", "estate_pivot", "origin_check", "vhost_and_cname", "specs_and_history", "cloud_and_maps", "rank_assets"}},
			"root_domain":         strParam("Target root domain or bare IP (for permute, intel_pivot, thc_lookup, chaos_lookup, dork_recon, estate_pivot, origin_check, vhost_and_cname)"),
			"cnames_only":         map[string]any{"type": "boolean", "description": "For thc_lookup: fetch only CNAME records (/cn/)"},
			"max_pages":           map[string]any{"type": "integer", "description": "Pages per query: for thc_lookup pages of 100 entries (default 3, max 5); for zoomeye_lookup search pages (default 1, max 5)"},
			"seeds":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional known subdomains to learn naming grammar from (for permute)"},
			"hosts":               map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Authorized hosts or candidate IPs (for ports_and_tls, origin_check, rank_assets)"},
			"custom_dorks":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional extra search dork queries (for dork_recon; raw ZoomEye dorks like port=\"8080\" && domain=\"apex\" for zoomeye_lookup)"},
			"js_urls":             map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional extra .js URLs to probe for .js.map sourcemaps (for cloud_and_maps)"},
			"ports":               strParam("Optional comma-separated ports for ports_and_tls (default: 8080,8443,8000,8008,8888,9000,9090,9443,3000,4000,5000,7001,7443,10443)"),
			"target_url":          strParam("Full http(s) URL (for intel_pivot favicon fetch, vhost_and_cname IP/ALB endpoint, or specs_and_history base_url)"),
			"base_url":            strParam("Alias for target_url; accepted by specs_and_history as the base URL to probe"),
			"org_query":           strParam("Optional organization/brand search term for Postman Public Network (for intel_pivot)"),
			"prefixes":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional custom vhost prefixes for vhost_and_cname"},
			"max_candidates":      map[string]any{"type": "integer", "description": "Max permutation candidates for permute (default 1200, max 2500)"},
			"include_new_changes": map[string]any{"type": "boolean", "description": "For zoomeye_lookup: also run IS_NEW=true and IS_CHANGED=true dorks for freshly indexed/changed hosts"},
			"max_detail":          map[string]any{"type": "integer", "description": "For zoomeye_lookup: max /api/search_info qid detail calls (default 10, max 30)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Action        string   `json:"action"`
				RootDomain    string   `json:"root_domain"`
				Seeds         []string `json:"seeds"`
				Hosts         []string `json:"hosts"`
				CustomDorks   []string `json:"custom_dorks"`
				JSURLs        []string `json:"js_urls"`
				Ports         string   `json:"ports"`
				TargetURL     string   `json:"target_url"`
				BaseURL       string   `json:"base_url"`
				OrgQuery      string   `json:"org_query"`
				Prefixes      []string `json:"prefixes"`
				MaxCandidates int      `json:"max_candidates"`
				CNAMEsOnly    bool     `json:"cnames_only"`
				MaxPages      int      `json:"max_pages"`
				IncludeNew    bool     `json:"include_new_changes"`
				MaxDetail     int      `json:"max_detail"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			if a.TargetURL == "" {
				a.TargetURL = a.BaseURL
			}
			taskID := runctx.From(ctx).TaskID
			var (
				res map[string]any
				err error
			)
			switch strings.ToLower(strings.TrimSpace(a.Action)) {
			case "permute":
				res, err = s.reconActionPermute(ctx, taskID, a.RootDomain, a.Seeds, a.MaxCandidates)
			case "ports_and_tls":
				res, err = s.reconActionPortsAndTLS(ctx, taskID, a.Hosts, a.Ports)
			case "intel_pivot":
				res, err = s.reconActionIntelPivot(ctx, taskID, a.RootDomain, a.TargetURL, a.OrgQuery)
			case "thc_lookup":
				res, err = s.reconActionTHCLookup(ctx, taskID, a.RootDomain, a.CNAMEsOnly, a.MaxPages)
			case "chaos_lookup":
				res, err = s.reconActionChaosLookup(ctx, taskID, a.RootDomain, a.OrgQuery)
			case "zoomeye_lookup":
				res, err = s.reconActionZoomEyeLookup(ctx, taskID, a.RootDomain, a.CustomDorks, a.IncludeNew, a.MaxPages, a.MaxDetail)
			case "dork_recon":
				res, err = s.reconActionDorkRecon(ctx, taskID, a.RootDomain, a.CustomDorks)
			case "estate_pivot":
				res, err = s.reconActionEstatePivot(ctx, taskID, a.RootDomain, a.TargetURL)
			case "origin_check":
				res, err = s.reconActionOriginCheck(ctx, taskID, a.RootDomain, a.Hosts)
			case "vhost_and_cname":
				res, err = s.reconActionVhostAndCNAME(ctx, taskID, a.TargetURL, a.RootDomain, a.Prefixes)
			case "specs_and_history":
				res, err = s.reconActionSpecsAndHistory(ctx, taskID, a.TargetURL)
			case "cloud_and_maps":
				res, err = s.reconActionCloudAndMaps(ctx, taskID, a.JSURLs)
			case "rank_assets":
				res, err = s.reconActionRankAssets(ctx, taskID, a.Hosts)
			default:
				return actool.Errorf("action must be one of permute, ports_and_tls, intel_pivot, thc_lookup, chaos_lookup, zoomeye_lookup, dork_recon, estate_pivot, origin_check, vhost_and_cname, specs_and_history, cloud_and_maps, rank_assets"), nil
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		})
}
