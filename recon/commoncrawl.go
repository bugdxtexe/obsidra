package recon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/requestpolicy"
)

// defaultCommonCrawlBaseURL is the index root, not a pinned collection: the
// active Common Crawl collection changes every few weeks, and a hardcoded
// CC-MAIN-2025-30-index goes stale (and eventually 404s). The source resolves
// the newest collection from <root>/collinfo.json at run time. Operators can
// still pin an exact index URL through Options.CommonCrawlBaseURL.
const defaultCommonCrawlBaseURL = "https://index.commoncrawl.org/"

// fallbackCommonCrawlCollection is only used when live collinfo.json discovery
// fails (network error, malformed response, no usable collection). It is a
// last-resort safe fallback so an archive run can still try a known endpoint
// instead of failing before any query; operators can pin a newer collection
// via Options.CommonCrawlBaseURL.
const fallbackCommonCrawlCollection = "CC-MAIN-2025-30"

const maxCommonCrawlCollInfoBytes = 1 << 20

var commonCrawlCollectionIDRe = regexp.MustCompile(`^CC-MAIN-(\d{4})-(\d{2})$`)

type commonCrawlCollection struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	CDXAPI string `json:"cdx-api"`
}

func newCommonCrawlSource(client *http.Client, base *url.URL) Source {
	src := &cdxSource{
		name: "commoncrawl", client: client, base: base,
		fields: "timestamp,url,mime,mime-detected,status,digest,length,offset,filename",
	}
	if isDefaultCommonCrawlRoot(base) {
		return &commonCrawlSource{cdxSource: src, client: client, root: base}
	}
	return src
}

// commonCrawlSource resolves the newest collection index once, then delegates
// to the CDX source. It exists so the discovery stays inside the Common Crawl
// adapter instead of changing the generic CDX client.
type commonCrawlSource struct {
	*cdxSource
	client *http.Client
	root   *url.URL
}

func (s *commonCrawlSource) Run(ctx context.Context, store *db.ReconStore, req Request, emit func(db.Observation) error) error {
	if isDefaultCommonCrawlRoot(s.cdxSource.base) {
		index, err := resolveCommonCrawlIndex(ctx, s.client, s.root)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			index = fallbackCommonCrawlIndexURL(s.root)
		}
		s.cdxSource.base = index
	}
	return s.cdxSource.Run(ctx, store, req, emit)
}

func isDefaultCommonCrawlRoot(u *url.URL) bool {
	if u == nil {
		return false
	}
	return strings.EqualFold(u.Hostname(), "index.commoncrawl.org") &&
		(u.Path == "" || u.Path == "/") && u.RawQuery == "" && u.Fragment == ""
}

// resolveCommonCrawlIndex fetches collinfo.json from root and selects the
// newest collection index. It is pure apart from the bounded collinfo GET.
func resolveCommonCrawlIndex(ctx context.Context, client *http.Client, root *url.URL) (*url.URL, error) {
	if root == nil || root.Host == "" {
		return nil, errors.New("common crawl index root is not configured")
	}
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	collInfoURL := *root
	collInfoURL.Path = strings.TrimRight(root.Path, "/") + "/collinfo.json"
	collInfoURL.RawQuery = ""
	collInfoURL.Fragment = ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, collInfoURL.String(), nil)
	if err != nil {
		return nil, errors.New("common crawl collinfo request could not be constructed")
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("User-Agent", requestpolicy.DefaultAssessmentUserAgent)
	response, err := client.Do(request)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("common crawl collinfo request failed")
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 64<<10))
		return nil, fmt.Errorf("common crawl collinfo returned HTTP %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxCommonCrawlCollInfoBytes+1))
	if err != nil {
		return nil, errors.New("common crawl collinfo could not be read")
	}
	if len(body) > maxCommonCrawlCollInfoBytes {
		return nil, errors.New("common crawl collinfo is too large")
	}
	return selectCommonCrawlIndex(body, root)
}

// selectCommonCrawlIndex chooses the newest CC-MAIN-YYYY-WW collection from a
// collinfo.json body and returns its CDX index URL. A cdx-api value is used
// only when it stays on the configured index origin with the same scheme and
// an "-index" path; otherwise the URL is constructed from the root and the
// validated collection ID. Foreign or malformed cdx-api values are ignored.
func selectCommonCrawlIndex(body []byte, root *url.URL) (*url.URL, error) {
	if root == nil || root.Host == "" {
		return nil, errors.New("common crawl index root is not configured")
	}
	var entries []commonCrawlCollection
	if err := json.Unmarshal(body, &entries); err != nil {
		return nil, errors.New("common crawl collinfo is malformed")
	}
	bestYear, bestWeek := -1, -1
	bestID, bestAPI := "", ""
	for _, entry := range entries {
		id := strings.TrimSpace(entry.ID)
		if id == "" {
			id = strings.TrimSpace(entry.Name)
		}
		match := commonCrawlCollectionIDRe.FindStringSubmatch(id)
		if match == nil {
			continue
		}
		year, errYear := strconv.Atoi(match[1])
		week, errWeek := strconv.Atoi(match[2])
		if errYear != nil || errWeek != nil {
			continue
		}
		if year > bestYear || (year == bestYear && week > bestWeek) {
			bestYear, bestWeek = year, week
			bestID, bestAPI = id, entry.CDXAPI
		}
	}
	if bestYear < 0 {
		return nil, errors.New("common crawl collinfo has no usable collection")
	}
	if api := validCommonCrawlCDXAPI(bestAPI, root); api != nil {
		return api, nil
	}
	return commonCrawlCollectionIndexURL(root, bestID), nil
}

func validCommonCrawlCDXAPI(raw string, root *url.URL) *url.URL {
	raw = strings.TrimSpace(raw)
	if raw == "" || root == nil {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return nil
	}
	if !strings.EqualFold(u.Scheme, root.Scheme) ||
		!strings.EqualFold(u.Hostname(), root.Hostname()) ||
		u.Port() != root.Port() {
		return nil
	}
	if !strings.HasSuffix(strings.TrimRight(u.Path, "/"), "-index") {
		return nil
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.RawQuery = ""
	u.Fragment = ""
	return u
}

func commonCrawlCollectionIndexURL(root *url.URL, collectionID string) *url.URL {
	u := *root
	u.Path = strings.TrimRight(root.Path, "/") + "/" + collectionID + "-index"
	u.RawQuery = ""
	u.Fragment = ""
	return &u
}

func fallbackCommonCrawlIndexURL(root *url.URL) *url.URL {
	if root == nil {
		root = &url.URL{Scheme: "https", Host: "index.commoncrawl.org"}
	}
	return commonCrawlCollectionIndexURL(root, fallbackCommonCrawlCollection)
}
