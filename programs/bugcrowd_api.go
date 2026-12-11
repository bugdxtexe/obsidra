package programs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/renderer/html"
	"obsidra/requestpolicy"
)

// The Bugcrowd Hacker API (https://docs.bugcrowd.com/hacker-api/latest/) is the
// supported, token-authenticated read path. It replaces the undocumented web
// JSON endpoints for engagements, scope and briefs; the legacy session cookie
// remains optional for the two things the Hacker API does not expose:
// pending invitations and public program statistics.
const bugcrowdAPIBaseURL = "https://hacker-api.bugcrowd.com"

var (
	// ErrBugcrowdAPIAuth means the token is invalid, expired, revoked, or lacks
	// the read:engagement_list scope. It is deliberately distinct from a dead
	// session cookie: reconnecting the browser session cannot fix it.
	ErrBugcrowdAPIAuth = errors.New("bugcrowd: Hacker API token rejected (invalid, expired, revoked, or missing read:engagement_list)")
	// ErrBugcrowdAPIRateLimited means the API asked us to slow down.
	ErrBugcrowdAPIRateLimited = errors.New("bugcrowd: Hacker API rate limited")
	errBugcrowdAPINotFound    = errors.New("bugcrowd: Hacker API resource not found")
)

// NormalizeBugcrowdAPIToken accepts either the full Authorization value copied
// from Bugcrowd ("Token id:secret") or just the "id:secret" part, and returns
// the header value. It never logs or returns the token in an error.
func NormalizeBugcrowdAPIToken(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", nil
	}
	if strings.ContainsAny(s, "\r\n\x00") {
		return "", errors.New("the API token contains control characters")
	}
	if len(s) > 4096 {
		return "", errors.New("the API token is too long")
	}
	if strings.HasPrefix(strings.ToLower(s), "token ") {
		s = strings.TrimSpace(s[len("token "):])
	}
	if s == "" {
		return "", errors.New("the API token is empty")
	}
	return "Token " + s, nil
}

type bugcrowdAPIEngagement struct {
	ID         string `json:"id"`
	Type       string `json:"type"`
	Attributes struct {
		Code             string  `json:"code"`
		State            string  `json:"state"`
		StartsAt         *string `json:"starts_at"`
		EndsAt           *string `json:"ends_at"`
		ArchivedAt       *string `json:"archived_at"`
		Name             string  `json:"name"`
		EngagementType   string  `json:"engagement_type"`
		Tagline          string  `json:"tagline"`
		SafeHarborStatus string  `json:"safe_harbor_status"`
		Industry         *string `json:"industry"`
		IsDemo           bool    `json:"is_demo"`
	} `json:"attributes"`
}

type bugcrowdAPIEngagementPage struct {
	Data       []bugcrowdAPIEngagement `json:"data"`
	Pagination struct {
		Offset     int  `json:"offset"`
		Limit      *int `json:"limit"`
		TotalCount int  `json:"total_count"`
		HasMore    bool `json:"has_more"`
	} `json:"pagination"`
}

type bugcrowdAPIMoney struct {
	MinCents *int64 `json:"min_cents"`
	MaxCents *int64 `json:"max_cents"`
}

type bugcrowdAPIRewardRange struct {
	P1 *bugcrowdAPIMoney `json:"p1"`
	P2 *bugcrowdAPIMoney `json:"p2"`
	P3 *bugcrowdAPIMoney `json:"p3"`
	P4 *bugcrowdAPIMoney `json:"p4"`
	P5 *bugcrowdAPIMoney `json:"p5"`
}

type bugcrowdAPITarget struct {
	ID                     string                  `json:"id"`
	Type                   string                  `json:"type"`
	Value                  string                  `json:"value"`
	Description            *string                 `json:"description"`
	TargetGroupName        string                  `json:"target_group_name"`
	TargetGroupDescription string                  `json:"target_group_description"`
	Categories             []string                `json:"categories"`
	RewardRange            *bugcrowdAPIRewardRange `json:"reward_range"`
}

type bugcrowdAPIScope struct {
	EngagementID  string              `json:"engagement_id"`
	VRTVersion    string              `json:"vrt_version"`
	LastUpdatedAt *string             `json:"last_updated_at"`
	InScope       []bugcrowdAPITarget `json:"in_scope"`
}

type bugcrowdAPIBrief struct {
	EngagementID          string  `json:"engagement_id"`
	VersionID             string  `json:"version_id"`
	PublishedAt           *string `json:"published_at"`
	Name                  string  `json:"name"`
	Tagline               string  `json:"tagline"`
	Description           string  `json:"description"`
	TargetsOverview       string  `json:"targets_overview"`
	AdditionalInformation string  `json:"additional_information"`
}

func (c *BugcrowdClient) apiBase() string {
	if raw := strings.TrimRight(strings.TrimSpace(c.APIBaseURL), "/"); raw != "" {
		return raw
	}
	return bugcrowdAPIBaseURL
}

func (c *BugcrowdClient) apiAuthHeader() string {
	t := strings.TrimSpace(c.APIToken)
	if t == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(t), "token ") {
		return "Token " + strings.TrimSpace(t[len("token "):])
	}
	return "Token " + t
}

// apiDo performs one Hacker API request, retrying 429 and 5xx once. The token
// travels only in the Authorization header and is never included in errors.
func (c *BugcrowdClient) apiDo(ctx context.Context, requestURI string) (*bugcrowdResponse, error) {
	for attempt := 0; ; attempt++ {
		if err := c.throttle(ctx); err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.apiBase()+requestURI, nil)
		if err != nil {
			return nil, fmt.Errorf("bugcrowd: build API request: %w", err)
		}
		req.Header.Set("User-Agent", requestpolicy.DefaultAssessmentUserAgent)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Authorization", c.apiAuthHeader())
		res, err := c.httpClient().Do(req)
		if err != nil {
			return nil, fmt.Errorf("bugcrowd: Hacker API request: %w", err)
		}
		body, rerr := io.ReadAll(io.LimitReader(res.Body, 16<<20))
		_ = res.Body.Close()
		if rerr != nil {
			return nil, fmt.Errorf("bugcrowd: read Hacker API response: %w", rerr)
		}
		out := &bugcrowdResponse{Status: res.StatusCode, Header: res.Header, Body: body}
		if attempt > 0 {
			return out, nil
		}
		var wait time.Duration
		switch {
		case res.StatusCode == http.StatusTooManyRequests:
			wait = bugcrowdRetryDelay(res.Header.Get("Retry-After"))
		case res.StatusCode >= 500:
			wait = bugcrowdRetryWait()
		default:
			return out, nil
		}
		if err := sleepContext(ctx, wait); err != nil {
			return nil, err
		}
	}
}

func (c *BugcrowdClient) apiGetJSON(ctx context.Context, requestURI string, into any) error {
	res, err := c.apiDo(ctx, requestURI)
	if err != nil {
		return err
	}
	switch res.Status {
	case http.StatusOK:
		if err := json.Unmarshal(res.Body, into); err != nil {
			return fmt.Errorf("bugcrowd: decode Hacker API response: %w", err)
		}
		return nil
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrBugcrowdAPIAuth
	case http.StatusTooManyRequests:
		return ErrBugcrowdAPIRateLimited
	case http.StatusNotFound:
		return errBugcrowdAPINotFound
	default:
		return fmt.Errorf("bugcrowd: Hacker API HTTP %d", res.Status)
	}
}

func bugcrowdAPITime(raw *string) *time.Time {
	if raw == nil {
		return nil
	}
	s := strings.TrimSpace(*raw)
	if s == "" {
		return nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return nil
	}
	return &t
}

func (c *BugcrowdClient) apiSnapshot(e bugcrowdAPIEngagement) Snapshot {
	a := e.Attributes
	state := "open"
	if a.ArchivedAt != nil && strings.TrimSpace(*a.ArchivedAt) != "" {
		state = "closed"
	} else if ends := bugcrowdAPITime(a.EndsAt); ends != nil && ends.Before(c.now()) {
		state = "closed"
	}
	snap := Snapshot{
		Platform:           PlatformBugcrowd,
		ExternalID:         strings.TrimSpace(e.ID),
		Handle:             strings.TrimSpace(a.Code),
		Name:               strings.TrimSpace(a.Name),
		State:              state,
		SubmissionState:    bugcrowdSubmissionState(a.State),
		StartedAcceptingAt: bugcrowdAPITime(a.StartsAt),
		// The Hacker API has no private/invited field and no unambiguous
		// open-vs-invite-only flag. Leave AccessKnown false so the poller
		// preserves values learned by the legacy session listing.
		AccessKnown: false,
	}
	switch strings.ToLower(strings.TrimSpace(a.EngagementType)) {
	case "bug bounty":
		snap.OffersBounties = true
		snap.OffersBountiesKnown = true
	case "vulnerability disclosure":
		snap.OffersBounties = false
		snap.OffersBountiesKnown = true
	default:
		// "Open Bug Bounty" is ambiguous: some pay, some are VDPs. The
		// scope read supplies the authoritative value.
		snap.OffersBountiesKnown = false
	}
	return snap
}

func (c *BugcrowdClient) apiListEngagements(ctx context.Context, addInvites bool) ([]Snapshot, error) {
	seen := map[string]bool{}
	engagements := make(map[string]bugcrowdAPIEngagement)
	var out []Snapshot
	total := -1
	for offset, page := 0, 0; ; page++ {
		if page >= 100 {
			return nil, fmt.Errorf("bugcrowd: Hacker API engagements exceeded %d pages", page)
		}
		var p bugcrowdAPIEngagementPage
		uri := fmt.Sprintf("/v1/engagements?limit=100&offset=%d", offset)
		if err := c.apiGetJSON(ctx, uri, &p); err != nil {
			return nil, fmt.Errorf("bugcrowd: list engagements: %w", err)
		}
		if total < 0 {
			total = p.Pagination.TotalCount
			if total < 0 {
				return nil, errors.New("bugcrowd: Hacker API engagements response has no pagination.total_count")
			}
		}
		if len(p.Data) == 0 && p.Pagination.HasMore {
			return nil, errors.New("bugcrowd: Hacker API engagements pagination returned an empty page with has_more=true")
		}
		for _, e := range p.Data {
			if strings.TrimSpace(e.ID) == "" || strings.TrimSpace(e.Attributes.Code) == "" {
				return nil, errors.New("bugcrowd: Hacker API engagement is missing id or code")
			}
			code := strings.TrimSpace(e.Attributes.Code)
			if seen[code] {
				continue
			}
			seen[code] = true
			engagements[code] = e
			if e.Attributes.IsDemo {
				continue
			}
			out = append(out, c.apiSnapshot(e))
		}
		if !p.Pagination.HasMore {
			break
		}
		offset += len(p.Data)
	}
	if total > 0 && len(seen) < total {
		return nil, fmt.Errorf("bugcrowd: Hacker API listing returned %d of %d engagements", len(seen), total)
	}
	c.apiMu.Lock()
	c.apiEngagements = engagements
	c.apiMu.Unlock()
	if addInvites && strings.TrimSpace(c.Session) != "" {
		out = c.addInvited(ctx, out)
	}
	return out, nil
}

func (c *BugcrowdClient) apiEngagement(ctx context.Context, handle string) (bugcrowdAPIEngagement, bool, error) {
	handle = strings.TrimSpace(handle)
	c.apiMu.Lock()
	e, ok := c.apiEngagements[handle]
	c.apiMu.Unlock()
	if ok {
		return e, true, nil
	}
	if _, err := c.apiListEngagements(ctx, false); err != nil {
		return bugcrowdAPIEngagement{}, false, err
	}
	c.apiMu.Lock()
	defer c.apiMu.Unlock()
	if e, ok := c.apiEngagements[handle]; ok {
		return e, true, nil
	}
	for code, e := range c.apiEngagements {
		if strings.EqualFold(code, handle) {
			return e, true, nil
		}
	}
	return bugcrowdAPIEngagement{}, false, nil
}

func (r *bugcrowdAPIRewardRange) hasReward() bool {
	if r == nil {
		return false
	}
	for _, m := range []*bugcrowdAPIMoney{r.P1, r.P2, r.P3, r.P4, r.P5} {
		if m == nil {
			continue
		}
		if (m.MinCents != nil && *m.MinCents > 0) || (m.MaxCents != nil && *m.MaxCents > 0) {
			return true
		}
	}
	return false
}

func (r *bugcrowdAPIRewardRange) p1Max() float64 {
	if r == nil || r.P1 == nil || r.P1.MaxCents == nil {
		return 0
	}
	return float64(*r.P1.MaxCents) / 100
}

func bugcrowdAPIBountyTable(r *bugcrowdAPIRewardRange) BountyTable {
	if r == nil {
		return BountyTable{}
	}
	table := BountyTable{Currency: "USD", UseRange: true}
	amounts := []struct {
		sev string
		m   *bugcrowdAPIMoney
	}{{"P1", r.P1}, {"P2", r.P2}, {"P3", r.P3}, {"P4", r.P4}, {"P5", r.P5}}
	for _, a := range amounts {
		if a.m == nil {
			continue
		}
		row := BountyRow{Severity: a.sev, Range: true}
		if a.m.MinCents != nil {
			row.Min = float64(*a.m.MinCents) / 100
		}
		if a.m.MaxCents != nil {
			row.Max = float64(*a.m.MaxCents) / 100
		}
		if row.Min == 0 && row.Max == 0 {
			continue
		}
		table.Rows = append(table.Rows, row)
	}
	if len(table.Rows) == 0 {
		return BountyTable{}
	}
	return table
}

func bugcrowdAPIScopeItems(scope bugcrowdAPIScope) ([]ScopeItem, BountyTable, bool) {
	var out []ScopeItem
	index := map[string]int{}
	var bestRange *bugcrowdAPIRewardRange
	bestP1 := -1.0
	offers := false
	for _, t := range scope.InScope {
		ident := strings.TrimSpace(t.Value)
		if ident == "" {
			continue
		}
		typ := strings.ToLower(strings.TrimSpace(t.Type))
		if typ == "" {
			typ = "other"
		}
		desc := ""
		if t.Description != nil {
			desc = strings.TrimSpace(*t.Description)
		}
		bounty := t.RewardRange.hasReward()
		if bounty {
			offers = true
		}
		item := ScopeItem{
			ExternalID:            strings.TrimSpace(t.ID),
			AssetType:             typ,
			Identifier:            ident,
			EligibleForSubmission: true,
			EligibleForBounty:     bounty,
			Instruction:           desc,
		}
		if p1 := t.RewardRange.p1Max(); p1 > bestP1 {
			bestP1 = p1
			bestRange = t.RewardRange
		}
		if i, seen := index[item.Key()]; seen {
			out[i].EligibleForBounty = out[i].EligibleForBounty || item.EligibleForBounty
			if out[i].Instruction == "" {
				out[i].Instruction = item.Instruction
			}
			continue
		}
		index[item.Key()] = len(out)
		out = append(out, item)
	}
	return out, bugcrowdAPIBountyTable(bestRange), offers
}

// markdownToPlain renders the Hacker API's Markdown brief fields to the same
// plain-text shape the legacy HTML brief produced, so switching a program to
// the API does not report a policy edit caused only by formatting.
var (
	mdHeadingNoSpace = regexp.MustCompile(`(?m)^(\s{0,3}#{1,6})([^\s#])`)
	mdHorizontalRule = regexp.MustCompile(`(?m)^\s*(?:-{3,}|_{3,}|\*{3,})\s*$`)
	mdLinkSpace      = regexp.MustCompile(`\]\s+\(`)
)

func markdownToPlain(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	s := strings.ReplaceAll(raw, "\r\n", "\n")
	s = mdHorizontalRule.ReplaceAllString(s, "")
	s = mdHeadingNoSpace.ReplaceAllString(s, "$1 $2")
	s = mdLinkSpace.ReplaceAllString(s, "](")
	var buf bytes.Buffer
	md := goldmark.New(
		goldmark.WithExtensions(extension.Table, extension.Strikethrough),
		goldmark.WithRendererOptions(html.WithUnsafe()),
	)
	if err := md.Convert([]byte(s), &buf); err != nil {
		return stripHTMLText(s)
	}
	return stripHTMLText(buf.String())
}

func bugcrowdAPIPolicy(b bugcrowdAPIBrief) string {
	parts := []string{
		markdownToPlain(b.TargetsOverview),
		markdownToPlain(b.Description),
		markdownToPlain(b.AdditionalInformation),
	}
	kept := parts[:0]
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "\n\n")
}

func (c *BugcrowdClient) apiScopeError(handle string, err error) error {
	switch {
	case errors.Is(err, ErrBugcrowdAPIAuth), errors.Is(err, ErrBugcrowdAPIRateLimited),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return err
	default:
		return fmt.Errorf("%w: bugcrowd program %s: %v", ErrScopeUnavailable, handle, err)
	}
}

func (c *BugcrowdClient) fetchScopesWithDetailAPI(ctx context.Context, handle string) ([]ScopeItem, ScopeDetail, error) {
	eng, ok, err := c.apiEngagement(ctx, handle)
	if err != nil {
		return nil, ScopeDetail{}, err
	}
	if !ok {
		return nil, ScopeDetail{}, fmt.Errorf("%w: bugcrowd program %s is not visible to this API token", ErrScopeUnavailable, handle)
	}
	var scope bugcrowdAPIScope
	if err := c.apiGetJSON(ctx, "/v1/engagements/"+url.PathEscape(eng.ID)+"/scope", &scope); err != nil {
		return nil, ScopeDetail{}, c.apiScopeError(handle, err)
	}
	items, table, offers := bugcrowdAPIScopeItems(scope)
	// The scope's per-target reward ranges are authoritative for ambiguous
	// "Open Bug Bounty" engagements. An explicit engagement type wins over an
	// empty reward set, because a managed bug bounty can hide its ranges.
	switch strings.ToLower(strings.TrimSpace(eng.Attributes.EngagementType)) {
	case "bug bounty":
		offers = true
	case "vulnerability disclosure":
		offers = false
	}
	scopeTotal := len(items)
	detail := ScopeDetail{
		SubmissionState:    bugcrowdSubmissionState(eng.Attributes.State),
		BountyTable:        table,
		BountyFetched:      true,
		OffersBounties:     &offers,
		StartedAcceptingAt: bugcrowdAPITime(eng.Attributes.StartsAt),
		// IN-20: the whole scope object was returned by this one read; assert
		// completeness positively with its own count.
		ScopeComplete: true,
		ScopeTotal:    &scopeTotal,
	}
	if t := bugcrowdAPITime(scope.LastUpdatedAt); t != nil {
		detail.LastChangedAt = t
	}
	var brief bugcrowdAPIBrief
	if err := c.apiGetJSON(ctx, "/v1/engagements/"+url.PathEscape(eng.ID)+"/brief", &brief); err == nil {
		detail.Policy = bugcrowdAPIPolicy(brief)
		detail.PolicyFetched = true
		if published := bugcrowdAPITime(brief.PublishedAt); published != nil &&
			(detail.LastChangedAt == nil || published.After(*detail.LastChangedAt)) {
			detail.LastChangedAt = published
		}
	} else if errorsIsContext(err) {
		return nil, ScopeDetail{}, err
	}
	return items, detail, nil
}

func errorsIsContext(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func (c *BugcrowdClient) apiNewestVersionDate(ctx context.Context, handle string) (time.Time, error) {
	eng, ok, err := c.apiEngagement(ctx, handle)
	if err != nil {
		return time.Time{}, err
	}
	if !ok {
		return time.Time{}, fmt.Errorf("bugcrowd program %s is not visible to this API token", handle)
	}
	var scope bugcrowdAPIScope
	if err := c.apiGetJSON(ctx, "/v1/engagements/"+url.PathEscape(eng.ID)+"/scope", &scope); err != nil {
		return time.Time{}, err
	}
	if t := bugcrowdAPITime(scope.LastUpdatedAt); t != nil {
		return *t, nil
	}
	return time.Time{}, errors.New("bugcrowd: Hacker API scope has no last_updated_at")
}

// reconcileBugcrowdAPIScopes preserves the identity and instruction of scope
// rows that already exist from the legacy web API. The Hacker API names app
// targets ("NordLayer Android") where the web API exposed their URI
// ("https://nordlayer.com/download/android/"). Matching on type + name keeps
// those rows stable instead of removing and re-adding thousands of assets.
func ReconcileBugcrowdAPIScopes(incoming []ScopeItem, stored []StoredScope) []ScopeItem {
	if len(incoming) == 0 || len(stored) == 0 {
		return incoming
	}
	type rowRef struct {
		item StoredScope
		used bool
	}
	rows := make([]rowRef, len(stored))
	for i, s := range stored {
		rows[i].item = s
	}
	norm := func(s string) string {
		return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
	}
	nameOf := func(item ScopeItem) string {
		if i := strings.Index(item.Instruction, "\n\n"); i >= 0 {
			return item.Instruction[:i]
		}
		return item.Instruction
	}
	byKey := map[string]int{}
	byName := map[string]int{}
	for i := range rows {
		r := rows[i].item
		key := strings.ToLower(strings.TrimSpace(r.Item.AssetType)) + "\x00" + strings.TrimSpace(r.Item.Identifier)
		if _, exists := byKey[key]; !exists {
			byKey[key] = i
		}
		if name := norm(nameOf(r.Item)); name != "" {
			nk := strings.ToLower(strings.TrimSpace(r.Item.AssetType)) + "\x00" + name
			if _, exists := byName[nk]; !exists {
				byName[nk] = i
			}
		}
	}
	out := make([]ScopeItem, len(incoming))
	for i, item := range incoming {
		out[i] = item
		name := strings.TrimSpace(item.Identifier)
		key := strings.ToLower(strings.TrimSpace(item.AssetType)) + "\x00" + name
		idx, ok := byKey[key]
		if !ok {
			nk := strings.ToLower(strings.TrimSpace(item.AssetType)) + "\x00" + norm(name)
			idx, ok = byName[nk]
		}
		if !ok || rows[idx].used {
			continue
		}
		rows[idx].used = true
		storedItem := rows[idx].item.Item
		out[i].Identifier = storedItem.Identifier
		out[i].ExternalID = storedItem.ExternalID
		// Keep the stored instruction: the Hacker API has no separate
		// name/URI pair for many managed targets, so its value is often the
		// old instruction's first line. Preserving the old text avoids a
		// spurious "instruction changed" event for every migrated asset.
		out[i].Instruction = storedItem.Instruction
	}
	return out
}
