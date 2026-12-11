package programs

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"strings"
	"time"

	xhtml "golang.org/x/net/html"
)

// ErrScopeUnavailable reports that a program's scope could not be read, but the
// session and the platform are fine: the document may be gone, withheld behind
// account terms, or moved to another Bugcrowd instance. It is never a reason to
// remove stored scope.
var ErrScopeUnavailable = errors.New("scope unavailable from the platform")

// ScopeDetail is what a Bugcrowd brief document says about the program beyond its
// scope. Only a successful document read fills it, so the poller can tell "the
// document says no rewards" from "no document was read".
type ScopeDetail struct {
	// LastChangedAt is the platform's own "last changed" date: the newest brief version's
	// publication. Bugcrowd reports no program-level updated_at, and without this the UI
	// shows "no change recorded" next to assets it just dated as added days ago.
	LastChangedAt   *time.Time
	SubmissionState string
	OpenScope       *bool
	Policy          string
	// PolicyFetched distinguishes a real read that produced an empty policy from
	// a source that could not read the brief at all.
	PolicyFetched      bool
	BountyTable        BountyTable
	BountyFetched      bool
	OffersBounties     *bool
	StartedAcceptingAt *time.Time
	// ScopeComplete positively asserts the scope read is the program's whole
	// scope (IN-20): a whole brief document (web) or the whole scope object
	// (API) was read end-to-end. It is set only on a successful full read —
	// never by default — so the poller can trust it for removal accounting.
	ScopeComplete bool
	// ScopeTotal is the source's own whole-scope count when it provides one;
	// the poller treats the read as complete only when len(items) == ScopeTotal.
	ScopeTotal *int
}

// FetchScopes implements the poller's programSource.
func (c *BugcrowdClient) FetchScopes(ctx context.Context, handle string) ([]ScopeItem, error) {
	items, _, err := c.FetchScopesWithDetail(ctx, handle)
	return items, err
}

// FetchScopesWithDetail reads one program's scope and detail. With an API
// token it uses the Hacker API; otherwise it reads the legacy web document.
func (c *BugcrowdClient) FetchScopesWithDetail(ctx context.Context, handle string) ([]ScopeItem, ScopeDetail, error) {
	if strings.TrimSpace(c.APIToken) != "" {
		return c.fetchScopesWithDetailAPI(ctx, handle)
	}
	return c.fetchScopesWithDetailWeb(ctx, handle)
}

func (c *BugcrowdClient) fetchScopesWithDetailWeb(ctx context.Context, handle string) ([]ScopeItem, ScopeDetail, error) {
	docPath, changelog, err := c.latestChangelog(ctx, handle)
	if err != nil {
		return nil, ScopeDetail{}, c.scopeErr(handle, err)
	}
	doc, err := c.fetchDocument(ctx, docPath)
	if err != nil {
		return nil, ScopeDetail{}, c.scopeErr(handle, err)
	}
	items := doc.scopeItems()
	detail := doc.detail()
	if len(changelog.Changelogs) > 0 {
		if at, perr := time.Parse(time.RFC3339, changelog.Changelogs[0].PublishedAt); perr == nil {
			detail.LastChangedAt = &at
		}
	}
	// Bugcrowd publishes no per-asset date. The brief's version history is the only
	// honest source, so date what we can from it before the caller falls back to the
	// launch date. A failure here is not fatal: undated assets keep the launch date.
	if dated, derr := c.dateFromVersions(ctx, handle, changelog, items, bugcrowdDateWindow, time.Now()); derr == nil {
		items = dated
	}
	// IN-20: the whole brief document was read successfully above, so this
	// positively asserts completeness for the items in it.
	detail.ScopeComplete = true
	total := len(items)
	detail.ScopeTotal = &total
	return items, detail, nil
}

// bugcrowdDateWindow is how far back a scope addition can still matter to the hunt
// board's widest window (30 days). Anything older needs no history walk.
const bugcrowdDateWindow = 30 * 24 * time.Hour

// scopeErr keeps fatal errors fatal and makes everything else "scope unavailable".
func (c *BugcrowdClient) scopeErr(handle string, err error) error {
	if errors.Is(err, ErrBugcrowdSessionExpired) || errors.Is(err, ErrBugcrowdBlocked) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return fmt.Errorf("%w: bugcrowd program %s: %v", ErrScopeUnavailable, handle, err)
}

// bugcrowdChangelog is the brief's publication history, newest first.
type bugcrowdChangelog struct {
	Changelogs []struct {
		State       *string `json:"changelogState"`
		ShowURL     string  `json:"changelogShowUrl"`
		PublishedAt string  `json:"publishedAt"`
	} `json:"changelogs"`
}

// latestChangelog returns the path of the brief's current version document.
func (c *BugcrowdClient) latestChangelog(ctx context.Context, handle string) (string, bugcrowdChangelog, error) {
	var cl bugcrowdChangelog
	requestURI := "/engagements/" + url.PathEscape(handle) + "/changelog.json"
	if err := c.getJSON(ctx, requestURI, &cl); err != nil {
		return "", cl, err
	}
	if len(cl.Changelogs) == 0 {
		return "", cl, errors.New("empty changelog")
	}
	latest := cl.Changelogs[0]
	for _, ch := range cl.Changelogs {
		if ch.State != nil && *ch.State == "Latest" {
			latest = ch
			break
		}
	}
	if !validBugcrowdDocPath(handle, latest.ShowURL) {
		return "", cl, fmt.Errorf("unexpected changelog link %q", latest.ShowURL)
	}
	return latest.ShowURL, cl, nil
}

// validBugcrowdDocPath accepts only this program's own changelog document, so a
// hostile or broken changelog cannot make the client read another path.
func validBugcrowdDocPath(handle, doc string) bool {
	prefix := "/engagements/" + handle + "/changelog/"
	rest, ok := strings.CutPrefix(doc, prefix)
	return ok && rest != "" && !strings.ContainsAny(rest, "/?#.\\")
}

// bugcrowdDocument is the brief version document.
type bugcrowdDocument struct {
	IsLoggedIn    *bool  `json:"isLoggedIn"`
	Participation string `json:"participation"`
	Data          struct {
		Brief struct {
			Description           string `json:"description"`
			TargetsOverview       string `json:"targetsOverview"`
			AdditionalInformation string `json:"additionalInformation"`
		} `json:"brief"`
		Scope      []bugcrowdScopeGroup `json:"scope"`
		Engagement struct {
			State    string     `json:"state"`
			StartsAt *time.Time `json:"startsAt"`
			EndsAt   *time.Time `json:"endsAt"`
		} `json:"engagement"`
	} `json:"data"`
}

type bugcrowdScopeGroup struct {
	ID              string                          `json:"id"`
	Name            string                          `json:"name"`
	InScope         bool                            `json:"inScope"`
	RewardRange     *bugcrowdRewardRange            `json:"rewardRange"`
	RewardRangeData map[string]bugcrowdRewardAmount `json:"rewardRangeData"`
	Targets         []bugcrowdTarget                `json:"targets"`
}

// bugcrowdRewardRange carries the reward in cents.
type bugcrowdRewardRange struct {
	P1Max *float64 `json:"p1MaxCents"`
	P2Max *float64 `json:"p2MaxCents"`
	P3Max *float64 `json:"p3MaxCents"`
	P4Max *float64 `json:"p4MaxCents"`
	P5Max *float64 `json:"p5MaxCents"`
}

// bugcrowdRewardAmount carries the reward in dollars, keyed "1".."5".
type bugcrowdRewardAmount struct {
	Min *float64 `json:"min"`
	Max *float64 `json:"max"`
}

// UnmarshalJSON accepts both shapes the platform uses inside rewardRangeData: the
// per-severity objects {"min":3800,"max":8000}, and flat scalars such as
// "programMax":5000 that a live authenticated document carries. Without this, one
// scalar entry failed the whole document decode and that program's scope was lost
// ("cannot unmarshal number into ... bugcrowdRewardAmount").
func (a *bugcrowdRewardAmount) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) == 0 || string(b) == "null" {
		return nil
	}
	var scalar float64
	if err := json.Unmarshal(b, &scalar); err == nil {
		a.Max = &scalar
		return nil
	}
	var obj struct {
		Min *float64 `json:"min"`
		Max *float64 `json:"max"`
	}
	if err := json.Unmarshal(b, &obj); err != nil {
		return err
	}
	a.Min, a.Max = obj.Min, obj.Max
	return nil
}

type bugcrowdTarget struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	URI         string `json:"uri"`
	IPAddress   string `json:"ipAddress"`
	Category    string `json:"category"`
	Description string `json:"description"`
	GroupTarget *struct {
		ID string `json:"id"`
	} `json:"engagementBriefTargetGroupTarget"`
}

// fetchDocument reads one version document. A dead session answers 404 on a
// private brief, so a 404 while authenticated is disambiguated with one session
// probe before it is treated as unavailable.
func (c *BugcrowdClient) fetchDocument(ctx context.Context, docPath string) (*bugcrowdDocument, error) {
	res, err := c.do(ctx, docPath+".json", "application/json")
	if err != nil {
		return nil, err
	}
	switch res.Status {
	case http.StatusOK:
	case http.StatusNotFound:
		if c.authenticated() {
			ok, serr := c.sessionValid(ctx)
			if serr != nil {
				return nil, serr
			}
			if !ok {
				return nil, fmt.Errorf("private document 404 after the session ended: %w", ErrBugcrowdSessionExpired)
			}
		}
		return nil, fmt.Errorf("document %s not found; the program may be gone or its scope withheld", docPath)
	default:
		if err := c.classify(res); err != nil {
			return nil, err
		}
	}
	var doc bugcrowdDocument
	if err := json.Unmarshal(res.Body, &doc); err != nil {
		return nil, fmt.Errorf("decode document: %w", err)
	}
	if c.authenticated() && (doc.IsLoggedIn == nil || !*doc.IsLoggedIn) {
		// Logged-out documents hide some target names; never keep them over real ones.
		return nil, fmt.Errorf("document is signed out: %w", ErrBugcrowdSessionExpired)
	}
	return &doc, nil
}

// scopeItems maps the in-scope groups of a document. Out-of-scope groups are
// dropped: the pipelines import every active scope row into scanning scope and
// nothing downstream filters an eligibility flag.
func (d bugcrowdDocument) scopeItems() []ScopeItem {
	out := make([]ScopeItem, 0)
	index := make(map[string]int)
	for _, g := range d.Data.Scope {
		if !g.InScope {
			continue
		}
		bounty := g.hasReward()
		for _, t := range g.Targets {
			ident := bugcrowdFirstNonEmpty(t.URI, t.IPAddress, t.Name)
			if ident == "" {
				continue
			}
			item := ScopeItem{
				ExternalID:            g.targetExternalID(t),
				AssetType:             strings.ToLower(strings.TrimSpace(t.Category)),
				Identifier:            ident,
				EligibleForSubmission: true,
				EligibleForBounty:     bounty,
				Instruction:           bugcrowdInstruction(t, ident),
			}
			if i, seen := index[item.Key()]; seen {
				// Same asset listed in two groups: a bounty-eligible occurrence wins,
				// and the first non-empty instruction is kept.
				out[i].EligibleForBounty = out[i].EligibleForBounty || item.EligibleForBounty
				if out[i].Instruction == "" {
					out[i].Instruction = item.Instruction
				}
				continue
			}
			index[item.Key()] = len(out)
			out = append(out, item)
		}
	}
	return out
}

func (g bugcrowdScopeGroup) targetExternalID(t bugcrowdTarget) string {
	if t.GroupTarget != nil && t.GroupTarget.ID != "" {
		return t.GroupTarget.ID
	}
	if g.ID == "" && t.ID == "" {
		return ""
	}
	return g.ID + ":" + t.ID
}

// hasReward reports whether any priority of the group pays.
func (g bugcrowdScopeGroup) hasReward() bool {
	if r := g.RewardRange; r != nil {
		for _, v := range []*float64{r.P1Max, r.P2Max, r.P3Max, r.P4Max, r.P5Max} {
			if v != nil && *v > 0 {
				return true
			}
		}
	}
	for _, amount := range g.RewardRangeData {
		if amount.Max != nil && *amount.Max > 0 {
			return true
		}
	}
	return false
}

func bugcrowdInstruction(t bugcrowdTarget, ident string) string {
	var notes []string
	if name := strings.TrimSpace(t.Name); name != "" && name != ident {
		notes = append(notes, name)
	}
	if desc := strings.TrimSpace(t.Description); desc != "" {
		notes = append(notes, desc)
	}
	return strings.Join(notes, "\n\n")
}

func bugcrowdFirstNonEmpty(values ...string) string {
	for _, v := range values {
		if s := strings.TrimSpace(v); s != "" {
			return s
		}
	}
	return ""
}

// detail maps the program fields the document carries.
func (d bugcrowdDocument) detail() ScopeDetail {
	open := strings.EqualFold(strings.TrimSpace(d.Participation), "open")
	detail := ScopeDetail{
		SubmissionState:    bugcrowdSubmissionState(d.Data.Engagement.State),
		OpenScope:          &open,
		Policy:             bugcrowdPolicyText(d),
		PolicyFetched:      true,
		BountyFetched:      true,
		StartedAcceptingAt: d.Data.Engagement.StartsAt,
	}
	detail.BountyTable = bugcrowdBountyTable(d.Data.Scope)
	return detail
}

// bugcrowdSubmissionState maps the engagement state onto the poller's vocabulary.
// An unknown state is passed through rather than guessed into "open".
func bugcrowdSubmissionState(state string) string {
	switch s := strings.ToLower(strings.TrimSpace(state)); s {
	case "in_progress":
		return "open"
	case "in_progress_paused":
		return "paused"
	default:
		return s
	}
}

// bugcrowdPolicyText joins the brief's three prose fields in a fixed order, with
// the HTML stripped, so a policy diff compares words rather than tags.
func bugcrowdPolicyText(d bugcrowdDocument) string {
	parts := []string{
		stripHTMLText(d.Data.Brief.TargetsOverview),
		stripHTMLText(d.Data.Brief.Description),
		stripHTMLText(d.Data.Brief.AdditionalInformation),
	}
	kept := parts[:0]
	for _, p := range parts {
		if p != "" {
			kept = append(kept, p)
		}
	}
	return strings.Join(kept, "\n\n")
}

// bugcrowdBountyTable builds the program's table from the in-scope group with the
// highest P1 reward. Per-group tables are not representable today; this is the
// primary group's table and that limitation is documented.
func bugcrowdBountyTable(groups []bugcrowdScopeGroup) BountyTable {
	var best *bugcrowdScopeGroup
	bestP1 := -1.0
	for i := range groups {
		g := groups[i]
		if !g.InScope {
			continue
		}
		p1 := g.p1Reward()
		if p1 > bestP1 {
			best, bestP1 = &groups[i], p1
		}
	}
	if best == nil {
		return BountyTable{}
	}
	priorities := []string{"P1", "P2", "P3", "P4", "P5"}
	table := BountyTable{Currency: "USD", UseRange: true}
	for i, sev := range priorities {
		amount, ok := best.RewardRangeData[fmt.Sprintf("%d", i+1)]
		if !ok {
			continue
		}
		row := BountyRow{Severity: sev, Range: true}
		if amount.Min != nil {
			row.Min = *amount.Min
		}
		if amount.Max != nil {
			row.Max = *amount.Max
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

// p1Reward is the group's top P1 amount in dollars, 0 when it pays nothing.
func (g bugcrowdScopeGroup) p1Reward() float64 {
	if amount, ok := g.RewardRangeData["1"]; ok && amount.Max != nil {
		return *amount.Max
	}
	if r := g.RewardRange; r != nil && r.P1Max != nil {
		return *r.P1Max / 100 // cents
	}
	return 0
}

// stripHTMLText renders an HTML fragment as one line of text.
func stripHTMLText(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	z := xhtml.NewTokenizer(strings.NewReader(raw))
	var b strings.Builder
	for {
		switch z.Next() {
		case xhtml.ErrorToken:
			return strings.Join(strings.Fields(html.UnescapeString(b.String())), " ")
		case xhtml.TextToken:
			b.Write(z.Text())
			b.WriteByte(' ')
		}
	}
}
