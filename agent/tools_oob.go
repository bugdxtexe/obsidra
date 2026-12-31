package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	actool "obsidra-sdk/tool"

	"obsidra/db"
)

// OOB (out-of-band) collaboration tools.
//
// A blind SSRF/XXE/RCE/SQLi cannot be proven from the response. The proof is that the
// target made a request to an address we control, so a worker mints a token, embeds the
// URL, and reads what arrived. These two tools are the model-facing side of the public
// callback endpoint in server/oob.go.

// OOBCollaborator is the callback service a ToolSet can reach. Implemented in the server;
// nil in tests and in processes without a database, in which case the tools are not
// offered rather than offered and broken.
type OOBCollaborator interface {
	NewOOBToken(ctx context.Context, taskID int64, purpose string, ttl time.Duration) (*db.OOBToken, error)
	ListOOBHits(ctx context.Context, taskID int64, token string, afterID int64, limit int) ([]db.OOBHit, error)
	OOBPublicURL() string
}

// SetOOB wires the collaborator. Without it the OOB tools are absent from the catalog.
func (t *ToolSet) SetOOB(c OOBCollaborator) { t.oob = c }

// oobTools returns nil when no collaborator is configured: an agent that is told to test
// blind classes must not be handed a tool that can only fail.
func (t *ToolSet) oobTools() []actool.CoreTool {
	if t.oob == nil || t.ts == nil {
		return nil
	}
	return []actool.CoreTool{t.oobCreate(), t.oobHits()}
}

func (t *ToolSet) oobCreate() actool.CoreTool {
	return t.writeExpTool("oob_create",
		"Mint an out-of-band callback URL for proving a blind vulnerability. Use it whenever the only possible proof is that the target contacts a server you control: blind SSRF, blind XXE, blind OS command injection, blind SQLi (DNS/UNC), and any payload that cannot reflect its result.\n"+
			"Steps: (1) call this to get a unique url; (2) put that url (or its hostname, for DNS payloads) inside the payload you send to the target; (3) call oob_hits to see whether anything arrived.\n"+
			"A callback recorded with your token is [real evidence] - quote its remote_addr, user-agent and headers in the finding instead of writing \"blind, not confirmed\". A DNS resolution of <token>.<host_hint> is recorded too (proto=dns) and counts the same: many blind payloads can resolve a name but not reach HTTP.\n"+
			"ⓘIf this returns configured=false, the deployment has no public callback URL; report that honestly and continue with in-band evidence only - do not invent a URL.",
		obj(map[string]any{
			"purpose":     str("what you are testing, e.g. 'blind SSRF in the image importer' or 'OOB XXE in the SOAP endpoint' (shown back to you in oob_hits)"),
			"ttl_minutes": map[string]any{"type": "integer", "description": "how long the token stays valid; 0 = as long as the task. Set a short TTL for a single attempt so a leaked URL does not stay live"},
			"asset_ids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "assets this probe involves (optional)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Purpose    string  `json:"purpose"`
				TTLMinutes int     `json:"ttl_minutes"`
				AssetIDs   []int64 `json:"asset_ids"`
			}
			_ = json.Unmarshal(in, &a)
			var ttl time.Duration
			if a.TTLMinutes > 0 {
				ttl = time.Duration(a.TTLMinutes) * time.Minute
			}
			tok, err := t.oob.NewOOBToken(ctx, t.taskID, strings.TrimSpace(a.Purpose), ttl)
			if err != nil {
				return actool.Result{}, fmt.Errorf("minting a callback token: %w", err)
			}
			base := t.oob.OOBPublicURL()
			url := base + "/oob/" + tok.Token
			verified := false
			if base != "" {
				verified = oobSelfProbe(ctx, t.oob, url, t.taskID, tok.Token)
			}
			out := map[string]any{
				"token":      tok.Token,
				"url":        url,
				"host_hint":  oobHostHint(base),
				"purpose":    tok.Purpose,
				"expires_at": tok.ExpiresAt,
				"configured": base != "",
				"verified":   verified,
				"how_to_use": "Put url inside the payload. For DNS-only payloads use <token>.<host_hint> if the deployment resolves wildcard subdomains, otherwise use the url. Then call oob_hits.",
			}
			if base == "" {
				out["warning"] = "no public callback URL is configured for this deployment, so this URL cannot be reached from the internet; ask the operator to set settings/oob public_url"
			} else if !verified {
				out["warning"] = "callback instrument UNVERIFIED: a probe request to url did not produce a recorded hit in oob_hits, so the configured public URL is not served by this deployment (external collaborator, wrong host, or unreachable). An empty oob_hits is NOT a negative result here; report the blind class as unproven and continue with in-band evidence."
			}
			raw, _ := json.Marshal(out)
			return actool.Text(string(raw)), nil
		})
}

func (t *ToolSet) oobHits() actool.CoreTool {
	return t.readExpTool("oob_hits",
		"Read the callbacks that arrived on your out-of-band tokens: this is how a blind vulnerability becomes a proven one.\n"+
			"Returns the hits newest first with what the target sent (method, host, path, remote_addr, user_agent, headers, body).\n"+
			"★Pass after_id (the highest id you have already seen) and wait_seconds to wait for a new callback after triggering the payload - DNS and async workers can take a while.\n"+
			"ⓘAn empty result is not proof the target is safe: verify the payload actually ran, then try a different protocol or a shorter URL before concluding.",
		obj(map[string]any{
			"token":        str("only show hits for this token (from oob_create); empty = every token of this task"),
			"after_id":     map[string]any{"type": "integer", "description": "only hits newer than this id (use the highest id you saw last time)"},
			"wait_seconds": map[string]any{"type": "integer", "description": "wait up to this many seconds for a new hit before returning (0 = return immediately, max 120)"},
			"limit":        map[string]any{"type": "integer", "description": "max hits to return, default 50"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Token       string `json:"token"`
				AfterID     int64  `json:"after_id"`
				WaitSeconds int    `json:"wait_seconds"`
				Limit       int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.WaitSeconds > 120 {
				a.WaitSeconds = 120
			}
			deadline := time.Now().Add(time.Duration(a.WaitSeconds) * time.Second)
			for {
				hits, err := t.oob.ListOOBHits(ctx, t.taskID, strings.TrimSpace(a.Token), a.AfterID, a.Limit)
				if err != nil {
					return actool.Result{}, fmt.Errorf("reading callbacks: %w", err)
				}
				hits = visibleOOBHits(hits)
				if len(hits) > 0 || a.WaitSeconds <= 0 || time.Now().After(deadline) {
					sort.Slice(hits, func(i, j int) bool { return hits[i].ID > hits[j].ID })
					raw, _ := json.Marshal(map[string]any{
						"count": len(hits),
						"hits":  hits,
						"note":  oobHitsNote(len(hits)),
					})
					return actool.Text(string(raw)), nil
				}
				select {
				case <-ctx.Done():
					return actool.Result{}, ctx.Err()
				case <-time.After(time.Second):
				}
			}
		})
}

func oobHitsNote(n int) string {
	if n == 0 {
		return "no callback yet; a blind vulnerability is unproven without one. Only trust this empty result when oob_create reported verified=true; otherwise the callback URL is not recorded here and the result proves nothing"
	}
	return "a recorded callback is proof the target contacted your collaborator: cite remote_addr and headers in the finding"
}

// oobSelfProbe requests the minted callback URL once with a self-test user
// agent and then asks the collaborator whether that hit was recorded. It is
// the difference between "no callback arrived" and "callbacks are not recorded
// at all": when the configured public URL is an external collaborator (or an
// unreachable/wrong host), the probe leaves no hit and verified is false.
func oobSelfProbe(ctx context.Context, c OOBCollaborator, url string, taskID int64, token string) bool {
	reqCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", db.OOBSelfTestUserAgent)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	hits, err := c.ListOOBHits(ctx, taskID, token, 0, 20)
	if err != nil {
		return false
	}
	for _, h := range hits {
		if strings.EqualFold(strings.TrimSpace(h.UserAgent), db.OOBSelfTestUserAgent) {
			return true
		}
	}
	return false
}

// VerifyOOBCollaborator performs the same self-test as oob_create and reports
// whether callbacks are actually recorded. It is used by task preflight so a
// deployment with a configured-but-unserved callback URL is surfaced before
// blind SSRF/XXE/command-injection work begins.
func VerifyOOBCollaborator(ctx context.Context, c OOBCollaborator, taskID int64) (bool, string) {
	if c == nil {
		return false, "no OOB collaborator is configured"
	}
	base := strings.TrimSpace(c.OOBPublicURL())
	if base == "" {
		return false, "no public callback URL is configured (settings.oob_public_url)"
	}
	tok, err := c.NewOOBToken(ctx, taskID, "preflight liveness check", 5*time.Minute)
	if err != nil {
		return false, "minting a callback token failed: " + err.Error()
	}
	url := strings.TrimRight(base, "/") + "/oob/" + tok.Token
	if !oobSelfProbe(ctx, c, url, taskID, tok.Token) {
		return false, "callback URL is configured but a self-test request produced no recorded hit; blind classes cannot be proven until OOB delivery is fixed"
	}
	return true, ""
}

// visibleOOBHits drops the oob_create self-test probe: it is a liveness check,
// not a callback from the target.
func visibleOOBHits(hits []db.OOBHit) []db.OOBHit {
	out := make([]db.OOBHit, 0, len(hits))
	for _, h := range hits {
		if strings.EqualFold(strings.TrimSpace(h.UserAgent), db.OOBSelfTestUserAgent) {
			continue
		}
		out = append(out, h)
	}
	return out
}

// oobHostHint renders the hostname a DNS payload should use, or "" when no public URL is
// configured.
func oobHostHint(base string) string {
	if base == "" {
		return ""
	}
	base = strings.TrimPrefix(strings.TrimPrefix(base, "https://"), "http://")
	return strings.TrimSuffix(base, "/")
}

// oobTokenRE matches a token minted by oob_create: 16 random bytes, hex. A finding that
// cites the collaborator URL quotes this, and matching it back to the task's hits is what
// makes the gate about THIS finding instead of "a callback happened somewhere in the task".
var oobTokenRE = regexp.MustCompile(`\b[0-9a-f]{32}\b`)

// oobProofForBlind reports whether this task recorded a callback that can stand behind a
// blind claim, and returns the hit that makes it proof. Citations win: if the finding quotes
// a token, only that token's hits count.
//
// AG-13 fail-closed rules (what is enforced here):
//   - a lookup error proves NOTHING (the caller quarantines the finding);
//   - a token-less claim is never vouched by an arbitrary historical hit:
//     it needs a hit recorded after the claiming intent started (its
//     CreatedAt, when the worker's intent node is known). With no known
//     intent start, only a cited token can prove the claim. A cited
//     token's own hits are not time-filtered — the token itself binds the
//     hit to this probe.
func (t *ToolSet) oobProofForBlind(ctx context.Context, text string) (bool, string) {
	return t.oobProofForBlindSince(ctx, text, t.intentStartedAt())
}

// intentStartedAt is when the intent this ToolSet is working on was created
// (the worker's claimed intent node), or the zero time when unknown
// (planner/main roles, no store).
func (t *ToolSet) intentStartedAt() time.Time {
	if t.ts == nil || t.ownerNode <= 0 {
		return time.Time{}
	}
	n, err := t.ts.GetNode(t.ownerNode)
	if err != nil || n == nil {
		return time.Time{}
	}
	return n.CreatedAt
}

// oobProofForBlindSince is oobProofForBlind with an explicit intent-start
// bound for token-less claims (zero = unknown start: cited tokens only).
func (t *ToolSet) oobProofForBlindSince(ctx context.Context, text string, intentStart time.Time) (bool, string) {
	if t.oob == nil {
		return false, ""
	}
	cited := oobTokenRE.FindAllString(strings.ToLower(text), 8)
	seen := map[string]bool{}
	for _, tok := range cited {
		if seen[tok] {
			continue
		}
		seen[tok] = true
		// limit 5, not 1: the oob_create self-test hit is filtered below, so a
		// single newest self-test hit must not mask a real hit behind it.
		hits, err := t.oob.ListOOBHits(ctx, t.taskID, tok, 0, 5)
		if err != nil {
			return false, ""
		}
		hits = visibleOOBHits(hits)
		if len(hits) > 0 {
			return true, oobProofDetail(hits[0])
		}
	}
	if len(cited) > 0 {
		// The finding quotes tokens, and none of them has a callback. Falling back to the
		// task's other hits would let a stale callback from a different probe vouch for
		// this claim.
		return false, ""
	}
	if intentStart.IsZero() {
		return false, ""
	}
	hits, err := t.oob.ListOOBHits(ctx, t.taskID, "", 0, 50)
	if err != nil {
		return false, ""
	}
	hits = visibleOOBHits(hits)
	for _, h := range hits {
		if h.ReceivedAt.After(intentStart) {
			return true, oobProofDetail(h)
		}
	}
	return false, ""
}

// oobProofDetail is the sentence a cited hit turns into: which callback, from where, on
// which protocol. It is what the model should be quoting in the finding.
func oobProofDetail(h db.OOBHit) string {
	detail := fmt.Sprintf("out-of-band callback %d recorded on token %s (%s", h.ID, h.Token, h.Proto)
	if h.RemoteAddr != "" {
		detail += ", remote_addr " + h.RemoteAddr
	}
	if h.Method != "" {
		detail += ", " + h.Method
	}
	return detail + ")"
}
