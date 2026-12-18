package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
)

// KB entries: agent-writable experiential playbook memory, ported from
// sapper-v2's kb design (lib/kb.py). Two-stage retrieval is the token-cost
// control: SearchKBEntries returns briefs only (title, one-line description,
// tags, counts — never detail), and full detail/commands are fetched with
// GetKBEntry via kb_show. Scoring is the sapper token-overlap recipe
// (score = |query ∩ haystack| / |query|, haystack = title+description+tags+
// detail prefix) plus a real title-match bonus — note sapper's title×2 string
// duplication is a no-op on token sets, so the bonus is added explicitly here.

type KBEntry struct {
	ID               int64      `json:"id"`
	Title            string     `json:"title"`
	Description      string     `json:"description"`
	Detail           string     `json:"detail,omitempty"`
	Commands         []string   `json:"commands,omitempty"`
	Tags             []string   `json:"tags,omitempty"`
	Source           string     `json:"source,omitempty"`
	TaskID           int64      `json:"task_id,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UsageCount       int        `json:"usage_count"`
	LastUsedAt       *time.Time `json:"last_used_at,omitempty"`
	Status           string     `json:"status"`
	RetiredAt        *time.Time `json:"retired_at,omitempty"`
	RetiredBy        string     `json:"retired_by,omitempty"`
	RetirementReason string     `json:"retirement_reason,omitempty"`
	UpdatedAt        *time.Time `json:"updated_at,omitempty"`
}

// KBBrief is the search-stage projection: no detail text, so a search result
// set stays within a few hundred tokens.
type KBBrief struct {
	ID          int64    `json:"id"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Tags        []string `json:"tags,omitempty"`
	HasDetail   bool     `json:"has_detail"`
	NumCommands int      `json:"n_commands"`
	Score       float64  `json:"score"`
}

const (
	kbMaxTitle        = 200
	kbMaxDescription  = 500
	kbMaxDetail       = 8000
	kbMaxCommands     = 20
	kbMaxCommandLen   = 500
	kbMaxTagLen       = 64
	kbSearchLoadLimit = 5000
)

var kbTagRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

func validateKBTags(tags []string) error {
	for _, t := range tags {
		if len(t) == 0 || len(t) > kbMaxTagLen || !kbTagRe.MatchString(t) {
			return fmt.Errorf("kb: invalid tag %q (want ^[a-z0-9][a-z0-9_-]*$, ≤%d chars)", t, kbMaxTagLen)
		}
	}
	return nil
}

func validateKBEntry(e KBEntry) error {
	if strings.TrimSpace(e.Title) == "" {
		return errors.New("kb: title is required")
	}
	if len(e.Title) > kbMaxTitle {
		return fmt.Errorf("kb: title longer than %d chars", kbMaxTitle)
	}
	if len(e.Description) > kbMaxDescription {
		return fmt.Errorf("kb: description longer than %d chars", kbMaxDescription)
	}
	if len(e.Detail) > kbMaxDetail {
		return fmt.Errorf("kb: detail longer than %d chars", kbMaxDetail)
	}
	if len(e.Commands) > kbMaxCommands {
		return fmt.Errorf("kb: at most %d commands per entry", kbMaxCommands)
	}
	for _, c := range e.Commands {
		if len(c) > kbMaxCommandLen {
			return fmt.Errorf("kb: command longer than %d chars", kbMaxCommandLen)
		}
	}
	return validateKBTags(e.Tags)
}

var kbTokenRe = regexp.MustCompile(`[\p{L}\p{N}_]+`)

// kbTokenize lowercases and splits on non-word boundaries; tokens containing
// CJK ideographs are split per character (sapper-v2 lib/kb.py semantics, so
// unspaced Chinese text still matches).
func kbTokenize(text string) []string {
	var out []string
	for _, tok := range kbTokenRe.FindAllString(strings.ToLower(text), -1) {
		if hasCJK(tok) {
			for _, r := range tok {
				if unicode.Is(unicode.Han, r) {
					out = append(out, string(r))
				} else {
					out = append(out, string(r))
				}
			}
			continue
		}
		out = append(out, tok)
	}
	return out
}

func hasCJK(s string) bool {
	for _, r := range s {
		if unicode.Is(unicode.Han, r) {
			return true
		}
	}
	return false
}

func kbTokenSet(text string) map[string]bool {
	set := make(map[string]bool)
	for _, t := range kbTokenize(text) {
		set[t] = true
	}
	return set
}

// kbScore ports sapper's overlap scoring with an explicit title bonus.
func kbScore(query string, e KBEntry) float64 {
	q := kbTokenSet(query)
	if len(q) == 0 {
		return 0
	}
	titleSet := kbTokenSet(e.Title)
	detail := e.Detail
	if len(detail) > 500 {
		detail = detail[:500]
	}
	hay := kbTokenSet(e.Title + " " + e.Description + " " + strings.Join(e.Tags, " ") + " " + detail)
	overlap, titleOverlap := 0, 0
	for tok := range q {
		if hay[tok] {
			overlap++
		}
		if titleSet[tok] {
			titleOverlap++
		}
	}
	if overlap == 0 {
		return 0
	}
	score := float64(overlap)/float64(len(q)) + 0.25*float64(titleOverlap)/float64(len(q))
	if score > 1 {
		score = 1
	}
	return float64(int(score*1000)) / 1000
}

const kbEntryCols = `id, title, description, detail, commands, tags, source, task_id, created_at, usage_count, last_used_at, status, retired_at, retired_by, retirement_reason, updated_at`

func scanKBEntry(s interface{ Scan(...any) error }) (KBEntry, error) {
	var e KBEntry
	var commandsRaw, tagsRaw []byte
	var lastUsed, retiredAt, updatedAt sql.NullTime
	err := s.Scan(&e.ID, &e.Title, &e.Description, &e.Detail, &commandsRaw, &tagsRaw, &e.Source, &e.TaskID, &e.CreatedAt,
		&e.UsageCount, &lastUsed, &e.Status, &retiredAt, &e.RetiredBy, &e.RetirementReason, &updatedAt)
	if err != nil {
		return KBEntry{}, err
	}
	if lastUsed.Valid {
		t := lastUsed.Time
		e.LastUsedAt = &t
	}
	if retiredAt.Valid {
		t := retiredAt.Time
		e.RetiredAt = &t
	}
	if updatedAt.Valid {
		t := updatedAt.Time
		e.UpdatedAt = &t
	}
	logDiscarded("scanKBEntry commands", json.Unmarshal(commandsRaw, &e.Commands))
	logDiscarded("scanKBEntry tags", json.Unmarshal(tagsRaw, &e.Tags))
	return e, nil
}

// AddKBEntry inserts a new entry. Titles are unique (append-only semantics):
// re-adding an existing title is an error, mirroring sapper's id-exists guard.
func (d *DB) AddKBEntry(ctx context.Context, e KBEntry) (int64, error) {
	if err := validateKBEntry(e); err != nil {
		return 0, err
	}
	commands, _ := json.Marshal(e.Commands)
	if e.Commands == nil {
		commands = []byte("[]")
	}
	tags, _ := json.Marshal(e.Tags)
	if e.Tags == nil {
		tags = []byte("[]")
	}
	var id int64
	err := d.QueryRowContext(ctx, `INSERT INTO kb_entries(title,description,detail,commands,tags,source,task_id)
		VALUES($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7)
		ON CONFLICT(title) DO NOTHING RETURNING id`,
		strings.TrimSpace(e.Title), e.Description, e.Detail, string(commands), string(tags), e.Source, e.TaskID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("kb: an entry titled %q already exists (titles are append-only; pick a distinct title)", strings.TrimSpace(e.Title))
	}
	return id, err
}

// GetKBEntry returns the full entry (detail + commands), or (nil, nil) when absent.
func (d *DB) GetKBEntry(ctx context.Context, id int64) (*KBEntry, error) {
	e, err := scanKBEntry(d.QueryRowContext(ctx, `SELECT `+kbEntryCols+` FROM kb_entries WHERE id=$1`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// SearchKBEntries returns briefs ranked by score (desc), then id. An empty
// query or empty result is not an error. Tag filter, when set, is an exact
// case-insensitive match. Load is bounded (kbSearchLoadLimit newest-accessed
// by id) — the corpus is expected to stay well below that.
func (d *DB) SearchKBEntries(ctx context.Context, query, tag string, limit int) ([]KBBrief, error) {
	return d.SearchKBEntriesOpts(ctx, query, tag, limit, false)
}

// SearchKBEntriesOpts is SearchKBEntries with optional retired history. Active
// entries are the default; agent/legacy callers never see retired entries.
func (d *DB) SearchKBEntriesOpts(ctx context.Context, query, tag string, limit int, includeRetired bool) ([]KBBrief, error) {
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	// F-L14: load the NEWEST bounded window (id DESC). Agent-written kb_add rows
	// are monotonically newer; ascending order made every entry past the oldest
	// kbSearchLoadLimit rows permanently invisible to search and usage feedback.
	rows, err := d.QueryContext(ctx, `SELECT `+kbEntryCols+` FROM kb_entries ORDER BY id DESC LIMIT $1`, kbSearchLoadLimit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	tag = strings.ToLower(strings.TrimSpace(tag))
	var hits []KBBrief
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, err
		}
		if !includeRetired && e.Status == "retired" {
			continue
		}
		if tag != "" {
			found := false
			for _, t := range e.Tags {
				if strings.EqualFold(t, tag) {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		score := kbScore(query, e)
		if score <= 0 {
			continue
		}
		hits = append(hits, KBBrief{
			ID: e.ID, Title: e.Title, Description: e.Description, Tags: e.Tags,
			HasDetail: strings.TrimSpace(e.Detail) != "", NumCommands: len(e.Commands), Score: score,
		})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		return hits[i].ID < hits[j].ID
	})
	if len(hits) > limit {
		hits = hits[:limit]
	}
	return hits, nil
}

// SeedKBEntries inserts entries idempotently by title (ON CONFLICT DO
// NOTHING). Returns how many were newly inserted.
func (d *DB) SeedKBEntries(ctx context.Context, entries []KBEntry) (int, error) {
	inserted := 0
	for _, e := range entries {
		id, err := d.AddKBEntry(ctx, e)
		if err != nil {
			if strings.Contains(err.Error(), "already exists") {
				continue
			}
			return inserted, err
		}
		_ = id
		inserted++
	}
	return inserted, nil
}

// DefaultKBEntries is the shipped seed corpus: short generic technique
// playbooks (format ported from sapper-v2's kb; content written for general
// web assessment, not competition-specific). Runtime agent writes extend it.
func DefaultKBEntries() []KBEntry {
	return []KBEntry{
		{
			Title:       "IDOR baseline/proof pairing",
			Description: "Prove broken object authorization with a same-shape owner vs other-user pair, never a single 200.",
			Detail:      "For an object id in a URL/body, capture the caller's own object (baseline) and replay the identical request with a second account's credentials (or a mutated id of the same shape). The finding needs both: baseline succeeds for owner, cross-account succeeds (or returns owner data) for the other identity, and the response bodies differ only in identity-owned fields. A single-user 200 or a 404 proves nothing. Record both exchanges as traffic refs (baseline=self, proof=other-user).",
			Commands:    []string{"curl -s -H 'Authorization: Bearer <other-user-token>' <baseline-url-with-other-object-id>"},
			Tags:        []string{"web", "idor", "authz"},
			Source:      "seed",
		},
		{
			Title:       "SSRF out-of-band callback verification",
			Description: "Confirm blind SSRF by making the server fetch a unique collaborator URL you control and observe the hit.",
			Detail:      "Submit a per-test unique hostname (token subdomain) as the URL parameter. Confirmation requires an observed DNS/HTTP hit from the target's egress — the server's response alone is not proof. Capture the callback with its source IP, user-agent and path; a hit only from your own browser means the URL leaked client-side, not server-side fetch. Then probe internal targets only within scope and with the same callback discipline.",
			Tags:        []string{"web", "ssrf", "oob"},
			Source:      "seed",
		},
		{
			Title:       "XXE via content-type switching",
			Description: "Try XML payloads under json/text content types and with SVG/Office formats when the parser is ambiguous.",
			Detail:      "Many stacks sniff bodies regardless of Content-Type: send an XML external-entity payload as application/json and text/plain as well as application/xml. For blind XXE use an out-of-band entity pointing at your collaborator so the fetch itself is the proof. Guard the test: entity expansion bombs (billion laughs) are destructive — never send exponential entities to a production target.",
			Tags:        []string{"web", "xxe"},
			Source:      "seed",
		},
		{
			Title:       "JWT algorithm confusion checks",
			Description: "Test alg=none acceptance and RS256→HS256 confusion with the public key as the HMAC secret.",
			Detail:      "Decode the header first. Try: alg none with empty signature; alg HS256 signed with the RSA public key bytes as HMAC secret; kid pointing at an attacker-controlled JWKS or SQLi/path traversal. Any acceptance must be proven by an authenticated action succeeding (e.g. importing the other user's profile), not merely a 200 on a public route. Keep the original token as baseline traffic ref and the forged-token success as proof.",
			Tags:        []string{"web", "jwt", "auth"},
			Source:      "seed",
		},
		{
			Title:       "SQL injection time-based confirmation",
			Description: "When errors/benchmarks are suppressed, prove injection with a boolean/time differential pair.",
			Detail:      "Establish baseline latency from several benign requests, then send true/false condition pairs (e.g. AND '1'='1 vs '1'='2) and a sleep payload (SLEEP(5) / pg_sleep(5) / WAITFOR DELAY). Proof is a reproducible timing delta tied to the injected condition, ideally with an out-of-band or error exfiltration channel as corroboration. Avoid stacked queries and data-modifying statements; confirmation only.",
			Tags:        []string{"web", "sqli"},
			Source:      "seed",
		},
		{
			Title:       "Nos inventory: boundary differentials over payload invention",
			Description: "When out of vectors, inventory the app's stated prohibitions and test each differentially instead of inventing payloads.",
			Detail:      "Harvest every stated 'no': docs/FAQ/issue 'cannot' statements and limits, disabled/hidden UI, masked fields, role gates, paywalls. Then run differentials in order: (1) human pass — walk every journey like a user first, exhausted lists hide settings; (2) documented vs actual — recreate behaviour dismissed as 'just a bug'; (3) disabled vs enabled — re-enable greyed-out UI in the browser and walk the flow; (4) UI vs API — diff API fields vs rendered UI, masked values (last-4 SSN) leaking full in API is submittable; (5) account vs account — cross-tier diffs; (6) free vs paid — attempt premium features as free account. Impact gate per broken no: whose data/action changes, a provable artefact (not just a changed response)? No consequence = curiosity, drop it. Mark differentials your account inventory cannot support BLOCKED — never guess a missing role/tier.",
			Tags:        []string{"web", "methodology", "recon"},
			Source:      "seed: bb-mindsets attack-vector-ideation",
		},
		{
			Title:       "RBAC matrix: least-privilege-first per endpoint×verb",
			Description: "Chart intended permissions as admin, then test every role×action cell from least privilege upward; report each violating cell separately.",
			Detail:      "Before testing: 'what is making me me?' — capture cookie/Authorization, classify the identifier (UUID/session/JWT claims/email), re-login and compare what changes. Build the matrix: rows = functions/objects, columns = admin / paid / free / other-user / logged-out, including unauthenticated as a column. Chart as admin first (save the requests), map intended permissions per custom permission (each is effectively a role), then attack the richer surface as the poorer user — least-privilege first, per endpoint×verb (a guarded GET with a missed DELETE is classic). Replicate client-side staff signals (role/tenant/isAdmin claims, JS constants) on your own account instead of reading minified JS. Each violating cell is its own finding with its own baseline/proof pair.",
			Tags:        []string{"web", "authz", "methodology"},
			Source:      "seed: bb-mindsets Douglas Day RBAC procedure",
		},
		{
			Title:       "Anti-cargo-cult validation: baseline, one variable, controls, cue sweep",
			Description: "Before submitting any claim: plane check, replicate baseline, vary one thing, attach negative controls, sweep unintended cues.",
			Detail:      "1) Plane check in one line: whose data/action changed, in whose session, observed where? Own-account 200 is not a finding. 2) Replicate the normal owner flow in your own apparatus first (baseline shape). 3) Vary exactly one variable (owner id, role, token, content-type), same apparatus. 4) Attach four negative controls beside positives: wrong-owner denial, unauthenticated denial, same-owner allowed, cache-busted repeat. 5) Young corridor sweep: eliminate cues one at a time (cache/CDN edge, sticky session/cookie jar, localStorage/client flags, Referer/Origin regularity, shared test account, proxy artifacts) until only the intended server path works. 6) Millikan check: re-audit the result closest to what you hoped hardest (own cookie? cache? own resource?). 7) Wesson line: state what the proof does NOT show. Shrinking-effect alarm: if tightening controls shrinks impact toward zero, it is an artefact — downgrade, never cherry-pick favourable sessions.",
			Tags:        []string{"web", "methodology", "validation"},
			Source:      "seed: bb-mindsets cargo-cult-validation",
		},
		{
			Title:       "Anomaly-first fuzz triage (S/S/W/L/R, unique keys, never self-grade)",
			Description: "Grade fuzz output deterministically on Status/Size/Words/Lines/Return-time vs baseline; any true deviation stops the fuzz for reproduction.",
			Detail:      "Every fuzz request carries a unique key/marker hash so 'request 72 worked' maps to the exact generated string. Grade deterministically first: status, size, word/line counts, return time vs the same-request benign baseline (tolerate only listed volatile fields: timestamps, CSRF tokens, ads); return-time deviation counts at order-of-magnitude. Escape-differential pairs (special char, then escaped) are logged together with a pre-declared signature. Any non-standard value stops volume: reproduce that single case and learn which payload caused which deviation before firing more. Never let the generating model grade its own output unchecked — extract via status/regex/boolean-checker code ('true/false: is this the WAF page?') and give the grader the signature declared before the run.",
			Tags:        []string{"web", "fuzzing", "methodology"},
			Source:      "seed: bb-mindsets developer-psychology-hunting",
		},
		{
			Title:       "Pre-register predictions with kill criteria before testing",
			Description: "Write prediction, proof marker, falsifier→action, timebox and baseline before firing anything; judge decisions by the record, not outcomes.",
			Detail:      "One record per bet, written BEFORE testing: hypothesis + surface; component scores (data-value, authz-surface, complexity-moat, dupe-risk, proof-cost, 1-7 with shared definitions); forecast P(proof) as a range on your own stated base rate; proof marker (whose session, what artefact would count); falsifier → action (the observation that kills it and the stop/pivot it triggers); timebox + intermediate date; baseline replicate-first plan; single variable to change. Premortem: imagine failure in 6 months, list early signals, attach an action to each — signals without actions are hope. Kill prospectively: 'would I start this today with today's information?' Sunk cost does not count. Score decisions later against the recorded forecast (resulting = judging by payout); drop rubric components that never predicted.",
			Tags:        []string{"methodology", "decisions"},
			Source:      "seed: bb-mindsets probabilistic-hunt-decisions",
		},
		{
			Title:       "Developer heat map: predict under-investment areas",
			Description: "Bucket dynamic inputs by type to route bug classes, and model the builders' constraints to predict where protections are wrong.",
			Detail:      "Heat-map first: bucket every dynamic input (URL/path → parser/traversal/redirect classes; reflected text → output-context XSS; upload → upload-parser; JSON/XML → API/web-service parsers), fingerprint the stack, then graduate checklist → data-flow sense → parser-specific bypass research. Developer-model prompts (answer with an artefact citation or mark unknown): legacy/closed-source/unaudited → old classes persist (SQLi/LFI era — 'extinct' usually means extinct in your stacks, match era to target era); API built without a role-segregation framework → missing object/function authz; bureaucracy blocking the paved road → shadow infra on personal domains, public Jenkins/source; acquisition rebranded, old systems left → weaker demos/portals than the flagship; fix pressure → regex/WAF string-block instead of structural fix (pre-build the bypass family, replay on 'resolved'); tier/paywall retrofitted → frontend-only gating over working backend; complex-but-skipped areas were skipped by every prior hunter — complexity arbitrage: hunt there. Recon finds at-bats (more apps), not bugs; measure recon by surface generated.",
			Tags:        []string{"web", "recon", "methodology"},
			Source:      "seed: bb-mindsets developer-psychology-hunting",
		},
		{
			Title:       "Stored vs reflected XSS triage",
			Description: "Distinguish stored, reflected and DOM XSS by persistence and victim context, not by alert in your own browser.",
			Detail:      "Reflected: payload in the immediate response to your request. Stored: payload persists and renders for other users/sessions — replay in a fresh session and as a second user. DOM: payload reaches a sink (innerHTML/eval/document.write) via client-side data flow; check with a unique marker and inspect the sink path. Proof needs execution in a victim-equivalent context (second account or fresh profile), plus the request that stored it as traffic evidence.",
			Tags:        []string{"web", "xss"},
			Source:      "seed",
		},
	}
}
