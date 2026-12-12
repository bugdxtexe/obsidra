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
	ID          int64     `json:"id"`
	Title       string    `json:"title"`
	Description string    `json:"description"`
	Detail      string    `json:"detail,omitempty"`
	Commands    []string  `json:"commands,omitempty"`
	Tags        []string  `json:"tags,omitempty"`
	Source      string    `json:"source,omitempty"`
	TaskID      int64     `json:"task_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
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

const kbEntryCols = `id, title, description, detail, commands, tags, source, task_id, created_at`

func scanKBEntry(s interface{ Scan(...any) error }) (KBEntry, error) {
	var e KBEntry
	var commandsRaw, tagsRaw []byte
	err := s.Scan(&e.ID, &e.Title, &e.Description, &e.Detail, &commandsRaw, &tagsRaw, &e.Source, &e.TaskID, &e.CreatedAt)
	if err != nil {
		return KBEntry{}, err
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
	if limit <= 0 {
		limit = 5
	}
	if limit > 20 {
		limit = 20
	}
	rows, err := d.QueryContext(ctx, `SELECT `+kbEntryCols+` FROM kb_entries ORDER BY id LIMIT $1`, kbSearchLoadLimit)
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
			Title:       "Stored vs reflected XSS triage",
			Description: "Distinguish stored, reflected and DOM XSS by persistence and victim context, not by alert in your own browser.",
			Detail:      "Reflected: payload in the immediate response to your request. Stored: payload persists and renders for other users/sessions — replay in a fresh session and as a second user. DOM: payload reaches a sink (innerHTML/eval/document.write) via client-side data flow; check with a unique marker and inspect the sink path. Proof needs execution in a victim-equivalent context (second account or fresh profile), plus the request that stored it as traffic evidence.",
			Tags:        []string{"web", "xss"},
			Source:      "seed",
		},
	}
}
