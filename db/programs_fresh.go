package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"obsidra/programs"
)

// FreshAsset is one really-added asset as the "what's new" views and the hunt board
// list it. AddedAt is never the time this instance first read the row: assets whose
// age is unknown carry no AddedAt and are never returned here.
type FreshAsset struct {
	ID                int64     `json:"id"`
	ProgramID         int64     `json:"-"`
	AssetType         string    `json:"asset_type"`
	Identifier        string    `json:"identifier"`
	MaxSeverity       string    `json:"max_severity,omitempty"`
	EligibleForBounty bool      `json:"eligible_for_bounty"`
	AddedAt           time.Time `json:"added_at"`
	AddedSource       string    `json:"added_source"`
}

// FreshAssetsForPrograms returns, per program, its newest really-added assets since
// the cutoff (newest first, at most perProgram each). One query serves the whole
// board page instead of one per row.
func (d *DB) FreshAssetsForPrograms(ids []int64, since time.Time, perProgram int) (map[int64][]FreshAsset, error) {
	out := make(map[int64][]FreshAsset, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	if perProgram <= 0 {
		perProgram = 6
	}
	rows, err := d.Query(`
SELECT id, program_id, asset_type, identifier, max_severity, eligible_for_bounty, added_at, added_source
FROM (
    SELECT id, program_id, asset_type, identifier, max_severity, eligible_for_bounty, added_at, added_source,
           row_number() OVER (PARTITION BY program_id ORDER BY added_at DESC, id DESC) AS rn
    FROM program_scope
    WHERE removed_at IS NULL AND added_at >= $1 AND program_id = ANY($2)
) t
WHERE rn <= $3
ORDER BY program_id, added_at DESC, id DESC`, since, ids, perProgram)
	if err != nil {
		return nil, fmt.Errorf("listing fresh assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a FreshAsset
		if err := rows.Scan(&a.ID, &a.ProgramID, &a.AssetType, &a.Identifier, &a.MaxSeverity,
			&a.EligibleForBounty, &a.AddedAt, &a.AddedSource); err != nil {
			return nil, err
		}
		out[a.ProgramID] = append(out[a.ProgramID], a)
	}
	return out, rows.Err()
}

// NewAssetsQuery selects really-added assets for the "what's new" views.
type NewAssetsQuery struct {
	Since      time.Time
	Platform   string
	BountyOnly bool
	// ProgramID restricts the result to one program (0 = all).
	ProgramID int64
	// PerProgram caps the assets listed per group (the group's Count is never capped).
	PerProgram int
	// Limit caps the number of groups.
	Limit int
}

// NewAssetGroup is the new assets of one program.
type NewAssetGroup struct {
	ProgramID       int64        `json:"program_id"`
	Handle          string       `json:"handle"`
	Name            string       `json:"name"`
	Platform        string       `json:"platform"`
	SubmissionState string       `json:"submission_state,omitempty"`
	OffersBounties  bool         `json:"offers_bounties"`
	Count           int          `json:"count"`
	BountyCount     int          `json:"bounty_count"`
	NewestAt        time.Time    `json:"newest_at"`
	Assets          []FreshAsset `json:"assets"`
}

// NewAssetsResult is the window total plus the groups.
type NewAssetsResult struct {
	Since         time.Time       `json:"since"`
	TotalAssets   int             `json:"total_assets"`
	TotalPrograms int             `json:"total_programs"`
	Groups        []NewAssetGroup `json:"groups"`
}

// NewAssets lists assets really added since a time, grouped by program with the
// newest program first. An asset counts only when it has a known add date: assets
// that existed before tracking began have none and never appear here.
func (d *DB) NewAssets(q NewAssetsQuery) (NewAssetsResult, error) {
	res := NewAssetsResult{Since: q.Since, Groups: []NewAssetGroup{}}
	if q.PerProgram <= 0 {
		q.PerProgram = 8
	}
	if q.Limit <= 0 || q.Limit > 200 {
		q.Limit = 50
	}
	rows, err := d.Query(`
SELECT p.id, p.handle, p.name, p.platform, COALESCE(p.submission_state,''), p.offers_bounties,
       count(*), count(*) FILTER (WHERE s.eligible_for_bounty), max(s.added_at)
FROM program_scope s JOIN bounty_programs p ON p.id = s.program_id
WHERE s.removed_at IS NULL AND s.added_at >= $1
  AND ($2 = '' OR p.platform = $2)
  AND (NOT $3 OR s.eligible_for_bounty)
  AND ($4 = 0 OR p.id = $4)
GROUP BY p.id
ORDER BY max(s.added_at) DESC, p.id
LIMIT $5`, q.Since, q.Platform, q.BountyOnly, q.ProgramID, q.Limit)
	if err != nil {
		return res, fmt.Errorf("listing new assets: %w", err)
	}
	ids := make([]int64, 0)
	index := map[int64]int{}
	for rows.Next() {
		var g NewAssetGroup
		if err := rows.Scan(&g.ProgramID, &g.Handle, &g.Name, &g.Platform, &g.SubmissionState,
			&g.OffersBounties, &g.Count, &g.BountyCount, &g.NewestAt); err != nil {
			rows.Close()
			return res, err
		}
		g.Assets = []FreshAsset{}
		index[g.ProgramID] = len(res.Groups)
		res.Groups = append(res.Groups, g)
		ids = append(ids, g.ProgramID)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return res, err
	}

	// Window totals count every program, not just the page of groups returned.
	if err := d.QueryRow(`
SELECT count(*), count(DISTINCT s.program_id)
FROM program_scope s JOIN bounty_programs p ON p.id = s.program_id
WHERE s.removed_at IS NULL AND s.added_at >= $1
  AND ($2 = '' OR p.platform = $2) AND (NOT $3 OR s.eligible_for_bounty) AND ($4 = 0 OR p.id = $4)`,
		q.Since, q.Platform, q.BountyOnly, q.ProgramID).Scan(&res.TotalAssets, &res.TotalPrograms); err != nil {
		return res, err
	}

	if len(ids) == 0 {
		return res, nil
	}
	assets, err := d.freshAssetsFiltered(ids, q.Since, q.PerProgram, q.BountyOnly)
	if err != nil {
		return res, err
	}
	for id, list := range assets {
		res.Groups[index[id]].Assets = list
	}
	return res, nil
}

// freshAssetsFiltered is FreshAssetsForPrograms with an optional bounty filter.
func (d *DB) freshAssetsFiltered(ids []int64, since time.Time, perProgram int, bountyOnly bool) (map[int64][]FreshAsset, error) {
	out := make(map[int64][]FreshAsset, len(ids))
	rows, err := d.Query(`
SELECT id, program_id, asset_type, identifier, max_severity, eligible_for_bounty, added_at, added_source
FROM (
    SELECT id, program_id, asset_type, identifier, max_severity, eligible_for_bounty, added_at, added_source,
           row_number() OVER (PARTITION BY program_id ORDER BY added_at DESC, id DESC) AS rn
    FROM program_scope
    WHERE removed_at IS NULL AND added_at >= $1 AND program_id = ANY($2) AND (NOT $4 OR eligible_for_bounty)
) t
WHERE rn <= $3
ORDER BY program_id, added_at DESC, id DESC`, since, ids, perProgram, bountyOnly)
	if err != nil {
		return nil, fmt.Errorf("listing fresh assets: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var a FreshAsset
		if err := rows.Scan(&a.ID, &a.ProgramID, &a.AssetType, &a.Identifier, &a.MaxSeverity,
			&a.EligibleForBounty, &a.AddedAt, &a.AddedSource); err != nil {
			return nil, err
		}
		out[a.ProgramID] = append(out[a.ProgramID], a)
	}
	return out, rows.Err()
}

// ScopeDiffEntry is one asset added, re-added or removed inside a window.
type ScopeDiffEntry struct {
	AssetType             string     `json:"asset_type"`
	Identifier            string     `json:"identifier"`
	MaxSeverity           string     `json:"max_severity,omitempty"`
	EligibleForBounty     bool       `json:"eligible_for_bounty"`
	EligibleForSubmission bool       `json:"eligible_for_submission"`
	At                    time.Time  `json:"at"`
	PlatformAt            *time.Time `json:"platform_at,omitempty"`
}

// ScopeDiffEdit is an asset whose attributes changed inside the window.
type ScopeDiffEdit struct {
	AssetType  string                      `json:"asset_type"`
	Identifier string                      `json:"identifier"`
	At         time.Time                   `json:"at"`
	Fields     []programs.ScopeFieldChange `json:"fields"`
}

// ScopeDiffCounts are the list sizes of a ScopeDiff.
type ScopeDiffCounts struct {
	Added   int `json:"added"`
	Readded int `json:"readded"`
	Removed int `json:"removed"`
	Edited  int `json:"edited"`
}

// ScopeDiff is the net change of one program's scope over a window.
type ScopeDiff struct {
	Since   time.Time        `json:"since"`
	Until   time.Time        `json:"until"`
	Counts  ScopeDiffCounts  `json:"counts"`
	Added   []ScopeDiffEntry `json:"added"`
	Readded []ScopeDiffEntry `json:"readded"`
	Removed []ScopeDiffEntry `json:"removed"`
	Edited  []ScopeDiffEdit  `json:"edited"`
}

// ScopeDiff folds the change log of one program over [since, until] into net changes:
// an asset added and removed again inside the window appears in neither list, an asset
// edited several times shows its first and last value per field, and one that left and
// came back counts as re-added only if it is active at the end.
func (d *DB) ScopeDiff(programID int64, since, until time.Time) (ScopeDiff, error) {
	diff := ScopeDiff{Since: since, Until: until,
		Added: []ScopeDiffEntry{}, Readded: []ScopeDiffEntry{}, Removed: []ScopeDiffEntry{}, Edited: []ScopeDiffEdit{}}
	entries, err := d.scopeLogRange(programID, since, until)
	if err != nil {
		return diff, err
	}
	type state struct {
		assetType, identifier string
		firstChange           string
		lastChange            string
		firstBefore           ScopeLogEntry
		lastEntry             ScopeLogEntry
		edits                 []ScopeLogEntry
		addedEntry            *ScopeLogEntry
	}
	order := make([]string, 0)
	byKey := map[string]*state{}
	for i := range entries {
		e := entries[i]
		key := scopeKey(e.AssetType, e.Identifier)
		st := byKey[key]
		if st == nil {
			st = &state{assetType: e.AssetType, identifier: e.Identifier, firstChange: e.Change}
			byKey[key] = st
			order = append(order, key)
		}
		st.lastChange = e.Change
		st.lastEntry = e
		switch e.Change {
		case "added", "readded":
			ec := e
			st.addedEntry = &ec
		case "edited":
			st.edits = append(st.edits, e)
		}
	}
	for _, key := range order {
		st := byKey[key]
		last := st.lastEntry
		entry := func(e ScopeLogEntry, attrs *ScopeAttrs) ScopeDiffEntry {
			out := ScopeDiffEntry{AssetType: e.AssetType, Identifier: e.Identifier, At: e.OccurredAt, PlatformAt: e.PlatformAt}
			if attrs != nil {
				out.MaxSeverity = attrs.MaxSeverity
				out.EligibleForBounty = attrs.EligibleForBounty
				out.EligibleForSubmission = attrs.EligibleForSubmission
			}
			return out
		}
		switch {
		case st.firstChange == "added" && st.lastChange == "removed":
			// Added and gone again inside the window: net nothing.
		case st.firstChange == "removed" && st.lastChange == "added", st.firstChange == "removed" && st.lastChange == "readded":
			// Left and came back: it is there at the end, as it was at the start.
		case st.lastChange == "removed":
			diff.Removed = append(diff.Removed, entry(last, last.Before))
		case st.addedEntry != nil && (st.firstChange == "added" || st.firstChange == "readded"):
			target := &diff.Added
			if st.firstChange == "readded" {
				target = &diff.Readded
			}
			*target = append(*target, entry(*st.addedEntry, st.addedEntry.After))
		}
		if len(st.edits) > 0 && st.lastChange != "removed" && st.firstChange != "added" && st.firstChange != "readded" {
			diff.Edited = append(diff.Edited, ScopeDiffEdit{
				AssetType: st.assetType, Identifier: st.identifier,
				At: st.edits[len(st.edits)-1].OccurredAt, Fields: foldEditFields(st.edits),
			})
		}
	}
	// The change log only holds what this instance watched happen. Assets the platform (or
	// the program's launch) dated inside the window were added in it too, even though they
	// were first read on a baseline pass that logs nothing. Without them the diff would say
	// "0 added" next to a New view listing the same assets.
	listed := make(map[string]bool, len(diff.Added)+len(diff.Readded))
	for _, e := range diff.Added {
		listed[scopeKey(e.AssetType, e.Identifier)] = true
	}
	for _, e := range diff.Readded {
		listed[scopeKey(e.AssetType, e.Identifier)] = true
	}
	dated, err := d.Query(`SELECT asset_type, identifier, COALESCE(max_severity,''), eligible_for_bounty,
			eligible_for_submission, added_at
		FROM program_scope
		WHERE program_id = $1 AND removed_at IS NULL AND added_source IN ('platform','launch')
		  AND added_at >= $2 AND added_at <= $3
		ORDER BY added_at DESC, id DESC`, programID, since, until)
	if err != nil {
		return diff, fmt.Errorf("listing dated scope: %w", err)
	}
	defer dated.Close()
	for dated.Next() {
		var e ScopeDiffEntry
		if err := dated.Scan(&e.AssetType, &e.Identifier, &e.MaxSeverity, &e.EligibleForBounty,
			&e.EligibleForSubmission, &e.At); err != nil {
			return diff, err
		}
		if listed[scopeKey(e.AssetType, e.Identifier)] {
			continue
		}
		at := e.At
		e.PlatformAt = &at
		diff.Added = append(diff.Added, e)
	}
	if err := dated.Err(); err != nil {
		return diff, err
	}
	sort.SliceStable(diff.Added, func(i, j int) bool { return diff.Added[i].At.After(diff.Added[j].At) })

	diff.Counts = ScopeDiffCounts{Added: len(diff.Added), Readded: len(diff.Readded), Removed: len(diff.Removed), Edited: len(diff.Edited)}
	return diff, nil
}

// foldEditFields reduces several edits of one asset to one change per field: the value
// before the first edit and the value after the last. A field that ends where it began
// is dropped.
func foldEditFields(edits []ScopeLogEntry) []programs.ScopeFieldChange {
	type span struct{ from, to string }
	spans := map[string]*span{}
	order := make([]string, 0)
	for _, e := range edits {
		for _, f := range e.Fields {
			sp := spans[f.Field]
			if sp == nil {
				sp = &span{from: f.From}
				spans[f.Field] = sp
				order = append(order, f.Field)
			}
			sp.to = f.To
		}
	}
	out := make([]programs.ScopeFieldChange, 0, len(order))
	for _, field := range order {
		sp := spans[field]
		if sp.from == sp.to {
			continue
		}
		out = append(out, programs.ScopeFieldChange{Field: field, From: sp.from, To: sp.to})
	}
	return out
}

// ScopeAttrs are the attribute values stored around a scope change.
type ScopeAttrs struct {
	EligibleForBounty     bool   `json:"eligible_for_bounty"`
	EligibleForSubmission bool   `json:"eligible_for_submission"`
	MaxSeverity           string `json:"max_severity,omitempty"`
	Instruction           string `json:"instruction,omitempty"`
}

// ScopeLogEntry is one row of the asset-level change log.
type ScopeLogEntry struct {
	ID         int64                       `json:"id"`
	Change     string                      `json:"change"`
	AssetType  string                      `json:"asset_type"`
	Identifier string                      `json:"identifier"`
	OccurredAt time.Time                   `json:"occurred_at"`
	PlatformAt *time.Time                  `json:"platform_at,omitempty"`
	Before     *ScopeAttrs                 `json:"before,omitempty"`
	After      *ScopeAttrs                 `json:"after,omitempty"`
	Fields     []programs.ScopeFieldChange `json:"fields,omitempty"`
}

// ScopeLogQuery pages one program's change log.
type ScopeLogQuery struct {
	BeforeID int64
	Limit    int
	// Change restricts to added, readded, removed or edited.
	Change string
}

func scanScopeLog(rows interface {
	Next() bool
	Scan(...any) error
	Err() error
}) ([]ScopeLogEntry, error) {
	out := make([]ScopeLogEntry, 0)
	dec := decodeDiscarder{op: "scanScopeLog fields"}
	for rows.Next() {
		var e ScopeLogEntry
		var platformAt sql.NullTime
		var before, after, fields []byte
		if err := rows.Scan(&e.ID, &e.Change, &e.AssetType, &e.Identifier, &e.OccurredAt, &platformAt, &before, &after, &fields); err != nil {
			return nil, err
		}
		if platformAt.Valid {
			t := platformAt.Time
			e.PlatformAt = &t
		}
		if len(before) > 0 {
			var a ScopeAttrs
			if err := json.Unmarshal(before, &a); err == nil {
				e.Before = &a
			} else {
				dec.note(err)
			}
		}
		if len(after) > 0 {
			var a ScopeAttrs
			if err := json.Unmarshal(after, &a); err == nil {
				e.After = &a
			} else {
				dec.note(err)
			}
		}
		if len(fields) > 0 {
			dec.note(json.Unmarshal(fields, &e.Fields))
		}
		out = append(out, e)
	}
	dec.flush()
	return out, rows.Err()
}

const scopeLogColumns = `id, change, asset_type, identifier, occurred_at, platform_at, before_attrs, after_attrs, fields`

// ScopeLog returns one program's change log, newest first.
func (d *DB) ScopeLog(programID int64, q ScopeLogQuery) ([]ScopeLogEntry, error) {
	limit := q.Limit
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT `+scopeLogColumns+` FROM program_scope_log
		WHERE program_id = $1 AND ($2 = 0 OR id < $2) AND ($3 = '' OR change = $3)
		ORDER BY id DESC LIMIT $4`, programID, q.BeforeID, q.Change, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanScopeLog(rows)
}

// scopeLogRange returns the log inside a window, oldest first, which is the order the
// diff folds it in.
func (d *DB) scopeLogRange(programID int64, since, until time.Time) ([]ScopeLogEntry, error) {
	rows, err := d.Query(`SELECT `+scopeLogColumns+` FROM program_scope_log
		WHERE program_id = $1 AND occurred_at >= $2 AND occurred_at <= $3
		ORDER BY id ASC`, programID, since, until)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanScopeLog(rows)
}

// ProgramFeedEvent is one live feed item.
type ProgramFeedEvent struct {
	ProgramEvent
	ProgramHandle string `json:"program_handle"`
	ProgramName   string `json:"program_name"`
	Platform      string `json:"platform"`
}

// feedKindSQL maps a feed kind to its event predicate. "assets" is a scope change that
// actually added something: removals and edits are history, not alerts.
var feedKindSQL = map[string]string{
	"assets":   `(e.kind = 'scope_changed' AND (COALESCE((e.payload->>'added_count')::int,0) + COALESCE((e.payload->>'readded_count')::int,0)) > 0)`,
	"new":      `(e.kind = 'first_seen')`,
	"reopened": `(e.kind = 'reopened')`,
	"launched": `(e.kind = 'launched')`,
}

// FeedKinds lists the feed kinds in a stable order.
func FeedKinds() []string { return []string{"assets", "new", "reopened", "launched"} }

// ProgramFeedLatestID returns the newest event id of any kind, 0 only when no event
// exists at all. It is a client cursor, not a count of alerts: baseline events are never
// delivered, but they must still move it, otherwise an instance that has only baselined
// reports 0, which clients read as "never polled", and the first real event is skipped.
func (d *DB) ProgramFeedLatestID() (int64, error) {
	var id sql.NullInt64
	if err := d.QueryRow(`SELECT max(id) FROM program_events`).Scan(&id); err != nil {
		return 0, err
	}
	return id.Int64, nil
}

// ProgramFeed returns feed-eligible events after a cursor, oldest first, so a client
// that pages with the last id it saw never skips one. kinds nil or empty means all
// feed kinds; unknown kinds are ignored.
func (d *DB) ProgramFeed(after int64, limit int, kinds []string) ([]ProgramFeedEvent, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	var preds []string
	for _, k := range kinds {
		if p, ok := feedKindSQL[k]; ok {
			preds = append(preds, p)
		}
	}
	if len(preds) == 0 {
		for _, k := range FeedKinds() {
			preds = append(preds, feedKindSQL[k])
		}
	}
	rows, err := d.Query(`SELECT e.id, e.program_id, e.kind, e.summary, e.payload, e.occurred_at,
		p.handle, p.name, p.platform
		FROM program_events e JOIN bounty_programs p ON p.id = e.program_id
		WHERE e.id > $1 AND NOT e.baseline AND (`+strings.Join(preds, " OR ")+`)
		ORDER BY e.id ASC LIMIT $2`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]ProgramFeedEvent, 0)
	for rows.Next() {
		var e ProgramFeedEvent
		var payload []byte
		if err := rows.Scan(&e.ID, &e.ProgramID, &e.Kind, &e.Summary, &payload, &e.OccurredAt,
			&e.ProgramHandle, &e.ProgramName, &e.Platform); err != nil {
			return nil, err
		}
		e.Payload = jsonOrNil(payload)
		out = append(out, e)
	}
	return out, rows.Err()
}
