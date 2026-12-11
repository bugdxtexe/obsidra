package programs

import (
	"sort"
	"time"
)

// Where an asset's added_at came from. The values are stored in program_scope.added_source.
const (
	// AddedPlatform: the platform's own created_at.
	AddedPlatform = "platform"
	// AddedLaunch: the program's launch date, used for assets present on the first
	// read of a program whose platform gives no per-asset dates. It is a lower bound
	// on the true date, so it can only under-claim freshness.
	AddedLaunch = "launch"
	// AddedObserved: this instance watched the asset appear on a later read.
	AddedObserved = "observed"
	// AddedHistory: derived from the platform's version history (the version that
	// introduced the asset), for platforms that publish no per-asset date.
	AddedHistory = "history"
	// AddedHistoryBound: an upper bound from the newest version read; the asset was
	// already there, so it is definitely not newer than that date.
	AddedHistoryBound = "history_bound"
	// AddedReadded: the asset left the listing and came back.
	AddedReadded = "readded"
	// AddedBaseline: present on the first read with no way to date it. added_at stays
	// nil and the asset is never reported as new.
	AddedBaseline = "baseline"
)

// How often a program's scope is re-read, by what a hunter can do with it. Detection
// latency for a new asset is at most the interval of its tier plus the poll cadence:
// programs that are open and pay are checked often because that is where a new asset
// is worth an alert, and programs that cannot be hunted right now are checked rarely.
const (
	HotRefresh  = 30 * time.Minute
	WarmRefresh = 3 * time.Hour
	ColdRefresh = 24 * time.Hour
)

// ScopeRefreshInterval returns how often a program in this state should be re-read.
func ScopeRefreshInterval(submissionState string, offersBounties bool) time.Duration {
	if normalizeState(submissionState) == submissionStateOpen {
		if offersBounties {
			return HotRefresh
		}
		return WarmRefresh
	}
	return ColdRefresh
}

// DefaultRemoveAfterMisses is how many consecutive complete listings an asset must be
// absent from before it counts as removed. One truncated or glitchy read must not
// remove an asset and then report it as re-added on the next read.
const DefaultRemoveAfterMisses = 2

// StoredScope is one program_scope row as the planner sees it.
type StoredScope struct {
	ID           int64
	Item         ScopeItem
	AddedAt      *time.Time
	AddedSource  string
	RemovedAt    *time.Time
	MissingCount int
}

// SyncOptions describes the read being applied.
type SyncOptions struct {
	// Now is the time of the read. Zero means time.Now.
	Now time.Time
	// Baseline is true for the first complete read of a program's scope: everything on
	// it already existed, so none of it is news.
	Baseline bool
	// LaunchedAt is the program's launch date when known, the fallback anchor for
	// baseline assets the platform does not date.
	LaunchedAt *time.Time
	// Complete is true when the listing is the program's whole scope. Only a complete
	// listing may count a missing asset towards removal or call a new one "observed".
	// Completeness must be POSITIVELY asserted by the source (it paged to
	// exhaustion, or Total matches the read count); the zero value is
	// incomplete and never accounts a removal (IN-20).
	Complete bool
	// Total, when non-nil, is the source's own count of the whole scope. It
	// positively asserts completeness only when it equals the number of
	// items actually read; a mismatch is a truncated read however the
	// caller set Complete.
	Total *int
	// PreviouslySynced is true when the program's scope was fully read at
	// least once before. Only then can consecutive complete-empty reads
	// clear a legitimately emptied scope (IN-21).
	PreviouslySynced bool
	// EmptyReads is the number of consecutive complete-empty reads including
	// this one. Two or more, on a previously-synced program, remove every
	// stored asset; one is only a miss.
	EmptyReads int
	// ObserveUndated applies to a Baseline read of a program announced after tracking
	// began: it has no history to hide, so an asset neither the platform nor the
	// program's launch date can date was watched appearing and is dated now.
	ObserveUndated bool
	// RemoveAfterMisses overrides DefaultRemoveAfterMisses when positive.
	RemoveAfterMisses int
}

// PlannedInsert is a row to create.
type PlannedInsert struct {
	Item        ScopeItem
	AddedAt     *time.Time
	AddedSource string
}

// PlannedReadd revives a removed row.
type PlannedReadd struct {
	ID      int64
	Item    ScopeItem
	AddedAt time.Time
}

// PlannedEdit updates the attributes of an active row.
type PlannedEdit struct {
	ID       int64
	Item     ScopeItem
	Previous ScopeItem
	Fields   []ScopeFieldChange
}

// PlannedUpgrade dates a row that was stored without a date.
type PlannedUpgrade struct {
	ID          int64
	AddedAt     time.Time
	AddedSource string
}

// PlannedRemove marks a row removed, carrying its last attributes for the change log.
type PlannedRemove struct {
	ID   int64
	Item ScopeItem
}

// ScopePlan is everything a scope read changes, computed without touching a database.
// The store applies it in one transaction; Changes is what the history, the change
// log and the notifications are built from, and is empty for a baseline read.
type ScopePlan struct {
	Baseline bool
	Inserts  []PlannedInsert
	Readds   []PlannedReadd
	Edits    []PlannedEdit
	Upgrades []PlannedUpgrade
	Removes  []PlannedRemove
	// SeenIDs are active rows present in the listing and unchanged: last_seen bump and
	// missing counter reset.
	SeenIDs []int64
	// MissIDs are active rows absent from a complete listing but not yet removable.
	MissIDs []int64
	// RemoveIDs mirrors Removes by id.
	RemoveIDs []int64
	// Changes are the confirmed, user-visible changes in a fixed order: added,
	// re-added, removed, edited, each sorted by key.
	Changes []ScopeChange
}

// PlanScopeSync decides what applying a read of a program's scope does to the stored
// rows. It is the single place the freshness rules live.
func PlanScopeSync(stored []StoredScope, incoming []ScopeItem, opts SyncOptions) ScopePlan {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	removeAfter := opts.RemoveAfterMisses
	if removeAfter <= 0 {
		removeAfter = DefaultRemoveAfterMisses
	}

	byKey := canonicalRows(stored)
	listing := indexScopes(incoming)
	keys := make([]string, 0, len(listing))
	for key := range listing {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	verified := opts.completenessVerified(len(incoming))

	plan := ScopePlan{Baseline: opts.Baseline}
	var added, readded, removed, edited []ScopeChange

	for _, key := range keys {
		item := listing[key]
		row, known := byKey[key]
		switch {
		case !known:
			insert := PlannedInsert{Item: item}
			insert.AddedAt, insert.AddedSource = newRowDate(item, opts, verified, now)
			plan.Inserts = append(plan.Inserts, insert)
			if !opts.Baseline && verified {
				added = append(added, ScopeChange{Kind: ScopeAdded, Key: key, Item: item})
			}

		case row.RemovedAt != nil:
			readd := PlannedReadd{ID: row.ID, Item: item, AddedAt: now}
			plan.Readds = append(plan.Readds, readd)
			if !opts.Baseline {
				readded = append(readded, ScopeChange{Kind: ScopeReadded, Key: key, Item: item})
			}

		default:
			if fields := changedScopeFields(row.Item, item); len(fields) > 0 {
				plan.Edits = append(plan.Edits, PlannedEdit{ID: row.ID, Item: item, Previous: row.Item, Fields: fields})
				if !opts.Baseline {
					previous := row.Item
					edited = append(edited, ScopeChange{Kind: ScopeEdited, Key: key, Item: item, Previous: &previous, Fields: fields})
				}
			} else {
				plan.SeenIDs = append(plan.SeenIDs, row.ID)
			}
			if upgrade, ok := upgradeFor(row, item, opts); ok {
				plan.Upgrades = append(plan.Upgrades, upgrade)
			}
		}
	}

	// Removal accounting needs a trustworthy listing: completeness positively
	// verified (IN-20), and either the listing is non-empty or it is a
	// complete-empty read on a previously-synced program (IN-21). A single
	// empty answer is a platform glitch or a hidden program; two consecutive
	// complete-empty reads are a legitimately emptied scope.
	accountEmpty := verified && opts.PreviouslySynced && opts.EmptyReads >= 1
	if verified && (len(incoming) > 0 || accountEmpty) {
		missing := make([]string, 0)
		for key, row := range byKey {
			if row.RemovedAt != nil {
				continue
			}
			if _, present := listing[key]; !present {
				missing = append(missing, key)
			}
		}
		sort.Strings(missing)
		for _, key := range missing {
			row := byKey[key]
			// IN-21: on a complete-empty read the streak itself is the miss
			// accounting — the second consecutive empty read removes even
			// though earlier empty reads never incremented MissingCount.
			emptyStreakRemoves := len(incoming) == 0 && opts.EmptyReads >= removeAfter
			if row.MissingCount+1 >= removeAfter || emptyStreakRemoves {
				plan.Removes = append(plan.Removes, PlannedRemove{ID: row.ID, Item: row.Item})
				plan.RemoveIDs = append(plan.RemoveIDs, row.ID)
				if !opts.Baseline {
					removed = append(removed, ScopeChange{Kind: ScopeRemoved, Key: key, Item: row.Item})
				}
			} else {
				plan.MissIDs = append(plan.MissIDs, row.ID)
			}
		}
	}

	sort.Slice(plan.SeenIDs, func(i, j int) bool { return plan.SeenIDs[i] < plan.SeenIDs[j] })
	sort.Slice(plan.MissIDs, func(i, j int) bool { return plan.MissIDs[i] < plan.MissIDs[j] })
	sort.Slice(plan.RemoveIDs, func(i, j int) bool { return plan.RemoveIDs[i] < plan.RemoveIDs[j] })
	sort.Slice(plan.Upgrades, func(i, j int) bool { return plan.Upgrades[i].ID < plan.Upgrades[j].ID })

	plan.Changes = append(plan.Changes, added...)
	plan.Changes = append(plan.Changes, readded...)
	plan.Changes = append(plan.Changes, removed...)
	plan.Changes = append(plan.Changes, edited...)
	return plan
}

// canonicalRows indexes stored rows by scope key. When two rows share a key (a platform
// changed the case of an asset type), an active row wins over a removed one and the
// lowest id wins between equals, so the result never depends on input order.
func canonicalRows(stored []StoredScope) map[string]StoredScope {
	byKey := make(map[string]StoredScope, len(stored))
	for _, row := range stored {
		key := row.Item.Key()
		current, exists := byKey[key]
		if !exists {
			byKey[key] = row
			continue
		}
		currentActive := current.RemovedAt == nil
		rowActive := row.RemovedAt == nil
		switch {
		case rowActive && !currentActive:
			byKey[key] = row
		case rowActive == currentActive && row.ID < current.ID:
			byKey[key] = row
		}
	}
	return byKey
}

// newRowDate dates a row that does not exist yet.
//
// A read that was both complete and not the first one watched the asset appear, so the
// time of the read is the date: even when the platform's own created_at is old, an
// asset that was hidden or archived and then listed is new to the hunter. Every other
// read cannot prove novelty, so it uses only dates the platform or the program give.
// completenessVerified reports whether this read positively asserts it is
// the program's whole scope (IN-20). A source Total wins over the Complete
// flag: the read is complete only when the count it actually produced equals
// the source's total. Without a total, the caller's explicit Complete (set
// only when the source paged to exhaustion) is the assertion; the zero value
// (neither) is incomplete.
func (o SyncOptions) completenessVerified(incomingLen int) bool {
	if o.Total != nil {
		return *o.Total == incomingLen
	}
	return o.Complete
}

func newRowDate(item ScopeItem, opts SyncOptions, verified bool, now time.Time) (*time.Time, string) {
	if !opts.Baseline && verified {
		t := now
		return &t, AddedObserved
	}
	date, source := knownDate(item, opts.LaunchedAt)
	if date == nil && opts.Baseline && opts.ObserveUndated && verified {
		t := now
		return &t, AddedObserved
	}
	return date, source
}

// knownDate is the best date that does not depend on having watched the asset appear.
func knownDate(item ScopeItem, launchedAt *time.Time) (*time.Time, string) {
	if !item.CreatedAt.IsZero() {
		if item.DateFromHistory {
			t := item.CreatedAt
			return &t, AddedHistory
		}
		if item.DateBound {
			t := item.CreatedAt
			return &t, AddedHistoryBound
		}
		t := item.CreatedAt
		return &t, AddedPlatform
	}
	if launchedAt != nil && !launchedAt.IsZero() {
		t := *launchedAt
		return &t, AddedLaunch
	}
	return nil, AddedBaseline
}

// upgradeFor dates an existing row that was stored without a date. Rows we watched
// appear keep their observation time: it is more accurate than any later estimate.
func upgradeFor(row StoredScope, item ScopeItem, opts SyncOptions) (PlannedUpgrade, bool) {
	if row.AddedSource != AddedBaseline || row.AddedAt != nil {
		return PlannedUpgrade{}, false
	}
	date, source := knownDate(item, opts.LaunchedAt)
	if date == nil {
		return PlannedUpgrade{}, false
	}
	return PlannedUpgrade{ID: row.ID, AddedAt: *date, AddedSource: source}, true
}

// ScopeSummary describes a scope at a glance.
type ScopeSummary struct {
	Total          int            `json:"total"`
	BountyEligible int            `json:"bounty_eligible"`
	ByType         map[string]int `json:"by_type"`
}

// SummarizeScope counts a scope by asset type and bounty eligibility.
func SummarizeScope(items []ScopeItem) ScopeSummary {
	sum := ScopeSummary{ByType: map[string]int{}}
	for _, item := range items {
		sum.Total++
		if item.EligibleForBounty {
			sum.BountyEligible++
		}
		sum.ByType[item.AssetType]++
	}
	return sum
}

// ScopeEvents turns a plan into history events. A baseline read records what the scope
// looked like when tracking started; a later read records the confirmed changes. incoming
// is the listing the plan was computed from.
func ScopeEvents(plan ScopePlan, incoming []ScopeItem) []ChangeEvent {
	if plan.Baseline {
		sum := SummarizeScope(incoming)
		if sum.Total == 0 {
			return nil
		}
		return []ChangeEvent{{
			Kind:     EventScopeBaselined,
			Summary:  scopeBaselineSummary(sum),
			Baseline: true,
			Payload: map[string]any{
				"total":           sum.Total,
				"bounty_eligible": sum.BountyEligible,
				"by_type":         sum.ByType,
			},
		}}
	}
	if len(plan.Changes) == 0 {
		return nil
	}
	added := make([]ScopeItem, 0)
	readded := make([]ScopeItem, 0)
	removed := make([]ScopeItem, 0)
	edited := make([]ScopeChange, 0)
	for _, change := range plan.Changes {
		switch change.Kind {
		case ScopeAdded:
			added = append(added, change.Item)
		case ScopeReadded:
			readded = append(readded, change.Item)
		case ScopeRemoved:
			removed = append(removed, change.Item)
		case ScopeEdited:
			edited = append(edited, change)
		}
	}
	return []ChangeEvent{{
		Kind:    EventScopeChanged,
		Summary: scopeSummaryWithReadds(len(added), len(readded), len(removed), len(edited)),
		Payload: map[string]any{
			"added":         added,
			"readded":       readded,
			"removed":       removed,
			"edited":        edited,
			"added_count":   len(added),
			"readded_count": len(readded),
			"removed_count": len(removed),
			"edited_count":  len(edited),
		},
	}}
}
