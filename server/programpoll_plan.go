package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/notify"
	"obsidra/programs"
)

// This file turns one read of one program into one atomic commit, with no I/O. Every rule
// that keeps a first read from looking like news lives here, where it can be tested
// without a database or a network:
//
//   - an aspect never read before (policy, bounty table, scope, state) is a baseline, not
//     an edit, however it got to be empty;
//   - a program found while its platform was being indexed never announces itself;
//   - only a complete scope listing can prove an asset is new, and only a program that is
//     accepting submissions raises an alert.

// programRound is what the poller knows about one program's stored row for a round.
type programRound struct {
	ID int64
	// Prev is the stored row, nil when it was created in this very round.
	Prev *db.BountyProgram
	// Created reports that the row was inserted in this round.
	Created bool
	// Baseline is the row's baseline flag: found while the platform was being indexed.
	Baseline bool
}

// pollInput is everything one program read needs to be planned.
type pollInput struct {
	Snap  programs.Snapshot
	Round programRound
	// FetchScope is true when this round read the program's scope. Listing-only rounds
	// only refresh state and policy.
	FetchScope bool
	Scopes     []programs.ScopeItem
	// ScopeComplete must be POSITIVELY asserted by the source (paged to
	// exhaustion, whole document read, or ScopeTotal matched) — never
	// defaulted true (IN-20). ScopeTotal, when set, is the source's own
	// whole-scope count and overrides the flag unless it matches len(Scopes).
	ScopeComplete bool
	ScopeTotal    *int
	// Stored holds every stored scope row including removed ones (only with FetchScope).
	Stored []db.ProgramScopeRow
	// PlatformChangedAt is when the platform says the program last changed (its own
	// program date, or the newest per-asset update). Zero means the platform said nothing.
	PlatformChangedAt time.Time
	// StatsFetched is true when Snap.Stats was read this round.
	StatsFetched bool
	// TableFetched is true when the source's per-program read returned a bounty
	// table this round, including an empty one: a Bugcrowd program that dropped
	// its rewards must read as a bounty change, not as "not read".
	TableFetched bool
	Now          time.Time
}

type pollOutput struct {
	Commit db.ProgramPollCommit
}

// massDiscoveryMin is how many programs may appear in one listing before it is treated
// as the platform re-indexing instead of that many real launches.
const massDiscoveryMin = 25

// massDiscovery reports whether a listing introduced so many unknown programs at once
// that none of them can be called newly announced. Real launches arrive a few at a time;
// a platform glitch, an API change or a first run after a long outage arrives in bulk.
func massDiscovery(newCount, knownCount int) bool {
	if newCount <= 0 {
		return false
	}
	limit := massDiscoveryMin
	if tenth := knownCount / 10; tenth > limit {
		limit = tenth
	}
	return newCount > limit
}

// baselineAspects lists what has never been read from a reliable source for a stored
// program. The decision comes from stored state, not from "was it created this round":
// an identity can be stored by a round that then failed, and the next round must still
// treat everything about it as a baseline.
func baselineAspects(platform string, prev *db.BountyProgram) programs.BaselineAspects {
	if prev == nil {
		return programs.BaselineAspects{Scope: true, Policy: true, Bounty: true, State: true}
	}
	synced := prev.ScopesSyncedAt != nil
	aspects := programs.BaselineAspects{Scope: !synced, Bounty: !synced}
	if platform == programs.PlatformHackenProof || platform == programs.PlatformBugcrowd {
		// These listings carry neither policy nor state: both first arrive with the
		// per-program read that also reads the scope.
		aspects.Policy = !synced
		aspects.State = !synced
		return aspects
	}
	// HackerOne's listing carries both, so they are known after the first listing.
	aspects.Policy = prev.PolicyHash == ""
	aspects.State = prev.SubmissionState == "" && prev.State == ""
	return aspects
}

// carryForward keeps what a round did not read. A listing that cannot know a field must
// never overwrite the stored value with its emptiness: that is how a program appears to
// have just edited its policy or dropped its bounty table.
func carryForward(platform string, snap *programs.Snapshot, prev *db.BountyProgram, fetchScope bool) {
	if prev == nil {
		return
	}
	stored := snapshotFromRow(*prev)
	if platform == programs.PlatformHackenProof {
		if prev.Name != "" {
			snap.Name = prev.Name
		}
		snap.Policy = prev.Policy
		snap.OffersBounties = prev.OffersBounties
		snap.State = prev.State
		snap.SubmissionState = prev.SubmissionState
		snap.StartedAcceptingAt = stored.StartedAcceptingAt
	}
	if platform == programs.PlatformBugcrowd {
		// The listing knows the name and the end date only. Policy, submission state,
		// open scope and the launch date come from the brief document, which a
		// listing-only round did not read. The Hacker API also cannot see the
		// private/invited flags or (for Open Bug Bounty) whether rewards exist, so
		// preserve what the legacy session listing learned.
		if snap.Name == "" && prev.Name != "" {
			snap.Name = prev.Name
		}
		snap.Policy = prev.Policy
		snap.SubmissionState = prev.SubmissionState
		snap.OpenScope = prev.OpenScope
		snap.StartedAcceptingAt = stored.StartedAcceptingAt
		if !snap.AccessKnown {
			snap.Private = prev.Private
			snap.Invited = prev.Invited
		}
		if !snap.OffersBountiesKnown {
			snap.OffersBounties = prev.OffersBounties
		}
	}
	if !fetchScope {
		snap.BountyTable = stored.BountyTable
		snap.Stats = stored.Stats
	}
}

// planProgramPoll builds the commit for one program read.
func planProgramPoll(in pollInput) pollOutput {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	snap := in.Snap
	prev := in.Round.Prev
	neverSynced := prev == nil || prev.ScopesSyncedAt == nil

	state := programs.PreviousState{
		Baseline:         baselineAspects(snap.Platform, prev),
		PlatformBaseline: in.Round.Baseline,
		Now:              now,
	}
	// What this round actually read, taken before anything is carried forward: only a
	// table or stats that were really fetched may overwrite the stored ones.
	tableFetched := in.TableFetched || len(snap.BountyTable.Rows) > 0
	statsFetched := in.StatsFetched && snap.Stats != nil
	if prev != nil {
		state.Snapshot = snapshotFromRow(*prev)
		// The bounty table and stats come from a call that runs daily, not on every
		// scope read, and a listing never carries them. An empty read therefore means
		// "not read this round", never "the program removed its rewards": diffing it
		// against the stored table reported a bounty change on most programs of every
		// round. The stored values stand in until a real read replaces them.
		if !tableFetched {
			snap.BountyTable = state.Snapshot.BountyTable
		}
		if snap.Stats == nil {
			snap.Stats = state.Snapshot.Stats
		}
	}
	events := programs.DetectChanges(state, snap)
	if prev != nil && neverSynced {
		// The row exists but was never fully read, so no round has recorded its
		// discovery yet. The constant dedupe key makes this a no-op once it has.
		events = append([]programs.ChangeEvent{programs.FirstSeen(snap, in.Round.Baseline)}, events...)
	}

	update := db.ProgramPollUpdate{
		PlatformChangedAt:  nonZeroTime(in.PlatformChangedAt),
		ExternalID:         snap.ExternalID,
		Name:               snap.Name,
		State:              snap.State,
		SubmissionState:    snap.SubmissionState,
		OffersBounties:     snap.OffersBounties,
		OpenScope:          snap.OpenScope,
		Private:            snap.Private,
		Invited:            snap.Invited,
		StartedAcceptingAt: snap.StartedAcceptingAt,
		Policy:             snap.Policy,
		PolicyHash:         hashText(snap.Policy),
	}

	var plan *programs.ScopePlan
	synced := false
	if in.FetchScope {
		reads := 0
		if prev != nil {
			reads = prev.ScopeEmptyReads
		}
		// IN-20: completeness is positively verified — a source total that
		// does not match the read count overrides a Complete flag.
		completeVerified := in.ScopeComplete && (in.ScopeTotal == nil || *in.ScopeTotal == len(in.Scopes))
		emptyComplete := completeVerified && len(in.Scopes) == 0
		consecutiveEmpty := reads
		if emptyComplete {
			consecutiveEmpty = reads + 1
		}
		if neverSynced && len(in.Scopes) == 0 && consecutiveEmpty < 2 {
			// One empty first read is not trusted: see schema.sql scope_empty_reads.
			// Only a positively-complete empty read advances the streak
			// (IN-20); an incomplete empty answer proves nothing.
			if emptyComplete {
				n := consecutiveEmpty
				update.ScopeEmptyReads = &n
			}
		} else {
			opts := programs.SyncOptions{
				Now:              now,
				Baseline:         neverSynced,
				ObserveUndated:   neverSynced && !in.Round.Baseline,
				LaunchedAt:       snap.StartedAcceptingAt,
				Complete:         completeVerified,
				Total:            in.ScopeTotal,
				PreviouslySynced: !neverSynced,
				EmptyReads:       consecutiveEmpty,
			}
			p := programs.PlanScopeSync(storedScopes(in.Stored), in.Scopes, opts)
			plan = &p
			events = append(events, programs.ScopeEvents(p, in.Scopes)...)
			synced = true
			if emptyComplete && !neverSynced {
				// IN-21: keep the streak counting so the next complete-empty
				// read reaches the removal threshold.
				n := consecutiveEmpty
				update.ScopeEmptyReads = &n
			} else if reads != 0 {
				zero := 0
				update.ScopeEmptyReads = &zero
			}
			if tableFetched {
				update.BountyTable = programJSON(snap.BountyTable)
			}
			if statsFetched {
				update.Stats = programJSON(snap.Stats)
				captured := snap.Stats.CapturedAt
				update.StatsCapturedAt = &captured
			}
		}
	}
	update.ScopesSynced = synced

	commitEvents := make([]db.ProgramEventInput, 0, len(events))
	news := false
	for _, ev := range events {
		payload := programJSON(ev.Payload)
		dedupe := eventKey(ev.Kind, payload, now)
		if ev.Kind == programs.EventFirstSeen {
			dedupe = "first_seen"
		}
		commitEvents = append(commitEvents, db.ProgramEventInput{
			Kind: ev.Kind, Summary: ev.Summary, Payload: payload, Dedupe: dedupe, Baseline: ev.Baseline,
		})
		if !ev.Baseline {
			news = true
		}
	}
	update.Changed = news

	commit := db.ProgramPollCommit{
		ProgramID: in.Round.ID,
		Update:    update,
		Plan:      plan,
		Events:    commitEvents,
		Now:       now,
	}
	if normalizeProgramState(snap.SubmissionState) == "open" {
		commit.Notifications = programAlerts(in, plan, events, neverSynced, synced, now)
	}
	return pollOutput{Commit: commit}
}

func normalizeProgramState(state string) string { return strings.ToLower(strings.TrimSpace(state)) }

// programAlerts builds the push notifications a read earns. Only programs that are
// accepting submissions reach here: an alert for something nobody can hunt is noise.
func programAlerts(in pollInput, plan *programs.ScopePlan, events []programs.ChangeEvent, neverSynced, synced bool, now time.Time) []db.ProgramNotificationInput {
	var out []db.ProgramNotificationInput
	day := now.UTC().Format("2006-01-02")
	id := in.Round.ID

	// A program announced after tracking began is one alert, not one per asset.
	if !in.Round.Baseline && neverSynced && synced && plan != nil && plan.Baseline {
		out = append(out, db.ProgramNotificationInput{
			Kind:      notify.EventProgramNew,
			Snapshot:  alertSnapshot(in.Snap, id, in.Scopes),
			DedupeKey: fmt.Sprintf("new:%d", id),
		})
	}

	if plan != nil && !plan.Baseline {
		var added []programs.ScopeItem
		for _, change := range plan.Changes {
			if change.Kind == programs.ScopeAdded || change.Kind == programs.ScopeReadded {
				added = append(added, change.Item)
			}
		}
		if len(added) > 0 {
			out = append(out, db.ProgramNotificationInput{
				Kind:      notify.EventProgramAssetsAdded,
				Snapshot:  alertSnapshot(in.Snap, id, added),
				DedupeKey: fmt.Sprintf("assets:%d:%s:%s", id, assetSetDigest(added), day),
			})
		}
	}

	for _, ev := range events {
		switch ev.Kind {
		case programs.EventReopened:
			out = append(out, db.ProgramNotificationInput{
				Kind:      notify.EventProgramReopened,
				Snapshot:  alertSnapshot(in.Snap, id, nil),
				DedupeKey: fmt.Sprintf("reopened:%d:%s", id, day),
			})
		case programs.EventLaunched:
			// A soft launch going live is a new program to hunt, announced once per program.
			if in.Round.Baseline || !neverSynced {
				out = append(out, db.ProgramNotificationInput{
					Kind:      notify.EventProgramNew,
					Snapshot:  alertSnapshot(in.Snap, id, nil),
					DedupeKey: fmt.Sprintf("launched:%d", id),
				})
			}
		}
	}
	return out
}

// storedScopes adapts stored rows for the scope planner.
func storedScopes(rows []db.ProgramScopeRow) []programs.StoredScope {
	out := make([]programs.StoredScope, 0, len(rows))
	for _, r := range rows {
		out = append(out, r.Stored())
	}
	return out
}

// eventKey makes an event's dedupe key unique per read, so a repeated identical change
// weeks apart (an asset removed, re-added and removed again) is never swallowed as a
// duplicate of the first.
func eventKey(kind string, payload []byte, readAt time.Time) string {
	sum := sha256.Sum256(payload)
	return fmt.Sprintf("%s:%d:%s", kind, readAt.Unix(), hex.EncodeToString(sum[:8]))
}

// assetSetDigest identifies a set of assets independently of order.
func assetSetDigest(items []programs.ScopeItem) string {
	keys := make([]string, 0, len(items))
	for _, item := range items {
		keys = append(keys, item.Key())
	}
	sort.Strings(keys)
	sum := sha256.Sum256([]byte(strings.Join(keys, "\n")))
	return hex.EncodeToString(sum[:6])
}

var severityRank = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

func rankOfSeverity(severity string) int {
	return severityRank[strings.ToLower(strings.TrimSpace(severity))]
}

// programPublicURL is the program's page on its own platform.
func programPublicURL(platform, handle string) string {
	switch platform {
	case programs.PlatformHackenProof:
		return "https://hackenproof.com/programs/" + handle
	case programs.PlatformHackerOne:
		return "https://hackerone.com/" + handle
	case programs.PlatformBugcrowd:
		return "https://bugcrowd.com/engagements/" + handle
	}
	return ""
}

// alertSnapshot describes a program alert. The listed assets are ranked, critical and
// paying first, and capped; AssetsAdded keeps the true total.
func alertSnapshot(snap programs.Snapshot, programID int64, items []programs.ScopeItem) notify.Snapshot {
	ranked := append([]programs.ScopeItem(nil), items...)
	sort.SliceStable(ranked, func(i, j int) bool {
		a, b := ranked[i], ranked[j]
		if ra, rb := rankOfSeverity(a.MaxSeverity), rankOfSeverity(b.MaxSeverity); ra != rb {
			return ra > rb
		}
		if a.EligibleForBounty != b.EligibleForBounty {
			return a.EligibleForBounty
		}
		return a.Identifier < b.Identifier
	})
	out := notify.Snapshot{
		ProgramID:     programID,
		Platform:      snap.Platform,
		ProgramName:   snap.Name,
		ProgramHandle: snap.Handle,
		ProgramURL:    programPublicURL(snap.Platform, snap.Handle),
		Bounty:        snap.OffersBounties,
		AssetsAdded:   len(items),
	}
	best := 0
	for i, item := range ranked {
		if r := rankOfSeverity(item.MaxSeverity); r > best {
			best = r
			out.Severity = strings.ToLower(strings.TrimSpace(item.MaxSeverity))
		}
		if i < notify.MaxProgramAssets {
			out.ProgramAssets = append(out.ProgramAssets, notify.ProgramAsset{
				Type: item.AssetType, Identifier: item.Identifier,
				Severity: strings.ToLower(strings.TrimSpace(item.MaxSeverity)), Bounty: item.EligibleForBounty,
			})
		}
	}
	return out
}

// nonZeroTime turns a zero time into nil, so "the platform said nothing" stays distinct
// from "the platform says the epoch".
func nonZeroTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}
