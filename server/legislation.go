package server

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"obsidra/db"
)

// Legislation generator (P6): periodically mines hunt-memory clusters and
// drafts KB entries as pending legislation proposals. Clusters aggregate
// every phrasing of one approach, so a direction that failed (or worked)
// repeatedly across hosts and tasks surfaces once, with its counts as the
// evidence basis. Nothing is applied automatically — proposals wait in the
// pending queue for an agent (legislation_apply) or operator review.
//
// Thresholds are deliberately a little above noise: a dead-end proposal
// needs Failures>=3 AND Attempts>=3 (a direction tried once and failed is
// a prior, not legislation), a worked-technique proposal needs
// Successes>=2. Proposal text is cluster-level only: counts and the most
// recent note, never per-host secrets.

const (
	legislationAvoidMinFailures  = 3
	legislationAvoidMinAttempts  = 3
	legislationWorkedMinSuccess  = 2
	legislationClusterFetchLimit = 50 // SearchHuntMemoryClusters honors at most 50 per query
)

// proposalsFromClusters maps hunt-memory clusters to draft KB legislation.
// It is pure (input clusters → proposals) so the thresholds and wording are
// testable without PG; GenerateLegislationProposals owns fetching and
// inserting. A cluster can yield both an avoid and a worked proposal when
// it has both many failures and repeated successes.
func proposalsFromClusters(clusters []db.HuntMemoryCluster) []db.LegislationProposal {
	var out []db.LegislationProposal
	for _, c := range clusters {
		cluster := strings.TrimSpace(c.Cluster)
		if cluster == "" {
			continue
		}
		basis := map[string]any{
			"cluster": c.Cluster, "attempts": c.Attempts, "successes": c.Successes,
			"failures": c.Failures, "variants": c.Variants,
			"last_outcome": string(c.LastOutcome), "updated_at": c.UpdatedAt,
		}
		tags := legislationTagsForCluster(cluster)
		if c.Failures >= legislationAvoidMinFailures && c.Attempts >= legislationAvoidMinAttempts {
			detail := fmt.Sprintf(
				"Cluster %s across hosts: %d attempts, %d failures, %d successes (%d stored variants).",
				cluster, c.Attempts, c.Failures, c.Successes, c.Variants)
			if note := db.TrimLegislationLastNote(c.LastNote); note != "" {
				detail += fmt.Sprintf(" Last note: %q.", note)
			}
			detail += " Treat this channel as a dead end by default: spend the first probes on a different approach and return here only with a concrete new signal (changed fingerprint, new parameter, fresh evidence). If you do retry it, state what changed."
			out = append(out, db.LegislationProposal{
				Kind:        "kb",
				Title:       fmt.Sprintf("Avoid %s: repeated dead ends", cluster),
				Description: fmt.Sprintf("%s failed %d of %d attempts across hosts — deprioritize this channel unless new evidence appears.", cluster, c.Failures, c.Attempts),
				Detail:      detail,
				Tags:        tags,
				Basis:       basis,
			})
		}
		if c.Successes >= legislationWorkedMinSuccess {
			detail := fmt.Sprintf(
				"Cluster %s across hosts: %d attempts, %d successes, %d failures (%d stored variants).",
				cluster, c.Attempts, c.Successes, c.Failures, c.Variants)
			if note := db.TrimLegislationLastNote(c.LastNote); note != "" {
				detail += fmt.Sprintf(" Last note: %q.", note)
			}
			detail += " Prefer this channel early on similar surfaces, and confirm with the same baseline-vs-proof discipline as the original successes before claiming a finding."
			out = append(out, db.LegislationProposal{
				Kind:        "kb",
				Title:       fmt.Sprintf("Technique that worked: %s", cluster),
				Description: fmt.Sprintf("%s succeeded %d of %d attempts — reuse this channel early on similar surfaces.", cluster, c.Successes, c.Attempts),
				Detail:      detail,
				Tags:        tags,
				Basis:       basis,
			})
		}
	}
	return out
}

// legislationTagsForCluster derives KB-valid tags from a cluster name
// ("sqli/time-based" → legislation, sqli, time-based). Cluster names come
// from TechniqueCluster slugs, so the parts already match the KB tag shape;
// anything else is dropped rather than failing insert validation later.
func legislationTagsForCluster(cluster string) []string {
	tags := []string{"legislation"}
	for _, part := range strings.Split(cluster, "/") {
		part = strings.TrimSpace(strings.ToLower(part))
		if part == "" || part == "legislation" {
			continue
		}
		valid := true
		for i, r := range part {
			switch {
			case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			case (r == '-' || r == '_') && i > 0:
			default:
				valid = false
			}
		}
		if valid {
			tags = append(tags, part)
		}
	}
	return tags
}

// GenerateLegislationProposals fetches the broad cluster populations and
// inserts any new pending proposals, returning how many were newly
// inserted. SearchHuntMemoryClusters caps one query at 50 rows, so the
// generator unions three views — recency, dead-end order, worked order —
// (up to ~150 clusters) and dedupes by cluster name. Re-running is safe:
// pending-title dedupe in InsertLegislationProposal absorbs repeats.
func GenerateLegislationProposals(ctx context.Context, pg *db.DB) (int, error) {
	if pg == nil {
		return 0, nil
	}
	queries := []db.HuntMemoryQuery{
		{Limit: legislationClusterFetchLimit},
		{Limit: legislationClusterFetchLimit, OnlyDead: true},
		{Limit: legislationClusterFetchLimit, OnlyWorked: true},
	}
	seen := map[string]bool{}
	var clusters []db.HuntMemoryCluster
	for _, q := range queries {
		fetched, err := pg.SearchHuntMemoryClusters(ctx, q)
		if err != nil {
			return 0, err
		}
		for _, c := range fetched {
			if seen[c.Cluster] {
				continue
			}
			seen[c.Cluster] = true
			clusters = append(clusters, c)
		}
	}
	inserted := 0
	for _, p := range proposalsFromClusters(clusters) {
		_, isNew, err := pg.InsertLegislationProposal(ctx, p)
		if err != nil {
			return inserted, err
		}
		if isNew {
			inserted++
		}
	}
	return inserted, nil
}

// Generator cadence: first run shortly after startup (so a fresh process
// drafts from existing memory without waiting a day), then daily. Package
// vars (not Server fields) so tests can shorten them without server.go
// surgery beyond the startup hook.
var (
	legislationGenDelay    = 5 * time.Minute
	legislationGenInterval = 24 * time.Hour
)

// runLegislationGenerator generates proposals once after the startup delay
// and then on the daily cadence until ctx is cancelled. It logs only when
// new proposals were inserted or generation failed: a quiet daily no-op
// should not become log noise.
func (s *Server) runLegislationGenerator(ctx context.Context) {
	delay := time.NewTimer(legislationGenDelay)
	defer delay.Stop()
	select {
	case <-ctx.Done():
		return
	case <-delay.C:
	}
	s.generateLegislationOnce(ctx)
	ticker := time.NewTicker(legislationGenInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.generateLegislationOnce(ctx)
		}
	}
}

func (s *Server) generateLegislationOnce(ctx context.Context) {
	inserted, err := GenerateLegislationProposals(ctx, s.programsDB())
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("[legislation] generate proposals failed: %v", err)
		}
		return
	}
	if inserted > 0 {
		log.Printf("[legislation] generated %d new KB proposal(s) from hunt-memory clusters (pending review)", inserted)
	}
}
