package server

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"obsidra/db"
)

// runRSICriticSweeper is the periodic automatic critic loop (T099/T103): every
// tick it selects durable critic triggers (retest downgrade, post-accept
// evidence invalidation), invokes the configured critic provider, records
// idempotent reviews and — in on mode — applies bounded transitions. It honors
// the critic mode (off skips, shadow records only) and automation pause (suppressed
// or fail-closed when unreadable), runs in its own goroutine and never blocks
// planner/worker execution. Without a wired provider no review is fabricated:
// automatic triggers record a fail-closed blocked review once per evidence
// version (no finding mutation).
func (s *Server) runRSICriticSweeper(ctx context.Context) {
	if s == nil || ctx == nil {
		return
	}
	tick := time.NewTicker(2 * time.Minute)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.runRSICriticSweeperTick(ctx, now.UTC())
		}
	}
}

// criticSweepWindow bounds how far back durable trigger evidence is considered.
const criticSweepWindow = 24 * time.Hour

// criticBlockedRetryBackoff bounds how often a failing configured provider may
// append blocked sweep rows for the same trigger key. A no-provider
// (provider_unconfigured) blocked state is recorded once per evidence version
// instead, because the candidate remains retryable and a later configured
// provider must be able to review it immediately.
const criticBlockedRetryBackoff = time.Hour

// runRSICriticSweeperTick performs one bounded critic sweep pass and returns
// the reviews created.
func (s *Server) runRSICriticSweeperTick(ctx context.Context, now time.Time) []db.CriticReview {
	if s == nil || s.m == nil || s.m.pg == nil || ctx.Err() != nil {
		return nil
	}
	pg := s.m.pg
	mode := s.rsiCriticMode(ctx).Mode
	if mode == db.RSICriticModeOff {
		return nil
	}
	paused, perr := pg.RSIAutomationPaused(ctx)
	if perr != nil || paused {
		return nil
	}
	cands, err := pg.CriticSweepCandidates(ctx, now.Add(-criticSweepWindow), 20, mode)
	if err != nil {
		log.Printf("[rsi] critic sweep candidates failed: %v", err)
		return nil
	}
	var out []db.CriticReview
	for _, cand := range cands {
		if err := ctx.Err(); err != nil {
			break
		}
		f, ferr := pg.GetFinding(cand.FindingID)
		if ferr != nil || f == nil {
			continue
		}
		framed := db.CriticPromptEvidence(cand.Evidence)
		verdict, reason, configured := s.criticChallenge(ctx, cand.TaskID, framed)
		if !configured {
			// Automatic triggers have no operator to interpret ambiguity: without
			// a provider, fail closed and leave the evidence version retryable.
			verdict, reason = db.CriticVerdictBlocked, "provider_unconfigured: critic provider not wired; failing closed"
		}
		// EVAL-08: bounded blocked retries. On-mode blocked rows stay retryable
		// (they are not settled reviews), but each tick must not append another
		// audit row: without a provider only one blocked row per evidence version
		// is recorded; a configured-but-failing provider is retried at most once
		// per backoff window for the key. A provider_unconfigured row does not
		// delay a review once a provider becomes available.
		if verdict == db.CriticVerdictBlocked {
			blockedAt, blockedReason, hasBlocked, berr := pg.LatestCriticBlockedAt(ctx, cand.FindingID, cand.Trigger, cand.EvidenceVersion, mode)
			if berr != nil {
				log.Printf("[rsi] critic sweep blocked-state lookup #%d (%s) failed: %v", cand.FindingID, cand.Trigger, berr)
				continue
			}
			if hasBlocked {
				if !configured {
					continue
				}
				if !strings.HasPrefix(blockedReason, "provider_unconfigured") && now.Sub(blockedAt) < criticBlockedRetryBackoff {
					continue
				}
			}
		}
		previous := f.Status
		expectedNew := previous
		if mode == db.RSICriticModeOn {
			// Keep the recorded prediction in step with the transition that
			// ApplyCriticFindingTransition actually applies (downgrade keeps a
			// fixed/false_positive finding in its current status).
			expectedNew = db.CriticTransitionNewStatus(previous, verdict)
		}
		// EV-11: the review insert and the bounded on-mode transition commit (or
		// roll back) together. A transition failure must not leave a settled
		// non-blocked review that would suppress the retry.
		review, _, _, _, rerr := pg.RecordCriticReviewAndApplyIfCurrent(ctx, db.CriticReviewInput{
			FindingID: cand.FindingID, Trigger: cand.Trigger, EvidenceVersion: cand.EvidenceVersion,
			Verdict: verdict, PreviousStatus: previous, NewStatus: expectedNew, Evidence: cand.Evidence,
			Reason: reason, Actor: "critic", Mode: mode,
		}, cand.EvidenceVersion, previous, f.Severity)
		if rerr != nil {
			if errors.Is(rerr, db.ErrCriticStaleReview) {
				log.Printf("[rsi] critic sweep review #%d (%s) stale: %v", cand.FindingID, cand.Trigger, rerr)
			} else {
				log.Printf("[rsi] critic sweep review #%d (%s) failed: %v", cand.FindingID, cand.Trigger, rerr)
			}
			continue
		}
		out = append(out, review)
	}
	return out
}
