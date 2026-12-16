package server

import (
	"context"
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
	cands, err := pg.CriticSweepCandidates(ctx, now.Add(-criticSweepWindow), 20)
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
		verdict, reason := db.CriticVerdictBlocked, "provider_unconfigured: critic provider not wired; failing closed"
		if s.criticChallengeFn != nil {
			framed := db.CriticPromptEvidence(cand.Evidence)
			v, rr, cerr := s.criticChallengeFn(ctx, framed)
			if cerr != nil {
				verdict, reason = db.CriticVerdictBlocked, "provider_error: critic invocation failed; failing closed"
			} else {
				verdict, reason = strings.ToLower(strings.TrimSpace(v)), strings.TrimSpace(rr)
				switch verdict {
				case db.CriticVerdictUpheld, db.CriticVerdictDowngrade, db.CriticVerdictOverturn, db.CriticVerdictBlocked:
				default:
					verdict, reason = db.CriticVerdictBlocked, "malformed critic verdict; failing closed"
				}
			}
		}
		if len(reason) > 2000 {
			reason = string([]rune(reason)[:2000])
		}
		previous := f.Status
		expectedNew := previous
		if mode == db.RSICriticModeOn {
			switch verdict {
			case db.CriticVerdictDowngrade:
				expectedNew = db.FindingNeedsReview
			case db.CriticVerdictOverturn:
				expectedNew = db.FindingFalsePositive
			}
		}
		review, created, rerr := pg.RecordCriticReview(ctx, db.CriticReviewInput{
			FindingID: cand.FindingID, Trigger: cand.Trigger, EvidenceVersion: cand.EvidenceVersion,
			Verdict: verdict, PreviousStatus: previous, NewStatus: expectedNew, Evidence: cand.Evidence,
			Reason: reason, Actor: "critic", Mode: mode,
		})
		if rerr != nil {
			log.Printf("[rsi] critic sweep review #%d (%s) failed: %v", cand.FindingID, cand.Trigger, rerr)
			continue
		}
		if created && mode == db.RSICriticModeOn && (verdict == db.CriticVerdictDowngrade || verdict == db.CriticVerdictOverturn) {
			if _, _, _, aerr := pg.ApplyCriticFindingTransition(ctx, cand.FindingID, verdict, reason, "critic"); aerr != nil {
				log.Printf("[rsi] critic sweep transition #%d failed: %v", cand.FindingID, aerr)
			}
		}
		out = append(out, review)
	}
	return out
}
