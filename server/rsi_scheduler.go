package server

import (
	"context"
	"log"
	"time"

	"obsidra/db"
)

// runRSIScheduler is the in-process operating-cadence loop (US7): every tick it
// runs due schedules idempotently (one snapshot per schedule/window key even
// across restarts/retries), suppressed while automation is paused or the pause
// state is unreadable (fail closed). Manual snapshots/rollbacks remain available.
func (s *Server) runRSIScheduler(ctx context.Context) {
	if s == nil || ctx == nil {
		return
	}
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			s.runRSISchedulerTick(ctx, now.UTC())
		}
	}
}

// runRSISchedulerTick performs one bounded due-schedule pass.
func (s *Server) runRSISchedulerTick(ctx context.Context, now time.Time) []db.ScheduleRunResult {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	pg := s.m.pg
	if err := ctx.Err(); err != nil {
		return nil
	}
	results, err := pg.RunDueSchedules(ctx, now, "scheduler")
	if err != nil {
		log.Printf("[rsi] scheduler tick failed: %v", err)
		return nil
	}
	for _, res := range results {
		if res.Error != "" {
			log.Printf("[rsi] schedule %d (%s) failed: %s", res.ScheduleID, res.WindowKey, res.Error)
		}
	}
	// T116: evaluate alert rules against durable sources on the same bounded tick.
	// Evaluation failures are logged; alert incidents already recorded in the
	// audit ledger remain available on the next tick.
	if fired, aerr := pg.EvaluateAlertRules(ctx, now, "scheduler"); aerr != nil {
		log.Printf("[rsi] alert evaluation failed: %v", aerr)
	} else if len(fired) > 0 {
		log.Printf("[rsi] alert evaluation fired %d event(s)", len(fired))
	}
	return results
}

var _ = db.ErrScheduleInvalid
