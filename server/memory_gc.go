package server

import (
	"context"
	"log"
	"time"
)

// Evidence-gated memory hygiene runs on a short cadence independent of target
// traffic: hints carry a deterministic TTL (transient strategy notes), and
// working controls die when their last-confirmed TTL elapses. Contradiction
// deaths are recorded earlier by expireContradictedTargetLearnings as new
// exchanges land. Both sweeps are idempotent and log only when rows change.
const memoryGCInterval = 2 * time.Minute

func (s *Server) runMemoryGC(ctx context.Context) {
	ticker := time.NewTicker(memoryGCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.m == nil || s.m.pg == nil {
				continue
			}
			if n, err := s.m.pg.ExpireStaleHintsAll(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[memory] stale hint GC failed: %v", err)
			} else if n > 0 {
				log.Printf("[memory] retired %d stale hint(s) past TTL", n)
			}
			if n, err := s.m.pg.ExpireStaleWorkingControls(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[memory] stale working-control GC failed: %v", err)
			} else if n > 0 {
				log.Printf("[memory] expired %d working control(s) past last-confirmed TTL", n)
			}
		}
	}
}
