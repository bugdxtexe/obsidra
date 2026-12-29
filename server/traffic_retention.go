package server

import (
	"context"
	"log"
	"time"
)

// Traffic-store retention. The capture index grows with every recorded
// exchange (the 2026-12-27 incident had a 44 GB index + 48 GB WAL), so the
// operator can opt in to age-based pruning with the traffic_retention_days
// setting. Default 0 = disabled: nothing is deleted until the setting is set
// above zero. Pruning is batched (500 exchanges per transaction) so a large
// backlog never holds the writer lock or one huge WAL commit.
const (
	trafficRetentionGCInterval  = time.Hour
	trafficRetentionBatch       = 500
	trafficRetentionMaxBatches  = 50
	settingTrafficRetentionDays = "traffic_retention_days"
	defaultTrafficRetentionDays = 0 // disabled until the operator opts in
	maxTrafficRetentionDays     = 3650
)

func (s *Server) trafficRetentionDays() int {
	return s.intSetting(settingTrafficRetentionDays, defaultTrafficRetentionDays, 0, maxTrafficRetentionDays)
}

// trafficRetentionCutoff returns the unix-seconds cutoff before which exchanges
// are older than days. Pure function.
func trafficRetentionCutoff(now time.Time, days int) int64 {
	return now.Add(-time.Duration(days) * 24 * time.Hour).Unix()
}

// pruneTrafficOlderThan deletes up to trafficRetentionMaxBatches*trafficRetentionBatch
// exchanges older than days in bounded transactions. Returns the number deleted.
func (s *Server) pruneTrafficOlderThan(ctx context.Context, days int) (int64, error) {
	if s == nil || s.m == nil || days <= 0 {
		return 0, nil
	}
	tr := s.m.Traffic()
	if tr == nil {
		return 0, nil
	}
	cutoff := trafficRetentionCutoff(time.Now(), days)
	var total int64
	for i := 0; i < trafficRetentionMaxBatches; i++ {
		n, err := tr.PruneOlderThan(ctx, cutoff, trafficRetentionBatch)
		if err != nil {
			return total, err
		}
		total += n
		if n < trafficRetentionBatch {
			break
		}
	}
	return total, nil
}

// runTrafficRetentionGC prunes traffic older than traffic_retention_days once
// at startup (when enabled) and then hourly until the process context ends.
func (s *Server) runTrafficRetentionGC(ctx context.Context) {
	run := func() {
		days := s.trafficRetentionDays()
		if days <= 0 {
			return
		}
		n, err := s.pruneTrafficOlderThan(ctx, days)
		if err != nil && ctx.Err() == nil {
			log.Printf("[traffic-retention] prune failed: %v", err)
			return
		}
		if n > 0 {
			log.Printf("[traffic-retention] pruned %d exchange(s) older than %d day(s)", n, days)
		}
	}
	run()
	ticker := time.NewTicker(trafficRetentionGCInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}
