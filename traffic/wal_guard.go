package traffic

// walCriticalBytes is the WAL size at which a deferred checkpoint is logged as
// critical: at this point the WAL is already larger than most free-space
// margins, and every deferred tick lets it grow until the disk hits ENOSPC
// (the 2026-12-27 outage: 40 GB WAL, 0 bytes free, Postgres died).
const walCriticalBytes = 8 << 30 // 8 GiB

// walCheckpointDeferral is the checkpoint loop's space guard as a pure
// function: a checkpoint is deferred while free space is smaller than the WAL
// (copying frames into index.sqlite can need up to the WAL size), and the
// deferral is "critical" once the WAL is at or above walCriticalBytes.
func walCheckpointDeferral(free, wal int64) (deferCheckpoint, critical bool) {
	if wal <= 0 {
		return false, false
	}
	if free < wal {
		return true, wal >= walCriticalBytes
	}
	return false, false
}
