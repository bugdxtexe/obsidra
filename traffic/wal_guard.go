package traffic

// WAL checkpoint space guard.
//
// Root cause of the 2026-12-27 outage: the loop used to defer a checkpoint
// whenever free disk < WAL size ("copying frames into index.sqlite can need up
// to the WAL size"). That is a deadlock: the WAL can only shrink/reuse its
// frames through a checkpoint, so once the WAL outgrew free space (36 GB WAL
// vs 5 GB free at 01:00, 40 GB vs 272 MiB at 02:12) no checkpoint ever ran
// again and the WAL grew until the disk hit 0 and Postgres died.
//
// Measured on the real index (PASSIVE checkpoint, 40k exchanges): the WAL was
// 1.65 GB and index.sqlite grew 9.2 MB (0.6% of the WAL); a second round of
// 800 MB of frames grew it 4.7 MB (0.6%). A PASSIVE checkpoint writes frames
// back into existing pages — it does not need a WAL-sized free-space margin.
//
// So the guard is now a small safety floor only: defer while free space is
// below walMinFreeForCheckpoint, whatever the WAL size. Once the floor is met
// the checkpoint runs and the WAL frames become reusable (and the loop then
// TRUNCATEs a large WAL to give the space back).
const (
	// walCriticalBytes is the WAL size at which a deferred checkpoint is
	// logged as critical.
	walCriticalBytes = 8 << 30 // 8 GiB
	// walMinFreeForCheckpoint is the free-space floor below which the loop
	// refuses to checkpoint at all: it leaves a small margin for the DB growth
	// the checkpoint itself writes (measured ~0.6% of the WAL) and for SQLite
	// temp files.
	walMinFreeForCheckpoint = 256 << 20 // 256 MiB
	// walTruncateThresholdBytes: after a successful PASSIVE checkpoint the WAL
	// file stays at its high-water mark (frames are reused from the start).
	// Once it is at least this large, attempt wal_checkpoint(TRUNCATE) with a
	// bounded deadline so the space is returned to the filesystem.
	walTruncateThresholdBytes = 1 << 30 // 1 GiB
)

// walCheckpointDeferral is the checkpoint loop's space guard as a pure
// function: defer only while free space is below walMinFreeForCheckpoint;
// critical reports whether the deferred WAL is at or above walCriticalBytes.
func walCheckpointDeferral(free, wal int64) (deferCheckpoint, critical bool) {
	if wal <= 0 {
		return false, false
	}
	if free < walMinFreeForCheckpoint {
		return true, wal >= walCriticalBytes
	}
	return false, false
}
