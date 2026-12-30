package traffic

import "testing"

func TestWalCheckpointDeferral(t *testing.T) {
	const gi = int64(1) << 30
	// The deadlock case: WAL far larger than free space must still checkpoint
	// (the old free<wal rule deferred it forever).
	if d, c := walCheckpointDeferral(4*gi, 40*gi); d || c {
		t.Fatalf("free 4 GiB, WAL 40 GiB must allow the checkpoint: defer=%v critical=%v", d, c)
	}
	if d, c := walCheckpointDeferral(walMinFreeForCheckpoint, 40*gi); d || c {
		t.Fatalf("free == floor must allow the checkpoint: defer=%v critical=%v", d, c)
	}
	// Below the floor: defer; critical only for a >= 8 GiB WAL.
	if d, c := walCheckpointDeferral(walMinFreeForCheckpoint-1, 40*gi); !d || !c {
		t.Fatalf("below floor with large WAL: defer=%v critical=%v, want true/true", d, c)
	}
	if d, c := walCheckpointDeferral(100<<20, 1*gi); !d || c {
		t.Fatalf("below floor with small WAL: defer=%v critical=%v, want true/false", d, c)
	}
	// No WAL: never defer.
	if d, c := walCheckpointDeferral(1<<40, 0); d || c {
		t.Fatalf("no WAL must never defer: defer=%v critical=%v", d, c)
	}
	if walMinFreeForCheckpoint >= walCriticalBytes {
		t.Fatalf("floor %d must be far below the critical WAL size %d", walMinFreeForCheckpoint, walCriticalBytes)
	}
}
