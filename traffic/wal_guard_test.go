package traffic

import "testing"

func TestWalCheckpointDeferral(t *testing.T) {
	if d, c := walCheckpointDeferral(100, 50); d || c {
		t.Fatalf("free > wal must allow the checkpoint: defer=%v critical=%v", d, c)
	}
	if d, c := walCheckpointDeferral(50, 50); d || c {
		t.Fatalf("free == wal must allow the checkpoint: defer=%v critical=%v", d, c)
	}
	if d, c := walCheckpointDeferral(40, 50); !d || c {
		t.Fatalf("free < wal, small WAL: defer=%v critical=%v, want true/false", d, c)
	}
	if d, c := walCheckpointDeferral(1, walCriticalBytes); !d || !c {
		t.Fatalf("free < wal at critical size: defer=%v critical=%v, want true/true", d, c)
	}
	if d, c := walCheckpointDeferral(1<<40, 0); d || c {
		t.Fatalf("no WAL must never defer: defer=%v critical=%v", d, c)
	}
}
