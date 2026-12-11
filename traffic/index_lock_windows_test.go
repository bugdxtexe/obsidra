//go:build windows

package traffic

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TR-8 (windows): acquireIndexLock must take a real exclusive lock on
// _index/traffic.lock (LockFileEx), mirroring the unix flock contract: a
// second acquire on a separate handle blocks until the first lock unlocks.
// Runs only on Windows; on other hosts GOOS=windows vet/build at least
// proves it compiles against the windows implementation.
func TestWindowsIndexLockBlocksSecondAcquire(t *testing.T) {
	dir := t.TempDir()
	lock, err := acquireIndexLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if lock == nil || lock.f == nil {
		t.Fatal("windows index lock returned no file handle (no-op stub?)")
	}
	if _, err := os.Stat(filepath.Join(dir, "_index", "traffic.lock")); err != nil {
		t.Fatalf("lock file missing: %v", err)
	}
	done := make(chan *indexLock, 1)
	go func() {
		l2, err := acquireIndexLock(dir)
		if err != nil {
			t.Error(err)
		}
		done <- l2
	}()
	select {
	case <-done:
		t.Fatal("second acquire proceeded while first held the windows index lock")
	case <-time.After(300 * time.Millisecond):
	}
	lock.unlock()
	select {
	case l2 := <-done:
		if l2 != nil {
			l2.unlock()
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second acquire did not proceed after unlock")
	}
}
