//go:build windows

package traffic

import (
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// indexLock is a cross-instance exclusive lock on <dir>/_index/traffic.lock
// (TR-8), the Windows counterpart of the unix flock in index_lock_unix.go:
// secondary Traffic instances (jump/pool proxies) share the owner's index
// dir but have separate wmu mutexes, so this kernel lock serializes
// spill+transaction against blob GC across instances. The lock file is never
// deleted and the kernel drops the lock when the holding process dies.
// LockFileEx locks are associated with the file handle, as flock locks are
// with the open file description on unix.
type indexLock struct {
	f *os.File
}

// acquireIndexLock takes the exclusive index lock for dir, blocking until any
// other instance releases it. A nil dir (bare test Traffic) is a no-op.
func acquireIndexLock(dir string) (*indexLock, error) {
	if dir == "" {
		return nil, nil
	}
	lockDir := filepath.Join(dir, "_index")
	if err := os.MkdirAll(lockDir, 0o700); err != nil {
		return nil, fmt.Errorf("traffic: index lock dir: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(lockDir, "traffic.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("traffic: index lock file: %w", err)
	}
	// Exclusive, blocking (LOCKFILE_FAIL_IMMEDIATELY unset), whole file:
	// mirrors syscall.Flock(LOCK_EX) on unix.
	var ov windows.Overlapped
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 0xFFFFFFFF, 0xFFFFFFFF, &ov); err != nil {
		f.Close()
		return nil, fmt.Errorf("traffic: index lock: %w", err)
	}
	return &indexLock{f: f}, nil
}

func (l *indexLock) unlock() {
	if l == nil || l.f == nil {
		return
	}
	var ov windows.Overlapped
	_ = windows.UnlockFileEx(windows.Handle(l.f.Fd()), 0, 0xFFFFFFFF, 0xFFFFFFFF, &ov)
	_ = l.f.Close()
	l.f = nil
}
