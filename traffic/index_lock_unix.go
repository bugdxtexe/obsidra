//go:build unix

package traffic

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// indexLock is a cross-instance flock on <dir>/_index/traffic.lock (TR-8).
// Secondary Traffic instances (jump/pool proxies) share the owner's index
// dir but have separate wmu mutexes; this kernel lock is what serializes
// spill+transaction against blob GC across instances. The lock file is never
// deleted and the kernel drops the lock when the holding process dies.
type indexLock struct {
	f *os.File
}

// acquireIndexLock takes the exclusive index flock for dir, blocking until
// any other instance releases it. A nil dir (bare test Traffic) is a no-op.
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
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, fmt.Errorf("traffic: index lock: %w", err)
	}
	return &indexLock{f: f}, nil
}

func (l *indexLock) unlock() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}
