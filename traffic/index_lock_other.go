//go:build !unix && !windows

package traffic

// indexLock is a no-op on platforms without flock (unix) or LockFileEx
// (windows): TR-8 cross-instance exclusion then relies on the per-instance
// wmu alone (single-instance deployments, the only supported shape there,
// are unaffected).
type indexLock struct{}

func acquireIndexLock(dir string) (*indexLock, error) {
	if dir == "" {
		return nil, nil
	}
	return &indexLock{}, nil
}

func (l *indexLock) unlock() {}
