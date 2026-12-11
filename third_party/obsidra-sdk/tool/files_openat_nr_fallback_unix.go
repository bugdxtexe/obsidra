//go:build unix && !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly

package tool

// unix platforms with neither a raw-trap openat helper nor exported
// SYS_OPENAT/SYS_READLINKAT constants (solaris/illumos/aix/hurd/ios …):
// the fd-walk reports unsupported and openFileRooted degrades to the plain
// path-based open, keeping its documented parent-swap residual there.
func openatFD(_ int, _ string, _ int, _ uint32) (int, error) {
	return -1, errFDWalkUnsupported
}

func readlinkatFD(_ int, _ string) (string, error) {
	return "", errFDWalkUnsupported
}
