//go:build darwin

package tool

import (
	"syscall"
	"unsafe"
)

// Darwin openat(2)/readlinkat(2) syscall numbers (SDK sys/syscall.h:
// SYS_openat 463, SYS_readlinkat 473; the BSD table is arch-uniform). The
// stdlib syscall package does not export SYS_OPENAT/SYS_READLINKAT on
// darwin, and x/sys/unix is not a dependency of this module, so the traps
// are issued raw — the same approach as files_openat2_linux.go.
const (
	sysOpenatFDWalk     = 463
	sysReadlinkatFDWalk = 473
)

func openatFD(dirfd int, name string, flags int, perm uint32) (int, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	r1, _, errno := syscall.Syscall6(sysOpenatFDWalk,
		uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(flags), uintptr(perm), 0, 0)
	if errno != 0 {
		return -1, errno
	}
	return int(r1), nil
}

func readlinkatFD(dirfd int, name string) (string, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 1024)
	for {
		n, _, errno := syscall.Syscall6(sysReadlinkatFDWalk,
			uintptr(dirfd), uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0, 0)
		if errno != 0 {
			return "", errno
		}
		if int(n) < len(buf) {
			return string(buf[:n]), nil
		}
		// Truncated: grow and retry (the re-walk re-judges any swap).
		if len(buf) >= 1<<20 {
			return "", syscall.ENAMETOOLONG
		}
		buf = make([]byte, len(buf)*2)
	}
}
