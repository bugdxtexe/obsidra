//go:build linux

package tool

import (
	"syscall"
	"unsafe"
)

// Linux openat(2)/readlinkat(2) for the shared fd-walk (files_fdwalk_unix.go),
// used by the pre-openat2 (ENOSYS) fallback in files_openat2_linux.go. The
// stdlib syscall package exports SYS_OPENAT/SYS_READLINKAT with each arch's
// numbers (generic table and the MIPS o32/n64 variants alike); issue the
// traps raw — the same approach as files_openat_nr_darwin.go and the BSD
// helper, x/sys/unix remaining not a dependency of this module.
func openatFD(dirfd int, name string, flags int, perm uint32) (int, error) {
	p, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	r1, _, errno := syscall.Syscall6(syscall.SYS_OPENAT,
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
		n, _, errno := syscall.Syscall6(syscall.SYS_READLINKAT,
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
