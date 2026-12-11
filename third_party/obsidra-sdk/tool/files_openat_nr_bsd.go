//go:build freebsd || netbsd || openbsd || dragonfly

package tool

import (
	"syscall"
	"unsafe"
)

// The BSD syscall packages export SYS_OPENAT/SYS_READLINKAT with each
// arch's numbers; issue the traps raw (x/sys/unix is not a dependency).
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
		if len(buf) >= 1<<20 {
			return "", syscall.ENAMETOOLONG
		}
		buf = make([]byte, len(buf)*2)
	}
}
