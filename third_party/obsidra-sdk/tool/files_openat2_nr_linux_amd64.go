//go:build linux && amd64

package tool

// __NR_openat2 on amd64. The stdlib syscall package does not define
// SYS_OPENAT2 on this arch, and x/sys/unix is not a module dependency.
const sysOpenat2 = 437
