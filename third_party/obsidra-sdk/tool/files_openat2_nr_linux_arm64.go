//go:build linux && arm64

package tool

// __NR_openat2 on arm64 (asm-generic table). The stdlib syscall package
// does not define SYS_OPENAT2 on this arch, and x/sys/unix is not a
// module dependency.
const sysOpenat2 = 437
