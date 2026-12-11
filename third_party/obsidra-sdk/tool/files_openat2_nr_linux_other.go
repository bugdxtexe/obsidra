//go:build linux && !amd64 && !arm64 && !mips && !mipsle && !mips64 && !mips64le

package tool

// __NR_openat2 on the remaining linux arches with the unified syscall
// table (386, arm, riscv64, ppc64le, s390x, loong64): 437. MIPS uses a
// different numbering and is deliberately excluded — this package fails
// to build there rather than invoking the wrong syscall.
const sysOpenat2 = 437
