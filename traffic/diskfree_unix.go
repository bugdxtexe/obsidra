//go:build unix

package traffic

import "syscall"

// diskFreeGB returns free space on dir's filesystem in GiB, or -1 when it
// cannot be determined (health logging only).
func diskFreeGB(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bavail) * int64(st.Bsize) / (1 << 30)
}
