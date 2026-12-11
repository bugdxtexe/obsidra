//go:build windows

package traffic

import "golang.org/x/sys/windows"

// diskFreeGB returns free space on dir's filesystem in GiB, or -1 when it
// cannot be determined (health logging only).
func diskFreeGB(dir string) int64 {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return -1
	}
	var avail, total, free uint64
	if err := windows.GetDiskFreeSpaceEx(p, &avail, &total, &free); err != nil {
		return -1
	}
	return int64(avail) / (1 << 30)
}
