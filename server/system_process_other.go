//go:build !linux

package server

import "os"

// Non-Linux: no /proc/self to read. RSS/uptime report unavailable (0); the
// open-FD count comes from /dev/fd directory listing where present (darwin).
// Production deployments are Linux/Docker.

func processRSSBytes() uint64 { return 0 }

func processUptimeSeconds(now int64) int64 { return 0 }

func processOpenFDs() int64 {
	entries, err := os.ReadDir("/dev/fd")
	if err != nil {
		return 0
	}
	return int64(len(entries))
}
