//go:build linux

package server

import (
	"os"
	"strconv"
	"strings"
)

func hostInfo(now int64) hostSection {
	h := hostSection{OS: "linux"}
	if hn, err := os.Hostname(); err == nil {
		h.Hostname = hn
	}
	// Distro pretty name from /etc/os-release (Debian slim images carry it).
	if b, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				h.Platform = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
				break
			}
		}
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = strings.TrimSpace(string(b))
	}
	if b, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(b))
		if len(fields) > 0 {
			if f, err := strconv.ParseFloat(fields[0], 64); err == nil {
				h.UptimeSecs = uint64(f)
			}
		}
	}
	return h
}
