//go:build darwin

package server

import (
	"os"
	"runtime"
)

// Darwin host uptime needs kern.boottime, which x/sys does not expose
// portably in this version; report 0 (unavailable) rather than parse the
// kernel timeval layout by hand. Production deployments are Linux/Docker.
func hostInfo(now int64) hostSection {
	h := hostSection{OS: runtime.GOOS, Platform: "macOS"}
	if hn, err := os.Hostname(); err == nil {
		h.Hostname = hn
	}
	return h
}
