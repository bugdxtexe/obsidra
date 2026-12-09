//go:build !linux && !darwin

package server

import (
	"os"
	"runtime"
)

func hostInfo(now int64) hostSection {
	h := hostSection{OS: runtime.GOOS, Platform: runtime.GOOS}
	if hn, err := os.Hostname(); err == nil {
		h.Hostname = hn
	}
	return h
}
