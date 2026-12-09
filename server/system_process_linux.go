//go:build linux

package server

import (
	"os"
	"strconv"
	"strings"
)

// processRSSBytes reads VmRSS (current resident set) from /proc/self/status.
func processRSSBytes() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "VmRSS:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				if kb, err := strconv.ParseUint(fields[1], 10, 64); err == nil {
					return kb * 1024
				}
			}
		}
	}
	return 0
}

func processOpenFDs() int64 {
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return 0
	}
	return int64(len(entries))
}

// processUptimeSeconds derives process age from /proc/self/stat starttime
// (clock ticks since boot) + /proc/stat btime (boot epoch).
func processUptimeSeconds(now int64) int64 {
	statB, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return 0
	}
	// comm (field 2) is parenthesized and may contain spaces; fields after
	// the closing paren start at field 3 (state). starttime is field 22.
	s := string(statB)
	closeParen := strings.LastIndex(s, ")")
	if closeParen < 0 {
		return 0
	}
	fields := strings.Fields(s[closeParen+1:])
	// fields[0] is state (field 3); starttime (22) is index 19 here.
	if len(fields) <= 19 {
		return 0
	}
	startTicks, err := strconv.ParseInt(fields[19], 10, 64)
	if err != nil {
		return 0
	}
	procB, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	var btime int64
	for _, line := range strings.Split(string(procB), "\n") {
		if strings.HasPrefix(line, "btime ") {
			if v, err := strconv.ParseInt(strings.TrimSpace(strings.TrimPrefix(line, "btime")), 10, 64); err == nil {
				btime = v
			}
			break
		}
	}
	if btime == 0 {
		return 0
	}
	const ticksPerSec = 100 // USER_HZ on Linux x86/arm64 virtually always 100
	created := btime + startTicks/ticksPerSec
	if up := now - created; up > 0 {
		return up
	}
	return 0
}
