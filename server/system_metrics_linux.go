//go:build linux

package server

import (
	"os"
	"strconv"
	"strings"
)

// readCPUTimes parses the aggregate "cpu" line of /proc/stat.
func readCPUTimes() (cpuTimes, bool) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return cpuTimes{}, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		// fields[0] == "cpu"; the rest are ticks in kernel order.
		vals := make([]float64, 0, 10)
		for _, f := range fields[1:] {
			v, err := strconv.ParseFloat(f, 64)
			if err != nil {
				return cpuTimes{}, false
			}
			vals = append(vals, v)
		}
		for len(vals) < 10 {
			vals = append(vals, 0)
		}
		return cpuTimes{
			User: vals[0], Nice: vals[1], System: vals[2], Idle: vals[3], Iowait: vals[4],
			Irq: vals[5], Softirq: vals[6], Steal: vals[7], Guest: vals[8], GuestNice: vals[9],
		}, true
	}
	return cpuTimes{}, false
}

func cpuModelName() string {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "model name") {
			if i := strings.Index(line, ":"); i >= 0 {
				return strings.TrimSpace(line[i+1:])
			}
		}
	}
	return ""
}

func cpuPhysicalCores() int {
	b, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "cpu cores") {
			if i := strings.Index(line, ":"); i >= 0 {
				if n, err := strconv.Atoi(strings.TrimSpace(line[i+1:])); err == nil {
					return n
				}
			}
		}
	}
	return 0
}
