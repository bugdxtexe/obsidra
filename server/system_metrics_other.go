//go:build !linux

package server

// Non-Linux hosts have no /proc/stat to sample; the live CPU percentage is
// unavailable there (the page still shows load averages, which gopsutil
// provides on darwin). Production deployments are Linux/Docker.

func readCPUTimes() (cpuTimes, bool) { return cpuTimes{}, false }

func cpuModelName() string { return "" }

func cpuPhysicalCores() int { return 0 }
