package server

import (
	"log"
	"net/http"
	"os"
	"runtime"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v3/disk"
	"github.com/shirou/gopsutil/v3/load"
	"github.com/shirou/gopsutil/v3/mem"
)

// System metrics for the Admin "System Monitor" page. Every section is
// collected independently: a failing probe (e.g. load averages on an exotic
// platform) degrades that section to zeroes instead of failing the endpoint.
//
// Deliberately NOT using gopsutil's cpu package: on darwin/arm64 it pulls in
// go-m1cpu, whose cgo init segfaults on Apple Silicon (crashes the whole
// process before main on a native macOS build). CPU times come from our own
// /proc/stat reader on Linux instead (the deployed platform); elsewhere the
// live percentage is unavailable and the page leans on load averages.
type systemMetrics struct {
	SampledAt       int64          `json:"sampled_at"`
	CPUPercent      float64        `json:"cpu_percent"`
	CPUTotalLogical int            `json:"cpu_logical_cores"`
	CPU             cpuSection     `json:"cpu"`
	Memory          memorySection  `json:"memory"`
	Disk            diskSection    `json:"disk"`
	Disks           []diskSection  `json:"disks,omitempty"`
	Process         processSection `json:"process"`
	Go              goSection      `json:"go"`
	Host            hostSection    `json:"host"`
	App             appSection     `json:"app"`
}

type cpuSection struct {
	Model    string  `json:"model,omitempty"`
	Logical  int     `json:"logical_cores"`
	Physical int     `json:"physical_cores,omitempty"`
	Load1    float64 `json:"load1"`
	Load5    float64 `json:"load5"`
	Load15   float64 `json:"load15"`
}

type memorySection struct {
	TotalBytes     uint64  `json:"total_bytes"`
	UsedBytes      uint64  `json:"used_bytes"`
	FreeBytes      uint64  `json:"free_bytes"`
	AvailableBytes uint64  `json:"available_bytes"`
	UsedPercent    float64 `json:"used_percent"`
	SwapTotal      uint64  `json:"swap_total_bytes"`
	SwapUsed       uint64  `json:"swap_used_bytes"`
}

type diskSection struct {
	Path        string  `json:"path"`
	TotalBytes  uint64  `json:"total_bytes"`
	UsedBytes   uint64  `json:"used_bytes"`
	FreeBytes   uint64  `json:"free_bytes"`
	UsedPercent float64 `json:"used_percent"`
}

type processSection struct {
	PID           int32  `json:"pid"`
	RSSBytes      uint64 `json:"rss_bytes"`
	OpenFDs       int64  `json:"open_fds"` // 0 = unavailable on this platform
	UptimeSeconds int64  `json:"uptime_seconds"`
}

type goSection struct {
	Version        string `json:"version"`
	Goroutines     int    `json:"goroutines"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	HeapObjects    uint64 `json:"heap_objects"`
	NextGCBytes    uint64 `json:"next_gc_bytes"`
	NumGC          uint32 `json:"num_gc"`
	PauseTotalMs   uint64 `json:"pause_total_ms"`
}

type hostSection struct {
	Hostname   string `json:"hostname,omitempty"`
	OS         string `json:"os,omitempty"`
	Platform   string `json:"platform,omitempty"`
	Kernel     string `json:"kernel,omitempty"`
	UptimeSecs uint64 `json:"uptime_seconds"`
}

type appSection struct {
	Version      string `json:"version"`
	DBSizeBytes  int64  `json:"db_size_bytes"`
	TaskCount    int64  `json:"task_count"`
	FindingCount int64  `json:"finding_count"`
}

// cpuTimes mirrors the /proc/stat "cpu" line fields (centisecond ticks).
type cpuTimes struct {
	User, Nice, System, Idle, Iowait, Irq, Softirq, Steal, Guest, GuestNice float64
}

func (t cpuTimes) total() float64 {
	return t.User + t.Nice + t.System + t.Idle + t.Iowait + t.Irq + t.Softirq + t.Steal + t.Guest + t.GuestNice
}

// cpuPercentBetween returns busy percentage between two cumulative samples.
// Idle is the only non-busy field (iowait counts as busy work). A
// non-advancing or backwards-moving counter pair yields 0, never NaN.
func cpuPercentBetween(prev, cur cpuTimes) float64 {
	dTotal := cur.total() - prev.total()
	if dTotal <= 0 {
		return 0
	}
	pct := 100 * (dTotal - (cur.Idle - prev.Idle)) / dTotal
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

// cpuSampler turns cumulative times into a utilization percentage averaged
// over the window since the previous sample. The monitor page polls every
// couple of seconds, which makes each reading a short-window average; rapid
// repeat calls return the last computed value instead of a noisy micro-window.
type cpuSampler struct {
	mu          sync.Mutex
	last        cpuTimes
	lastAt      time.Time
	lastPercent float64
	primed      bool
}

var sysCPUSampler cpuSampler

const cpuSampleMinWindow = 250 * time.Millisecond

func (s *cpuSampler) sample() float64 {
	cur, ok := readCPUTimes()
	if !ok {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if !s.primed {
		s.last, s.lastAt, s.primed = cur, now, true
		return 0
	}
	if now.Sub(s.lastAt) < cpuSampleMinWindow {
		return s.lastPercent
	}
	s.lastPercent = cpuPercentBetween(s.last, cur)
	s.last, s.lastAt = cur, now
	return s.lastPercent
}

func (s *Server) systemMetrics(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.collectSystemMetrics())
}

func (s *Server) collectSystemMetrics() systemMetrics {
	m := systemMetrics{SampledAt: time.Now().Unix()}
	m.CPUPercent = sysCPUSampler.sample()

	m.CPU.Model = cpuModelName()
	m.CPU.Logical = runtime.NumCPU()
	m.CPU.Physical = cpuPhysicalCores()
	m.CPUTotalLogical = m.CPU.Logical
	if avg, err := load.Avg(); err == nil {
		m.CPU.Load1, m.CPU.Load5, m.CPU.Load15 = avg.Load1, avg.Load5, avg.Load15
	}

	if vm, err := mem.VirtualMemory(); err == nil && vm != nil {
		m.Memory = memorySection{
			TotalBytes:     vm.Total,
			UsedBytes:      vm.Used,
			FreeBytes:      vm.Free,
			AvailableBytes: vm.Available,
			UsedPercent:    vm.UsedPercent,
			SwapTotal:      vm.SwapTotal,
			SwapUsed:       vm.SwapTotal - vm.SwapFree,
		}
	}

	// Primary disk = the filesystem holding the data dir (falls back to "/").
	primaryPath := "/"
	if s.m != nil && s.m.dir != "" {
		primaryPath = s.m.dir
	}
	if u, err := disk.Usage(primaryPath); err == nil && u != nil {
		m.Disk = diskSection{Path: u.Path, TotalBytes: u.Total, UsedBytes: u.Used, FreeBytes: u.Free, UsedPercent: u.UsedPercent}
		m.Disks = append(m.Disks, m.Disk)
	}
	if primaryPath != "/" {
		if u, err := disk.Usage("/"); err == nil && u != nil {
			m.Disks = append(m.Disks, diskSection{Path: u.Path, TotalBytes: u.Total, UsedBytes: u.Used, FreeBytes: u.Free, UsedPercent: u.UsedPercent})
		}
	}

	m.Process.PID = int32(os.Getpid())
	m.Process.RSSBytes = processRSSBytes()
	m.Process.OpenFDs = processOpenFDs()
	m.Process.UptimeSeconds = processUptimeSeconds(m.SampledAt)

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	m.Go = goSection{
		Version:        runtime.Version(),
		Goroutines:     runtime.NumGoroutine(),
		HeapAllocBytes: ms.Alloc,
		HeapSysBytes:   ms.Sys,
		HeapObjects:    ms.HeapObjects,
		NextGCBytes:    ms.NextGC,
		NumGC:          ms.NumGC,
		PauseTotalMs:   ms.PauseTotalNs / uint64(time.Millisecond),
	}

	m.Host = hostInfo(m.SampledAt)

	m.App.Version = BuildVersion
	if s.m != nil && s.m.pg != nil {
		// XC-12: cosmetic display metrics only — a failed scan deliberately
		// degrades the field to zero instead of failing the endpoint (the
		// module doc above), but the failure is logged, not swallowed.
		if err := s.m.pg.QueryRow(`SELECT pg_database_size(current_database())`).Scan(&m.App.DBSizeBytes); err != nil {
			log.Printf("[system-metrics] db size: %v", err)
		}
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM tasks`).Scan(&m.App.TaskCount); err != nil {
			log.Printf("[system-metrics] task count: %v", err)
		}
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM findings`).Scan(&m.App.FindingCount); err != nil {
			log.Printf("[system-metrics] finding count: %v", err)
		}
	}
	return m
}
