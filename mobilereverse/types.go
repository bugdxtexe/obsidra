// Package mobilereverse implements Obsidra's lightweight host-managed Android
// reverse-engineering jobs: a DEX class index, class-targeted JADX decompile,
// apktool decode, manifest/signature/native-string extraction, and a
// content-addressed sample cache. It is a lite port of Biaz's hosted reverse
// queue (github.com/Seren0721/Biaz, AGPL-3.0); the queue is bounded by lanes,
// memory budget and per-job wall-clock deadlines, and jobs survive the tool call
// that started them (per-job timeouts, not caller cancellation).
package mobilereverse

import (
	"context"
	"time"
)

const (
	profileVersion = "obsidra-mobile-reverse-v1"
	maxInputBytes  = int64(1 << 30)
)

// Config controls one queue rooted at Obsidra's data directory.
type Config struct {
	Root string
	// LookPath resolves external tools; nil uses exec.LookPath.
	LookPath func(string) (string, error)
	// Now is a test seam; nil uses time.Now.
	Now func() time.Time

	HeavyConcurrency int
	LightConcurrency int
	MemoryMiB        int
	HeavyTimeout     time.Duration
	LightTimeout     time.Duration
	PendingLimit     int
	JobsLimit        int
	CacheMaxEntries  int
	CacheMaxBytes    int64
}

// Request is the normalized start/status request. Action is one of
// index|decompile|apktool|manifest|signatures|native_strings.
type Request struct {
	Action  string   `json:"action"`
	TaskID  string   `json:"task_id,omitempty"`
	Path    string   `json:"path,omitempty"`
	Class   string   `json:"class,omitempty"`
	Classes []string `json:"classes,omitempty"`
	Mode    string   `json:"mode,omitempty"`
	Member  string   `json:"member,omitempty"`
	Retry   bool     `json:"retry,omitempty"`
}

// StartRequest adds the task output root chosen by the caller. TaskRoot is an
// absolute directory under Config.Root where this task's job artifacts live.
type StartRequest struct {
	TaskRoot string
	Request
}

// Job is the persisted job record and API response body.
type Job struct {
	Action           string   `json:"action,omitempty"`
	Tool             string   `json:"tool,omitempty"`
	Member           string   `json:"member,omitempty"`
	ID               string   `json:"id"`
	TaskID           string   `json:"task_id,omitempty"`
	SampleSHA256     string   `json:"sample_sha256,omitempty"`
	Class            string   `json:"class,omitempty"`
	RequestedClass   string   `json:"requested_class,omitempty"`
	Classes          []string `json:"classes,omitempty"`
	Mode             string   `json:"mode,omitempty"`
	Retry            bool     `json:"retry,omitempty"`
	Profile          string   `json:"profile,omitempty"`
	Lane             string   `json:"lane,omitempty"`
	MemoryMiB        int      `json:"memory_mib,omitempty"`
	Status           string   `json:"status"`
	CacheHit         bool     `json:"cache_hit,omitempty"`
	CacheScope       string   `json:"cache_scope,omitempty"`
	CreatedAt        string   `json:"created_at,omitempty"`
	StartedAt        string   `json:"started_at,omitempty"`
	EndedAt          string   `json:"ended_at,omitempty"`
	UpdatedAt        string   `json:"updated_at,omitempty"`
	WaitMS           int64    `json:"wait_ms,omitempty"`
	ElapsedMS        int64    `json:"elapsed_ms,omitempty"`
	Progress         int      `json:"progress,omitempty"`
	ProgressTotal    int      `json:"progress_total,omitempty"`
	ErrorKind        string   `json:"error_kind,omitempty"`
	Error            string   `json:"error,omitempty"`
	ExitCode         *int     `json:"exit_code,omitempty"`
	OutputDirectory  string   `json:"output_directory"`
	SourcesDirectory string   `json:"sources_directory,omitempty"`
	SourceFile       string   `json:"source_file,omitempty"`
	ClassesTSV       string   `json:"classes_tsv,omitempty"`
	ResultFile       string   `json:"result_file,omitempty"`
	LogFile          string   `json:"log_file"`
	Recommendation   string   `json:"recommendation,omitempty"`

	taskRoot    string             `json:"-"`
	sampleSize  int64              `json:"-"`
	done        chan struct{}      `json:"-"`
	cancel      context.CancelFunc `json:"-"`
	progressLog string             `json:"-"`
}

// terminal reports whether a job can no longer change state.
func terminal(status string) bool {
	switch status {
	case "completed", "partial", "failed", "cancelled", "interrupted":
		return true
	}
	return false
}

// resourceFor maps an action to its tool profile and lane budget.
func resourceFor(action string) (tool, lane string, memoryMiB int, timeout time.Duration, ok bool) {
	switch action {
	case "index":
		return "dex_index", "light", 64, 2 * time.Minute, true
	case "decompile":
		return "jadx", "heavy", 4096, 10 * time.Minute, true
	case "apktool":
		return "apktool", "heavy", 4096, 10 * time.Minute, true
	case "manifest":
		return "manifest", "light", 64, 2 * time.Minute, true
	case "signatures":
		return "apk_signatures", "light", 512, 2 * time.Minute, true
	case "native_strings":
		return "native_strings", "light", 32, 2 * time.Minute, true
	}
	return "", "", 0, 0, false
}

// ApplyDefaults fills unset Config fields with the Biaz-proven defaults.
func (c *Config) ApplyDefaults() {
	c.Root = absPath(c.Root)
	if c.LookPath == nil {
		c.LookPath = execLookPath
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	if c.HeavyConcurrency <= 0 {
		c.HeavyConcurrency = 2
	}
	if c.LightConcurrency <= 0 {
		c.LightConcurrency = 3
	}
	if c.MemoryMiB <= 0 {
		c.MemoryMiB = 6144
	}
	if c.HeavyTimeout <= 0 {
		c.HeavyTimeout = 10 * time.Minute
	}
	if c.LightTimeout <= 0 {
		c.LightTimeout = 2 * time.Minute
	}
	if c.PendingLimit <= 0 {
		c.PendingLimit = 16
	}
	if c.JobsLimit <= 0 {
		c.JobsLimit = 64
	}
	if c.CacheMaxEntries <= 0 {
		c.CacheMaxEntries = 32
	}
	if c.CacheMaxBytes <= 0 {
		c.CacheMaxBytes = 8 << 30
	}
}

// maxManifestBytes mirrors Biaz's bounded manifest reads.
const maxManifestBytes = 16384
