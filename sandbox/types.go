package sandbox

import (
	"errors"
	"fmt"
	"os"
	"strings"
)

// Pinned environment variables, defaults, limits, and labels, ported from
// ARTEX's CONTRACT.md. Deliberate deviation for rollout safety: the sandbox
// mode gate is OBSIDRA_SANDBOX=off|docker with default OFF, where ARTEX
// defaults to required. Docker mode is opt-in only: its worker containers
// run as a fixed WorkerUID that cannot traverse the per-task 0700 dirs owned
// by the host agent sandbox (UID 20000+taskID) unless that ownership is
// reconciled, so it must not be the default.
const (
	ModeDocker = "docker"
	ModeOff    = "off"

	EnvSandboxMode   = "OBSIDRA_SANDBOX"
	EnvRunnerURL     = "OBSIDRA_RUNNER_URL"
	EnvRunnerToken   = "OBSIDRA_RUNNER_TOKEN"
	EnvWorkerImage   = "OBSIDRA_WORKER_IMAGE"
	EnvProxyImage    = "OBSIDRA_EGRESS_PROXY_IMAGE"
	EnvWorkspaceRoot = "OBSIDRA_WORKSPACE_ROOT"
	EnvAuditRoot     = "OBSIDRA_AUDIT_ROOT"
	EnvKeysRoot      = "OBSIDRA_KEYS_ROOT"
	EnvTaskNetPrefix = "OBSIDRA_TASK_NET_PREFIX"
	EnvEgressNet     = "OBSIDRA_EGRESS_NET"
	EnvRunnerBackend = "OBSIDRA_RUNNER_BACKEND"

	BackendDocker = "docker"
	// BackendKubernetes is named only so OBSIDRA_RUNNER_BACKEND=kubernetes
	// fails with a clear "not ported" error; the K8s backend is not ported.
	BackendKubernetes = "kubernetes"

	DefaultRunnerURL     = "http://obsidra-runner:8789"
	DefaultRunnerAddr    = ":8789"
	DefaultWorkerImage   = "obsidra-worker:local"
	DefaultProxyImage    = "obsidra-egress-proxy:local"
	DefaultWorkspaceRoot = "/app/data/tasks"
	DefaultAuditRoot     = "/app/data/egress-audit"
	DefaultKeysRoot      = "/app/keys"
	DefaultTaskNetPrefix = "obsidra-task-"
	DefaultEgressNet     = "egress-net"

	DefaultProxyPort = 3128
	DefaultSocksPort = 1080

	// Traffic capture through the egress proxy (docs/SANDBOX.md). The runner
	// chains a task's egress proxy to the recording proxy at
	// EnvCaptureUpstream (host:port on the capture network) while capture is
	// on. The capture network (EnvCaptureNet) is internal and holds only the
	// panel and the chained task proxies: the panel is not on the egress
	// network, where every task proxy and any container an operator attaches
	// could reach its ports.
	EnvCaptureUpstream = "OBSIDRA_CAPTURE_UPSTREAM"
	EnvCaptureNet      = "OBSIDRA_CAPTURE_NET"
	DefaultCaptureNet  = "capture-net"
	// EnvCaptureToken carries the recording proxy's capture token to a
	// chained egress proxy (ExecCapture.Token).
	EnvCaptureToken = "OBSIDRA_CAPTURE_TOKEN"
	// DefaultCaptureDirectPort is the egress proxy's direct leg: the recording
	// proxy sends a chained connection back here, and it is checked, pinned
	// and dialled like any other connection of the proxy.
	DefaultCaptureDirectPort = 3129
	// CaptureMarkerUser is the Proxy-Authorization user the egress proxy sends
	// to the recording proxy; the password is "<direct leg port>:<token>".
	CaptureMarkerUser = "obsidra-capture"
	// WorkerCaptureDir holds the recording proxy CA in the worker (read-only).
	WorkerCaptureDir = "/etc/obsidra-capture"
	// MaxCaptureCAPEMBytes bounds ExecCapture.CACertPEM.
	MaxCaptureCAPEMBytes = 16 << 10
	// MaxCaptureTokenBytes bounds ExecCapture.Token.
	MaxCaptureTokenBytes = 128

	DefaultTimeoutMS = 600000
	MaxTimeoutMS     = 3600000
	MaxOutputBytes   = 1 << 20 // 1 MiB per stream
	MaxEnvValueBytes = 8192
	// MaxDenyRules bounds the block rules a panel run may hand the runner; the
	// list is serialized into the proxy environment.
	MaxDenyRules        = 4096
	MaxDenyPatternBytes = 512
	// MaxDenyKindBytes bounds a rule kind. A kind is one of the fixed names the
	// policy understands, so anything long is malformed input.
	MaxDenyKindBytes = 32
	// MaxDenyEnvBytes bounds the whole OBSIDRA_DENY_RULES environment entry,
	// including the variable name. Linux rejects an entry above MAX_ARG_STRLEN
	// (128 KiB) with E2BIG, which would keep the proxy from starting.
	MaxDenyEnvBytes = 120 << 10

	LabelTask      = "obsidra.task"
	LabelComponent = "obsidra.component"
	LabelManagedBy = "obsidra.managed_by"

	ComponentWorker = "worker"
	ComponentProxy  = "egress-proxy"
	ManagedByRunner = "obsidra-runner"

	WorkerUID = 10001
	WorkerGID = 10001

	// WorkerPycachePrefix is prebuilt by Dockerfile.worker on the read-only rootfs.
	WorkerPycachePrefix = "/usr/local/lib/obsidra-pycache"

	// WorkerExtraBindRoot is the dedicated, root-owned, read-only container
	// prefix under which operator-configured extra bind mounts may land. Keeping
	// extra binds strictly outside /workspace prevents unprivileged workers and
	// MCP containers (which can write to /workspace) from planting symlinks on
	// mount targets across worker restarts or concurrent container launches.
	WorkerExtraBindRoot = "/mnt/extra"
)

// ProxyName is the Docker container name of a task's egress proxy. The worker
// reaches it by that name through HTTP_PROXY and ALL_PROXY.
func ProxyName(taskID string) string { return "obsidra-egress-" + taskID }

// Typed client / runner errors.
var (
	ErrRunnerUnavailable = errors.New("sandbox runner unavailable")
	ErrUnauthorized      = errors.New("sandbox runner unauthorized")
	ErrBadRequest        = errors.New("sandbox runner invalid request")
	ErrNotFound          = errors.New("sandbox task not found")
	ErrDockerUnavailable = errors.New("sandbox runner cannot reach docker")
	// ErrMissingSandboxContext marks a call that never reached the runner: the
	// context carries no task sandbox run info (e.g. a standalone chat agent,
	// #805). It is deliberately not runner-unavailable: the runner may be
	// healthy, and IsUnavailable must not send operators debugging it.
	ErrMissingSandboxContext = errors.New("missing sandbox execution context")
)

// ExecRequest is the request body for POST /v1/tasks/{id}/exec.
type ExecRequest struct {
	Argv         []string          `json:"argv"`
	Workdir      string            `json:"workdir,omitempty"`
	TimeoutMS    int               `json:"timeout_ms,omitempty"`
	Env          map[string]string `json:"env,omitempty"`
	ScopeDomains []string          `json:"scope_domains,omitempty"`
	ScopeCIDRs   []string          `json:"scope_cidrs,omitempty"`
	DenyRules    []DenyRule        `json:"deny_rules,omitempty"`
	// Capture is set while traffic capture is on. A runner configured with a
	// capture upstream then records the task's proxied HTTP(S) traffic and the
	// worker trusts the recording CA; otherwise it only drops the panel's CA
	// variables, whose paths do not exist in the worker.
	Capture *ExecCapture `json:"capture,omitempty"`

	// droppedScope holds the scope entries ValidateExecRequest dropped as
	// invalid, for the runner's log.
	droppedScope []string
}

// ExecCapture is the traffic capture state of an exec request.
type ExecCapture struct {
	// CACertPEM is the recording proxy's CA certificate (PEM, certificates
	// only; ValidateExecRequest refuses anything else).
	CACertPEM string `json:"ca_cert_pem"`
	// Token is the recording proxy's capture token. The task's egress proxy
	// presents it in its capture marker; the recording proxy opens the
	// capture chain for no other client.
	Token string `json:"token"`
}

// ExecResponse is the response body for POST /v1/tasks/{id}/exec.
type ExecResponse struct {
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	Truncated  bool   `json:"truncated"`
	TimedOut   bool   `json:"timed_out"`
	DurationMS int64  `json:"duration_ms"`
	// ProxyHosts are the name and address the task's egress proxy answers on
	// inside the task network: platform infrastructure, never a target.
	ProxyHosts []string `json:"proxy_hosts,omitempty"`
}

// KillResponse is the response body for POST /v1/tasks/{id}/kill.
type KillResponse struct {
	Killed bool `json:"killed"`
}

// DeleteResponse is the response body for DELETE /v1/tasks/{id}.
type DeleteResponse struct {
	Deleted bool `json:"deleted"`
}

// HealthResponse is the response body for GET /v1/health.
type HealthResponse struct {
	OK      bool     `json:"ok"`
	Docker  bool     `json:"docker"`
	Workers int      `json:"workers"`
	TaskIDs []string `json:"task_ids,omitempty"`
	Version string   `json:"version"`
}

// PanelConfig holds panel-side sandbox configuration parsed from env.
type PanelConfig struct {
	Mode        string
	RunnerURL   string
	RunnerToken string
}

// ModeFromEnv reads OBSIDRA_SANDBOX. Unset/empty defaults to "off".
// Docker mode is opt-in only (OBSIDRA_SANDBOX=docker + docker-compose.sandbox.yml):
// its workers run as WorkerUID 10001 while task dirs are owned by the host
// agent sandbox (UID 20000+taskID, mode 0700), so workers get permission
// denied on /workspace. Default off keeps agent exec on the host sandbox.
func ModeFromEnv() (string, error) {
	raw := strings.ToLower(strings.TrimSpace(os.Getenv(EnvSandboxMode)))
	switch raw {
	case "":
		return ModeOff, nil
	case ModeOff:
		return ModeOff, nil
	case ModeDocker:
		return ModeDocker, nil
	default:
		return "", fmt.Errorf("invalid %s=%q (want %q or %q)", EnvSandboxMode, raw, ModeOff, ModeDocker)
	}
}

// PanelConfigFromEnv parses panel sandbox env vars (OBSIDRA_SANDBOX, OBSIDRA_RUNNER_URL, OBSIDRA_RUNNER_TOKEN).
func PanelConfigFromEnv() (PanelConfig, error) {
	mode, err := ModeFromEnv()
	if err != nil {
		return PanelConfig{}, err
	}
	u := strings.TrimSpace(os.Getenv(EnvRunnerURL))
	if u == "" {
		u = DefaultRunnerURL
	}
	return PanelConfig{
		Mode:        mode,
		RunnerURL:   strings.TrimRight(u, "/"),
		RunnerToken: strings.TrimSpace(os.Getenv(EnvRunnerToken)),
	}, nil
}

// IsUnavailable reports whether err indicates the sandbox runner or Docker cannot be reached.
func IsUnavailable(err error) bool {
	return errors.Is(err, ErrRunnerUnavailable) || errors.Is(err, ErrDockerUnavailable)
}
