package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"

	actool "obsidra-sdk/tool"
	"obsidra/sandbox"
)

// SandboxRunner is the minimal execution interface the agent package needs from
// the runner client (*sandbox.Client in production, fakes in unit tests).
type SandboxRunner interface {
	Exec(ctx context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error)
}

// SandboxPolicyFor resolves one task's sandbox egress policy (allowlist domains
// and CIDRs plus deny rules) from the panel's scope store. It is consulted on
// every exec so scope approvals, revocations and block-rule edits apply to an
// already-running task immediately. An error means the policy could not be
// read: the exec is then refused, never run with a stale or partial grant.
type SandboxPolicyFor func(ctx context.Context, taskID int64) (domains, cidrs []string, deny []sandbox.DenyRule, err error)

// SandboxExecutor wires the panel's sandbox mode and runner client into agent
// tools. It is installed process-wide by the server when OBSIDRA_SANDBOX=docker
// and is nil (local execution, byte-identical behavior) otherwise.
type SandboxExecutor struct {
	Mode          string
	Runner        SandboxRunner
	OnUnavailable func(taskID string, err error)
	// PolicyFor resolves the task's current egress policy; see SandboxPolicyFor.
	PolicyFor SandboxPolicyFor
	// TaskDirFor returns the panel host path of a task's directory
	// (<dataDir>/tasks/<id>), used to map a panel working directory onto
	// /workspace inside the worker container.
	TaskDirFor func(taskID int64) string
	// CaptureCACert returns the recording proxy's CA certificate path while
	// traffic capture is on, "" while it is off (Manager.ProxyCACert). Each
	// exec request then carries the CA, so the runner can record the task's
	// proxied traffic and the worker can trust the re-signed certificates.
	CaptureCACert func() string
	// CaptureToken returns the recording proxy's capture token
	// (Manager.ProxyCaptureToken). Each exec request with a capture state
	// carries it to the task's egress proxy, the only client the recording
	// proxy opens the capture chain for.
	CaptureToken func() string
}

var activeSandboxExecutor atomic.Pointer[SandboxExecutor]

// SetSandboxExecutor installs (or clears when nil) the process-wide sandbox executor.
func SetSandboxExecutor(ex *SandboxExecutor) {
	activeSandboxExecutor.Store(ex)
}

// CurrentSandboxExecutor returns the installed sandbox executor, if any.
func CurrentSandboxExecutor() *SandboxExecutor {
	return activeSandboxExecutor.Load()
}

// SandboxRequired reports whether the process-wide sandbox executor is in docker mode.
func SandboxRequired() bool {
	ex := activeSandboxExecutor.Load()
	return ex != nil && ex.Mode == sandbox.ModeDocker
}

// SandboxContextMissing reports a docker-mode run with no task to execute for,
// such as a standalone chat conversation.
func SandboxContextMissing(ctx context.Context) bool {
	return SandboxRequired() && RunInfoFrom(ctx).TaskID <= 0
}

// containerWorkdir maps a panel WorkingDir under TaskDir onto /workspace inside the worker.
func containerWorkdir(taskDir, workingDir string) string {
	if strings.TrimSpace(workingDir) == "" || strings.TrimSpace(taskDir) == "" {
		return "/workspace"
	}
	rel, err := filepath.Rel(filepath.Clean(taskDir), filepath.Clean(workingDir))
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		return "/workspace"
	}
	return path.Clean("/workspace/" + filepath.ToSlash(rel))
}

// ExecInSandbox runs argv inside the task's worker container via the configured
// runner. In OBSIDRA_SANDBOX=docker mode it fails closed (no local fallback)
// and notifies OnUnavailable when the runner cannot be reached so the panel
// can park the task instead of running its commands unconfined.
func ExecInSandbox(ctx context.Context, argv []string, workingDir string, timeoutMS int, env []string) (sandbox.ExecResponse, error) {
	if err := ctx.Err(); err != nil {
		return sandbox.ExecResponse{}, err
	}
	ex := activeSandboxExecutor.Load()
	if ex == nil || ex.Mode != sandbox.ModeDocker {
		return sandbox.ExecResponse{}, errors.New("sandbox executor not in docker mode")
	}
	taskID := RunInfoFrom(ctx).TaskID
	if taskID <= 0 {
		return sandbox.ExecResponse{}, fmt.Errorf("%w: no task sandbox run info in context (no local fallback)", sandbox.ErrMissingSandboxContext)
	}
	taskIDStr := fmt.Sprintf("%d", taskID)
	if ex.PolicyFor == nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox policy unavailable for task %s: no policy resolver configured", taskIDStr)
	}
	domains, cidrs, deny, err := ex.PolicyFor(ctx, taskID)
	if err != nil {
		return sandbox.ExecResponse{}, fmt.Errorf("sandbox policy unavailable for task %s: %w", taskIDStr, err)
	}
	if ex.Runner == nil {
		err := fmt.Errorf("%w: runner client is not configured", sandbox.ErrRunnerUnavailable)
		if ex.OnUnavailable != nil {
			ex.OnUnavailable(taskIDStr, err)
		}
		return sandbox.ExecResponse{}, err
	}
	taskDir := ""
	if ex.TaskDirFor != nil {
		taskDir = ex.TaskDirFor(taskID)
	}
	req := sandbox.ExecRequest{
		Argv:         argv,
		Workdir:      containerWorkdir(taskDir, workingDir),
		TimeoutMS:    timeoutMS,
		Env:          sandbox.FilterPanelEnv(env),
		ScopeDomains: domains,
		ScopeCIDRs:   cidrs,
		DenyRules:    deny,
		Capture:      sandboxCapture(ex),
	}
	resp, err := ex.Runner.Exec(ctx, taskIDStr, req)
	// A run deadline or task cancellation says nothing about runner health.
	if err != nil && ctx.Err() == nil && sandbox.IsUnavailable(err) && ex.OnUnavailable != nil {
		ex.OnUnavailable(taskIDStr, err)
	}
	return resp, err
}

// sandboxCapture is the capture state of an exec request: nil while capture is
// off. A CA that cannot be read, or a missing capture token, sends no capture
// state, so the runner keeps the proxy unchained instead of failing the command.
func sandboxCapture(ex *SandboxExecutor) *sandbox.ExecCapture {
	if ex.CaptureCACert == nil || ex.CaptureToken == nil {
		return nil
	}
	certPath, token := ex.CaptureCACert(), ex.CaptureToken()
	if certPath == "" || token == "" {
		return nil
	}
	pem, err := os.ReadFile(certPath)
	if err != nil || len(pem) == 0 || len(pem) > sandbox.MaxCaptureCAPEMBytes {
		return nil
	}
	return &sandbox.ExecCapture{CACertPEM: string(pem), Token: token}
}

// sandboxBashTool wraps the SDK Bash tool so all Bash invocations route through
// obsidra-runner when OBSIDRA_SANDBOX=docker. In off mode it delegates to the
// SDK implementation unchanged.
type sandboxBashTool struct {
	actool.CoreTool
}

func (t *sandboxBashTool) Call(ctx context.Context, input json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	if !SandboxRequired() {
		return t.CoreTool.Call(ctx, input, tc)
	}
	var in struct {
		Command         string `json:"command"`
		TimeoutMS       int    `json:"timeout_ms"`
		RunInBackground bool   `json:"run_in_background"`
	}
	if err := json.Unmarshal(input, &in); err != nil {
		return actool.Errorf(fmt.Sprintf("Error: invalid Bash arguments: %v", err)), nil
	}
	if strings.TrimSpace(in.Command) == "" {
		return actool.Errorf("Error: command is required"), nil
	}
	if in.RunInBackground {
		return actool.Errorf("Error: Bash run_in_background is not supported inside the sandbox worker; run the command in the foreground with a timeout_ms."), nil
	}
	// Mirror the SDK Bash defaults (120s default, 600s cap) so the timeout the
	// model observes is the same on both paths; a runner-side 0 would mean the
	// runner's 600s default and silently change the contract.
	timeoutMS := in.TimeoutMS
	if timeoutMS <= 0 {
		timeoutMS = 120000
	}
	if timeoutMS > 600000 {
		timeoutMS = 600000
	}
	workDir := ""
	var env []string
	if tc != nil {
		workDir = tc.WorkingDir
		env = tc.Env
	}
	resp, err := ExecInSandbox(ctx, []string{"bash", "-c", in.Command}, workDir, timeoutMS, env)
	if err != nil {
		if errors.Is(err, sandbox.ErrMissingSandboxContext) {
			return actool.Errorf("Error: Bash cannot run here: this standalone conversation has no sandbox execution context, and OBSIDRA_SANDBOX=docker allows no local fallback. Do not retry Bash in this conversation; ask the operator to run this work as a task (or set OBSIDRA_SANDBOX=off)."), nil
		}
		return actool.Errorf(fmt.Sprintf("Error: sandbox execution failed (OBSIDRA_SANDBOX=docker, no local fallback): %v", err)), nil
	}
	return formatSandboxExecResult(resp, tc), nil
}

func formatSandboxExecResult(resp sandbox.ExecResponse, tc *actool.ToolContext) actool.Result {
	var b strings.Builder
	if resp.Stdout != "" {
		b.WriteString(resp.Stdout)
	}
	if resp.Stderr != "" {
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		b.WriteString(resp.Stderr)
	}
	if resp.Truncated {
		b.WriteString("\n[output truncated at 1 MiB]")
	}
	out := b.String()
	// Environment-shape hints for the two recurring worker confusions
	// (observed live on task 67): agents probing their own sandbox with
	// host tools, and DNS lookups that can never work in-worker.
	if resp.ExitCode != 0 {
		low := strings.ToLower(out)
		switch {
		case strings.Contains(low, "network unreachable") || strings.Contains(low, "name or service not known") || strings.Contains(low, "no servers could be reached") || strings.Contains(low, "temporary failure in name resolution"):
			out += "\n[hint: the sandbox worker has no direct DNS or raw network access — egress goes through the task proxy (HTTP_PROXY/HTTPS_PROXY are already set). dig/nslookup/host cannot work here; use curl for in-scope hosts.]"
		case strings.Contains(out, "cd: /app/data/"):
			out += "\n[hint: inside the worker use /workspace/... (your task dir is bind-mounted there; /app/data/tasks/<id> also works on current workers). Host-side tool outputs show panel paths — translate them to /workspace.]"
		}
	}
	if tc != nil {
		out = actool.Capture(tc, out)
	}
	if resp.TimedOut {
		return actool.Errorf(fmt.Sprintf("%s\n\n[command timed out (exit code %d)]", out, resp.ExitCode))
	}
	if resp.ExitCode != 0 {
		if strings.TrimSpace(out) == "" {
			out = "(no output)"
		}
		return actool.Errorf(fmt.Sprintf("%s\n\n[exit code %d]", out, resp.ExitCode))
	}
	if strings.TrimSpace(out) == "" {
		out = "(command produced no output)"
	}
	return actool.Text(out)
}

// defaultTools returns the SDK default tool set with Bash wrapped for sandbox
// routing. Every agent kind builds its base tool list from here (the worker
// additionally drops some names via defaultToolsExcept), mirroring ARTEX's
// agent-side seam. With no sandbox executor installed the wrapper delegates
// to the SDK Bash tool unchanged.
func defaultTools() []actool.CoreTool {
	all := actool.DefaultTools()
	out := make([]actool.CoreTool, 0, len(all))
	for _, t := range all {
		if t.Name() == "Bash" {
			t = &sandboxBashTool{CoreTool: t}
		}
		out = append(out, t)
	}
	return out
}
