package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	actool "obsidra-sdk/tool"
	"obsidra/sandbox"
)

type fakeRunner struct {
	lastTask string
	lastReq  sandbox.ExecRequest
	calls    int
	resp     sandbox.ExecResponse
	err      error
}

func (f *fakeRunner) Exec(_ context.Context, taskID string, req sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	f.calls++
	f.lastTask = taskID
	f.lastReq = req
	return f.resp, f.err
}

func fakeBash(called *int) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "Bash",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			*called++
			return actool.Text("local"), nil
		},
	})
}

func installTestExecutor(t *testing.T, ex *SandboxExecutor) {
	t.Helper()
	prev := CurrentSandboxExecutor()
	SetSandboxExecutor(ex)
	t.Cleanup(func() { SetSandboxExecutor(prev) })
}

func testPolicyFor(domains, cidrs []string, deny []sandbox.DenyRule, err error) SandboxPolicyFor {
	return func(context.Context, int64) ([]string, []string, []sandbox.DenyRule, error) {
		return domains, cidrs, deny, err
	}
}

// Off mode: the wrapper delegates to the SDK tool unchanged and the runner is
// never consulted (no executor installed at all, and an off-mode executor).
func TestSandboxBashOffDelegatesLocally(t *testing.T) {
	for name, ex := range map[string]*SandboxExecutor{
		"nil":     nil,
		"offmode": {Mode: sandbox.ModeOff, Runner: &fakeRunner{}},
	} {
		t.Run(name, func(t *testing.T) {
			installTestExecutor(t, ex)
			called := 0
			tool := &sandboxBashTool{CoreTool: fakeBash(&called)}
			res, err := tool.Call(context.Background(), json.RawMessage(`{"command":"true"}`), &actool.ToolContext{})
			if err != nil || res.Flatten() != "local" || called != 1 {
				t.Fatalf("off-mode call: res=%q err=%v called=%d", res.Flatten(), err, called)
			}
		})
	}
}

// Docker mode: Bash routes through the runner with the task's policy, the
// container workdir mapping and the panel-env filter; the underlying local
// tool never runs.
func TestSandboxBashDockerRoutesToRunner(t *testing.T) {
	runner := &fakeRunner{resp: sandbox.ExecResponse{ExitCode: 0, Stdout: "hello\n"}}
	installTestExecutor(t, &SandboxExecutor{
		Mode:       sandbox.ModeDocker,
		Runner:     runner,
		PolicyFor:  testPolicyFor([]string{"example.com"}, []string{"203.0.113.0/24"}, []sandbox.DenyRule{{Kind: "domain_suffix", Pattern: "status.example.com"}}, nil),
		TaskDirFor: func(int64) string { return "/data/tasks/42" },
	})
	called := 0
	tool := &sandboxBashTool{CoreTool: fakeBash(&called)}
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42})
	tc := &actool.ToolContext{WorkingDir: "/data/tasks/42/i7", Env: []string{"KEEP=1", "OBSIDRA_RUNNER_TOKEN=secret"}}
	res, err := tool.Call(ctx, json.RawMessage(`{"command":"echo hello"}`), tc)
	if err != nil {
		t.Fatal(err)
	}
	if called != 0 {
		t.Fatal("local Bash ran in docker mode")
	}
	if runner.calls != 1 || runner.lastTask != "42" {
		t.Fatalf("runner calls=%d task=%q", runner.calls, runner.lastTask)
	}
	req := runner.lastReq
	if len(req.Argv) != 3 || req.Argv[0] != "bash" || req.Argv[1] != "-c" || req.Argv[2] != "echo hello" {
		t.Fatalf("argv = %v", req.Argv)
	}
	if req.Workdir != "/workspace/i7" {
		t.Errorf("workdir = %q, want /workspace/i7", req.Workdir)
	}
	if req.TimeoutMS != 120000 {
		t.Errorf("timeout = %d, want SDK default 120000", req.TimeoutMS)
	}
	if len(req.ScopeDomains) != 1 || req.ScopeDomains[0] != "example.com" {
		t.Errorf("scope domains = %v", req.ScopeDomains)
	}
	if len(req.DenyRules) != 1 || req.DenyRules[0].Pattern != "status.example.com" {
		t.Errorf("deny rules = %v", req.DenyRules)
	}
	if _, leaked := req.Env["OBSIDRA_RUNNER_TOKEN"]; leaked {
		t.Error("runner token leaked into worker env")
	}
	if res.Flatten() != "hello\n" {
		t.Errorf("result = %q", res.Flatten())
	}
}

// Docker mode without a task in context (standalone chat): fail closed with
// the missing-context guidance, runner untouched.
func TestSandboxBashDockerMissingContext(t *testing.T) {
	runner := &fakeRunner{}
	installTestExecutor(t, &SandboxExecutor{
		Mode: sandbox.ModeDocker, Runner: runner,
		PolicyFor: testPolicyFor(nil, nil, nil, nil),
	})
	called := 0
	tool := &sandboxBashTool{CoreTool: fakeBash(&called)}
	res, err := tool.Call(context.Background(), json.RawMessage(`{"command":"true"}`), &actool.ToolContext{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "no sandbox execution context") {
		t.Fatalf("result = %q err=%v", res.Flatten(), res.IsError)
	}
	if runner.calls != 0 || called != 0 {
		t.Fatalf("runner=%d local=%d, want both 0", runner.calls, called)
	}
}

// A policy read failure refuses the exec before the runner is consulted.
func TestSandboxBashDockerPolicyErrorRefused(t *testing.T) {
	runner := &fakeRunner{}
	installTestExecutor(t, &SandboxExecutor{
		Mode: sandbox.ModeDocker, Runner: runner,
		PolicyFor: testPolicyFor(nil, nil, nil, errors.New("db down")),
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 9})
	_, err := ExecInSandbox(ctx, []string{"bash", "-c", "true"}, "", 1000, nil)
	if err == nil || !strings.Contains(err.Error(), "policy unavailable") {
		t.Fatalf("err = %v", err)
	}
	if runner.calls != 0 {
		t.Fatal("runner consulted despite policy failure")
	}
}

// Runner unavailability notifies OnUnavailable (the panel parks the task);
// a plain command failure does not.
func TestSandboxExecUnavailableNotifies(t *testing.T) {
	var notified []string
	runner := &fakeRunner{err: fmt.Errorf("%w: dial refused", sandbox.ErrRunnerUnavailable)}
	installTestExecutor(t, &SandboxExecutor{
		Mode: sandbox.ModeDocker, Runner: runner,
		PolicyFor:     testPolicyFor(nil, nil, nil, nil),
		OnUnavailable: func(taskID string, _ error) { notified = append(notified, taskID) },
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 5})
	if _, err := ExecInSandbox(ctx, []string{"true"}, "", 1000, nil); err == nil {
		t.Fatal("want runner error")
	}
	if len(notified) != 1 || notified[0] != "5" {
		t.Fatalf("notified = %v, want [5]", notified)
	}
	runner.err = nil
	runner.resp = sandbox.ExecResponse{ExitCode: 3, Stderr: "boom"}
	resp, err := ExecInSandbox(ctx, []string{"false"}, "", 1000, nil)
	if err != nil || resp.ExitCode != 3 {
		t.Fatalf("resp=%+v err=%v", resp, err)
	}
	if len(notified) != 1 {
		t.Fatalf("command failure also notified: %v", notified)
	}
}

func resultText(r actool.Result) string {
	var sb strings.Builder
	for _, b := range r.Content {
		sb.WriteString(b.Text)
	}
	return sb.String()
}

func TestSandboxExecResultHints(t *testing.T) {
	dns := formatSandboxExecResult(sandbox.ExecResponse{ExitCode: 9, Stderr: ";; UDP setup failed: network unreachable.\n;; no servers could be reached\n"}, nil)
	if !strings.Contains(resultText(dns), "no direct DNS") {
		t.Fatalf("DNS hint missing: %q", resultText(dns))
	}
	cd := formatSandboxExecResult(sandbox.ExecResponse{ExitCode: 1, Stderr: "bash: line 1: cd: /app/data/tasks/67/i22447: No such file or directory\n"}, nil)
	if !strings.Contains(resultText(cd), "/workspace") {
		t.Fatalf("cd hint missing: %q", resultText(cd))
	}
	ok := formatSandboxExecResult(sandbox.ExecResponse{ExitCode: 0, Stdout: "hello\n"}, nil)
	if strings.Contains(resultText(ok), "[hint:") {
		t.Fatalf("success must not carry hints: %q", resultText(ok))
	}
}
