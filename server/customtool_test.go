package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"

	"obsidra/db"
	"obsidra/netguard"
)

func TestRenderTemplateCommand(t *testing.T) {
	// command: string params shell-quoted; array → JSON (also quoted).
	got := renderTemplate("nmap -p {ports} {target}", map[string]any{
		"target": "10.0.0.1; rm -rf /", // injection attempt → must be single-quoted
		"ports":  []any{80.0, 443.0},
	}, shellQuote)
	if !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("target not shell-quoted: %q", got)
	}
	if strings.Contains(got, "rm -rf /'") && !strings.Contains(got, `'10.0.0.1; rm -rf /'`) {
		t.Fatalf("possible injection leak: %q", got)
	}
	if strings.Contains(got, "{target}") || strings.Contains(got, "{ports}") {
		t.Fatalf("placeholders not replaced: %q", got)
	}
}

func TestRenderTemplateHTTP(t *testing.T) {
	// http: identity (no shell quoting) — raw substitution into url/body.
	got := renderTemplate("https://x/submit?flag={flag}", map[string]any{"flag": "CTF{abc}"}, identity)
	if got != "https://x/submit?flag=CTF{abc}" {
		t.Fatalf("http render: %q", got)
	}
}

func TestScalarStr(t *testing.T) {
	cases := []struct {
		v    any
		want string
		ok   bool
	}{
		{"hi", "hi", true},
		{true, "true", true},
		{float64(80), "80", true},   // integer-valued float → no decimal
		{float64(1.5), "1.5", true}, // real float
		{[]any{1, 2}, "", false},    // array → not scalar
		{map[string]any{}, "", false},
	}
	for _, c := range cases {
		got, ok := scalarStr(c.v)
		if ok != c.ok || (ok && got != c.want) {
			t.Fatalf("scalarStr(%v) = (%q,%v), want (%q,%v)", c.v, got, ok, c.want, c.ok)
		}
	}
}

func TestEnsureSchema(t *testing.T) {
	// empty → thin {args:string}
	m := ensureSchema(nil)
	props, _ := m["properties"].(map[string]any)
	if _, ok := props["args"]; !ok {
		t.Fatalf("empty schema should default to args: %v", m)
	}
	// non-empty → passthrough
	raw := json.RawMessage(`{"type":"object","properties":{"target":{"type":"string"}}}`)
	m2 := ensureSchema(raw)
	p2, _ := m2["properties"].(map[string]any)
	if _, ok := p2["target"]; !ok {
		t.Fatalf("non-empty schema should pass through: %v", m2)
	}
}

func TestShellQuote(t *testing.T) {
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Fatalf("shellQuote(a'b) = %q", got)
	}
}

// TestExecPython runs a real Python script end-to-end: it must read params from
// stdin JSON and the mirrored env var, then print — verifying the whole script
// param-passing path. Skips if no python3.
func TestExecPython(t *testing.T) {
	interp, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	code := `import json,sys,os
a = json.load(sys.stdin)
print("stdin_target=" + a["target"])
print("env_target=" + os.environ.get("TOOL_TARGET",""))
print("port=" + str(a["port"]))
`
	out, err := execPython(context.Background(), interp, "test", code,
		map[string]any{"target": "example.com", "port": float64(8080)},
		t.TempDir(), nil, 10*time.Second)
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	for _, want := range []string{"stdin_target=example.com", "env_target=example.com", "port=8080"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}

func allowLoopbackCustomTool(t *testing.T) {
	t.Helper()
	prev := customToolCheckURL
	customToolCheckURL = func(string) error { return nil }
	t.Cleanup(func() { customToolCheckURL = prev })
}

// TestRunHTTPTool functionally exercises the http executor against a local server:
// method/url/header/body templates are rendered from params, the request is sent,
// and the response status+body are returned. No recording proxy → s.m untouched.
func TestRunHTTPTool(t *testing.T) {
	allowLoopbackCustomTool(t)
	var gotMethod, gotAuth, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotAuth = r.Header.Get("Authorization")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(201)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{
		"method":  "POST",
		"url":     srv.URL + "/submit?flag={flag}",
		"headers": map[string]string{"Authorization": "Bearer {token}"},
		"body":    `{"flag":"{flag}"}`,
	})
	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw,
		map[string]any{"flag": "CTF{x}", "token": "sekret"}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if res.IsError || len(res.Content) == 0 {
		t.Fatalf("unexpected result: %+v", res)
	}
	var out struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	}
	_ = json.Unmarshal([]byte(res.Content[0].Text), &out)

	if gotMethod != "POST" {
		t.Fatalf("method: %q", gotMethod)
	}
	if gotAuth != "Bearer sekret" {
		t.Fatalf("header template not rendered: %q", gotAuth)
	}
	if gotBody != `{"flag":"CTF{x}"}` {
		t.Fatalf("body template not rendered: %q", gotBody)
	}
	if out.Status != 201 || !strings.Contains(out.Body, `"ok":true`) {
		t.Fatalf("response not captured: %+v", out)
	}
}

func TestDetectPython(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	if p := detectPython(); p == "" {
		t.Fatal("detectPython returned empty despite python3 on PATH")
	}
}

// The http tool must truncate an oversized response through the SDK's Capture, the
// same valve every other tool uses — a session with no OutputDir falls back to a
// head+tail cut, so a body far past the default cap comes back shortened.
func TestHTTPToolTruncatesLargeBody(t *testing.T) {
	allowLoopbackCustomTool(t)
	big := strings.Repeat("x", 40000) // past Capture's 30000 default
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(big))
	}))
	defer srv.Close()

	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": srv.URL})
	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	out := res.Flatten()
	if len(out) >= 40000 {
		t.Fatalf("oversized http body was not truncated: len=%d", len(out))
	}
}

func TestRunHTTPToolBlocksSSRFAndRedirectSSRF(t *testing.T) {
	// 1. Direct loopback / metadata URL must be refused before any network dial.
	for _, raw := range []string{
		"http://127.0.0.1:8787/api/stats",
		"http://169.254.169.254/latest/meta-data/",
		"http://localhost:8788/",
	} {
		execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": raw})
		res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
		if err != nil {
			t.Fatalf("runHTTPTool(%q): %v", raw, err)
		}
		if !res.IsError {
			t.Fatalf("runHTTPTool(%q) succeeded, want SSRF refusal: %s", raw, res.Flatten())
		}
	}

	// 2. Redirect to internal target must be blocked by CheckRedirect before dialing it.
	var secretHit bool
	secretSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secretHit = true
		_, _ = w.Write([]byte("internal-secret"))
	}))
	defer secretSrv.Close()

	pubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, secretSrv.URL+"/secret", http.StatusFound)
	}))
	defer pubSrv.Close()

	prev := customToolCheckURL
	t.Cleanup(func() { customToolCheckURL = prev })
	customToolCheckURL = func(raw string) error {
		if strings.HasPrefix(raw, pubSrv.URL) {
			return nil
		}
		return netguard.CheckURL(raw)
	}

	execRaw, _ := json.Marshal(map[string]any{"method": "GET", "url": pubSrv.URL + "/start"})
	res, err := (&Server{}).runHTTPTool(context.Background(), execRaw, map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool redirect: %v", err)
	}
	if !res.IsError {
		t.Fatalf("redirect to internal target succeeded: %s", res.Flatten())
	}
	if secretHit {
		t.Fatal("internal redirect target was contacted despite CheckRedirect guard")
	}
}

func TestExecPythonCapsRunawayOutput(t *testing.T) {
	interp, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 unavailable")
	}
	// Print 4 MiB of output; execPython must cap around 2 MiB and not grow unbounded.
	code := `import sys
sys.stdout.write("A" * (4 * 1024 * 1024))
`
	out, err := execPython(context.Background(), interp, "flood", code, map[string]any{}, t.TempDir(), nil, 15*time.Second)
	if err != nil {
		t.Fatalf("execPython: %v", err)
	}
	if len(out) > (2<<20)+4096 {
		t.Fatalf("execPython output exceeded 2 MiB cap: got %d bytes", len(out))
	}
	if !strings.Contains(out, "truncated") {
		t.Fatalf("expected truncation marker in capped output (len=%d)", len(out))
	}
}

// XC-12 (pass-4): a stored custom-tool spec that fails to decode feeds
// execution logic, so the failure must be logged with context instead of
// silently producing the misleading "empty" error alone. Behaviour (the
// empty-spec error result) is unchanged.
func captureServerLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old) })
	return &buf
}

func TestRunCommandToolBadSpecLogsDecode(t *testing.T) {
	buf := captureServerLogs(t)
	res, err := (&Server{}).runCommandTool(context.Background(), json.RawMessage(`{bad json`), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runCommandTool: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "command is empty") {
		t.Fatalf("result = %q, want command-is-empty error (behaviour preserved)", res.Flatten())
	}
	if out := buf.String(); !strings.Contains(out, "runCommandTool") || !strings.Contains(out, "decode") {
		t.Fatalf("log = %q, want a runCommandTool decode line", out)
	}
}

func TestRunScriptToolBadSpecLogsDecode(t *testing.T) {
	buf := captureServerLogs(t)
	res, err := (&Server{}).runScriptTool(context.Background(), "my_tool", json.RawMessage(`{bad json`), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runScriptTool: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "script code is empty") {
		t.Fatalf("result = %q, want script-code-is-empty error (behaviour preserved)", res.Flatten())
	}
	if out := buf.String(); !strings.Contains(out, "my_tool") || !strings.Contains(out, "decode") {
		t.Fatalf("log = %q, want a my_tool decode line", out)
	}
}

func TestRunHTTPToolBadSpecLogsDecode(t *testing.T) {
	buf := captureServerLogs(t)
	res, err := (&Server{}).runHTTPTool(context.Background(), json.RawMessage(`{bad json`), map[string]any{}, nil)
	if err != nil {
		t.Fatalf("runHTTPTool: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "http url is empty") {
		t.Fatalf("result = %q, want http-url-is-empty error (behaviour preserved)", res.Flatten())
	}
	if out := buf.String(); !strings.Contains(out, "runHTTPTool") || !strings.Contains(out, "decode") {
		t.Fatalf("log = %q, want a runHTTPTool decode line", out)
	}
}

// XC-12 (pass-4): malformed tool-call arguments must be rejected loudly
// instead of silently becoming empty params and running the tool with
// blank substitutions.
func TestBuildCustomToolBadParamsRejected(t *testing.T) {
	buf := captureServerLogs(t)
	tool := (&Server{}).buildCustomTool(&db.Tool{
		Key: "probe_http", Kind: "http",
		Exec: json.RawMessage(`{"method":"GET","url":"http://127.0.0.1:9/{x}"}`),
	})
	res, err := tool.Call(context.Background(), json.RawMessage(`{bad json`), nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "invalid tool arguments") {
		t.Fatalf("result = %q, want invalid-tool-arguments error", res.Flatten())
	}
	if out := buf.String(); !strings.Contains(out, "probe_http") {
		t.Fatalf("log = %q, want a probe_http params-decode line", out)
	}
}
