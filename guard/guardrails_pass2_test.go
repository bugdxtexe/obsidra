package guard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/intercept"
	"obsidra/pathguard"
	"obsidra/runctx"
)

func pass2Guard() *Guard {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		if host == "in.example" || strings.HasSuffix(host, ".in.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	g.SetExclusionCheck(func(_ int64, host string) (bool, string, error) {
		if host == "excluded.evil.test" || strings.HasSuffix(host, ".excluded.evil.test") {
			return true, "program policy", nil
		}
		return false, "", nil
	})
	return g
}

func pass2Ctx() context.Context {
	return runctx.With(context.Background(), runctx.Info{TaskID: 1})
}

// GD-6: a custom/MCP tool carrying a URL field gets the same scope/exclusion
// check as the named tools.
func TestGenericEgressCustomToolBlocked(t *testing.T) {
	g := pass2Guard()
	blocked := func(tool, input string) bool {
		ev := hook.Event{ToolName: tool, Input: json.RawMessage(input)}
		_, wasBlocked := g.enforceScope(pass2Ctx(), ev, "")
		return wasBlocked
	}
	if !blocked("http_request", `{"url":"https://excluded.evil.test/x"}`) {
		t.Fatal("custom tool url to excluded host not blocked")
	}
	if !blocked("custom_fetch", `{"request":{"target":"https://excluded.evil.test/"}}`) {
		t.Fatal("nested target to excluded host not blocked")
	}
	if blocked("http_request", `{"url":"https://in.example/x"}`) {
		t.Fatal("custom tool url to in-scope host blocked")
	}
	if blocked("http_request", `{"note":"see https://excluded.evil.test/ for docs"}`) {
		t.Fatal("non-URL field mentioning a host must not block (false positive)")
	}
	if blocked("some_tool", `{"name":"excluded.evil.test"}`) {
		t.Fatal("bare name field must not be treated as egress")
	}
}

// GD-9: generic fetch proxies carry the target in a query parameter; the
// transport host is exempt but the embedded target is scope-checked.
func TestFetchProxyEmbeddedTargetsBlocked(t *testing.T) {
	g := pass2Guard()
	blocked := func(rawurl string) bool {
		ev := hook.Event{ToolName: "WebFetch", Input: json.RawMessage(`{"url":` + strconvQuote(rawurl) + `}`)}
		_, wasBlocked := g.enforceScope(pass2Ctx(), ev, "")
		return wasBlocked
	}
	for _, u := range []string{
		"https://api.allorigins.win/get?url=https%3A%2F%2Fexcluded.evil.test%2Fx",
		"https://api.codetabs.com/v1/proxy/?quest=https://excluded.evil.test/x",
		"https://corsproxy.io/?url=https%3A%2F%2Fexcluded.evil.test%2Fx",
		"https://httpbin.org/get?url=https://excluded.evil.test/x",
	} {
		if !blocked(u) {
			t.Errorf("fetch-proxy embedded excluded target not blocked: %s", u)
		}
	}
	if blocked("https://api.allorigins.win/get?url=https%3A%2F%2Fin.example%2Fx") {
		t.Fatal("fetch-proxy embedded in-scope target blocked")
	}
}

// GD-9: the blanket dns./doh. prefix exemption is narrowed to known suffixes.
func TestDNSPrefixNarrowedToKnownSuffixes(t *testing.T) {
	g := pass2Guard()
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(pass2Ctx(), ev, cmd)
		return wasBlocked
	}
	if !blocked(`curl -s "https://dns.evil.test/resolve"`) {
		t.Fatal("dns.evil.test must not ride the dns. prefix exemption")
	}
	if blocked(`curl -s "https://dns.google/resolve?name=x"`) {
		t.Fatal("dns.google must stay exempt")
	}
	if blocked(`curl -s "https://cloudflare-dns.com/dns-query"`) {
		t.Fatal("cloudflare-dns.com must stay exempt")
	}
}

// GD-12: trailing-dot loopback forms are normalized before self-probe/scope.
func TestTrailingDotSelfProbeAndDomain(t *testing.T) {
	if got := DomainOfURL("https://127.0.0.1./x"); got != "127.0.0.1" {
		t.Fatalf("DomainOfURL trailing dot = %q, want 127.0.0.1", got)
	}
	g := New()
	if _, blocked := g.blockPlatformSelfProbe(hook.Event{ToolName: "Bash"}, "curl http://127.0.0.1.:8787/api"); !blocked {
		t.Fatal("trailing-dot 127.0.0.1.:8787 self-probe not blocked")
	}
	if _, blocked := g.blockPlatformSelfProbe(hook.Event{ToolName: "Bash"}, "curl http://localhost.:8787/api"); !blocked {
		t.Fatal("trailing-dot localhost.:8787 self-probe not blocked")
	}
}

func pass2VaultGuard(t *testing.T) (*Guard, string) {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "vault", "test_accounts.json")
	if err := os.MkdirAll(filepath.Dir(secret), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New()
	g.SetPathGuard(pathguard.New(secret))
	return g, secret
}

// GD-4 guard side: Grep/Glob/LS path arguments get the protected-path check.
func TestProtectedPathGrepGlobLS(t *testing.T) {
	g, secret := pass2VaultGuard(t)
	ctx := intercept.WithReviewWorkingDirectory(pass2Ctx(), t.TempDir())
	for tool, input := range map[string]string{
		"Grep": `{"pattern":"x","path":` + strconvQuote(secret) + `}`,
		"Glob": `{"pattern":"*.json","path":` + strconvQuote(filepath.Dir(secret)) + `}`,
		"LS":   `{"path":` + strconvQuote(filepath.Dir(secret)) + `}`,
		"Read": `{"file_path":` + strconvQuote(secret) + `}`,
	} {
		res := g.gate(ctx, hook.Event{ToolName: tool, Input: json.RawMessage(input)})
		if res.Decision != "block" {
			t.Errorf("%s on protected path not blocked: %+v", tool, res)
		}
	}
	if res := g.gate(ctx, hook.Event{ToolName: "Grep", Input: json.RawMessage(`{"pattern":"x","path":"/tmp/innocent"}`)}); res.Decision == "block" {
		t.Fatal("Grep on innocent path blocked")
	}
}

// GD-13: a Bash command naming a protected path is deterministically blocked.
func TestBashProtectedPathScan(t *testing.T) {
	g, secret := pass2VaultGuard(t)
	ctx := pass2Ctx()
	res := g.gate(ctx, hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote("cat "+secret) + `}`)})
	if res.Decision != "block" {
		t.Fatalf("Bash cat of protected path not blocked: %+v", res)
	}
	res = g.gate(ctx, hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"ls -la /tmp/innocent"}`)})
	if res.Decision == "block" {
		t.Fatal("innocent Bash command blocked")
	}
}

// GD-13: shell_send paste/hex/keys join the command surface scanned for
// protected paths.
func TestShellSendPasteSurface(t *testing.T) {
	g, secret := pass2VaultGuard(t)
	ctx := pass2Ctx()
	input := `{"paste":` + strconvQuote("cat "+secret+"\n") + `}`
	if res := g.gate(ctx, hook.Event{ToolName: "shell_send", Input: json.RawMessage(input)}); res.Decision != "block" {
		t.Fatalf("shell_send paste of protected path not blocked: %+v", res)
	}
}
