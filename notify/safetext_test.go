package notify

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"
)

// SafeText/SafeText-nested-fence cases mirror ARTEX's chatbridge outbound
// tests (outbound_test.go, outbound_nested_fence_test.go), adjusted only for
// the Obsidra CodeOmitted wording.

func TestSafeTextDropsCodeAndMasksSecrets(t *testing.T) {
	in := strings.Join([]string{
		"Found SQL injection on /login.",
		"```http",
		"POST /login HTTP/1.1",
		"Cookie: sid=abc123def456",
		"```",
		"Logged in as admin with password=Hunter2Hunter2 and the stored one s3cr3t-Value.",
		"Authorization: Bearer abcdefghijklmnop",
		"token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl",
		"aws AKIAABCDEFGHIJKLMNOP",
		"-----BEGIN RSA PRIVATE KEY-----",
		"MIIEowIBAAKCAQEA",
		"-----END RSA PRIVATE KEY-----",
		"Next: try the admin panel.",
	}, "\n")
	out := SafeText(in, []string{"s3cr3t-Value", "pin"}, 0)
	for _, leak := range []string{"abc123def456", "POST /login", "Hunter2Hunter2", "s3cr3t-Value", "abcdefghijklmnop", "eyJhbGci", "AKIAABCDEFGHIJKLMNOP", "MIIEowIBAAKCAQEA"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in:\n%s", leak, out)
		}
	}
	for _, keep := range []string{"Found SQL injection on /login.", CodeOmitted, "Logged in as admin with password=" + Redacted, "Authorization: " + Redacted, "Next: try the admin panel."} {
		if !strings.Contains(out, keep) {
			t.Errorf("missing %q in:\n%s", keep, out)
		}
	}
	// A short known secret does not mask ordinary words.
	if !strings.Contains(SafeText("ping the host", []string{"pin"}, 0), "ping") {
		t.Error("a 3-letter secret masked an ordinary word")
	}
}

func TestSafeTextUnclosedFenceAndCut(t *testing.T) {
	if out := SafeText("Summary first.\n```\nraw response body", nil, 0); strings.Contains(out, "raw response") {
		t.Fatalf("an unclosed code block leaked: %q", out)
	}
	out := SafeText(strings.Repeat("a", 50), nil, 10)
	if n := len([]rune(out)); n != 10 || !strings.HasSuffix(out, "…") {
		t.Fatalf("cut = %q (%d runes)", out, n)
	}
}

// The shapes from the ARTEX #598 review, as agents write them in plain prose.
func TestSafeTextReviewCases(t *testing.T) {
	cases := []struct {
		name, in string
		leaks    []string
	}{
		{"quoted value with spaces", `"password": "correct horse battery"`, []string{"correct", "horse", "battery"}},
		{"session cookies", `PHPSESSID=8f2a9c1d77e04b and connect.sid=s%3Aabc123def`, []string{"8f2a9c1d77e04b", "abc123def"}},
		{"tilde fence", "Found it:\n~~~\nuser=admin&pw=Winter2026!\n~~~\ndone", []string{"Winter2026!", "user=admin"}},
		{"indented code", "Reproduce with:\n\n    curl -u admin:Winter2026! https://target.example/api\n\nThen check.", []string{"Winter2026!", "curl -u"}},
		{"curl -u in prose", "I ran curl -u admin:Winter2026! https://target.example/api", []string{"Winter2026!"}},
		{"curl -u quoted with spaces", `I ran curl -u "admin:my pass 2026!" https://target.example/api`, []string{"my", "pass", "2026!"}},
		{"api keys in prose", "keys sk-proj-AbCdEf1234567890XyZ and ghp_1234567890abcdefghijABCDEFGHIJ012345 work", []string{"AbCdEf1234567890XyZ", "ghp_1234567890"}},
		{"credentials in a URL", "connect to https://admin:Winter2026!@db.target.example:5432/prod now", []string{"Winter2026!", "admin:"}},
	}
	for _, c := range cases {
		out := SafeText(c.in, nil, 0)
		for _, leak := range c.leaks {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked in %q", c.name, leak, out)
			}
		}
	}
	// Ordinary prose is left alone.
	for _, keep := range []string{"The inside of the session looked fine.", "Run the assessment again tomorrow.", "We used 1200 tokens today.", "Visit https://target.example/login next."} {
		if out := SafeText(keep, nil, 0); out != keep {
			t.Errorf("ordinary text changed: %q -> %q", keep, out)
		}
	}
}

// A fence closes only on a run of the same character at least as long as the
// one that opened it (CommonMark). Agents quote markdown evidence inside a
// longer fence, so an inner ``` must not end the omitted block early.
func TestSafeTextNestedFences(t *testing.T) {
	cases := []struct {
		name string
		in   string
		leak []string
		keep []string
	}{
		{
			"4-backtick fence around an http block",
			"Summary line.\n````\n```http\nPOST /login HTTP/1.1\nX-Custom-Proof: inner-evidence-marker\n```\n````\nAfter.",
			[]string{"inner-evidence-marker", "POST /login", "http"},
			[]string{"Summary line.", "After.", CodeOmitted},
		},
		{
			"4-backtick fence around a json block",
			"Summary line.\n````\n```json\n{\"user\": \"admin\", \"note\": \"inner evidence body\"}\n```\n````\nAfter.",
			[]string{"inner evidence body", "json"},
			[]string{"Summary line.", "After.", CodeOmitted},
		},
		{
			"markdown fence quoting inline triple backticks",
			"See this:\n````markdown\nSome **markdown** quoting ```code inside``` here.\n````\nDone.",
			[]string{"code inside", "markdown"},
			[]string{"See this:", "Done.", CodeOmitted},
		},
		{
			"5-backtick fence around a 4-backtick fence",
			"A\n`````\n````\nstill code\n````\n`````\nB",
			[]string{"still code"},
			[]string{"A", "B"},
		},
		{
			"tilde fence inside a backtick fence",
			"A\n```\n~~~\ninner tilde text\n~~~\n```\nB",
			[]string{"inner tilde text"},
			[]string{"A", "B"},
		},
		{
			"backtick fence inside a tilde fence",
			"A\n~~~~\n```\ninner backtick text\n```\n~~~~\nB",
			[]string{"inner backtick text"},
			[]string{"A", "B"},
		},
		{
			"a shorter run does not close",
			"A\n````\nfirst\n```\nsecond part\n````\nB",
			[]string{"first", "second part"},
			[]string{"A", "B"},
		},
		{
			"unclosed long fence runs to the end",
			"Keep this.\n`````\nevidence body never closed\n```\nmore",
			[]string{"evidence body", "more"},
			[]string{"Keep this.", CodeOmitted},
		},
		{
			"a closing run followed by text does not close",
			"A\n```\nx\n``` not a closer\nhidden evidence\n```\nB",
			[]string{"not a closer", "hidden evidence"},
			[]string{"A", "B"},
		},
		{
			"a closing run indented four spaces does not close",
			"A\n```\nx\n    ```\nhidden evidence\n```\nB",
			[]string{"hidden evidence"},
			[]string{"A", "B"},
		},
		{
			"fences indented up to three spaces",
			"A\n   ````\n```\nhidden evidence\n```\n  ````\nB",
			[]string{"hidden evidence"},
			[]string{"A", "B"},
		},
		{
			"nested fences inside a blockquote",
			"A\n> ````\n> ```http\n> hidden evidence\n> ```\n> ````\nB",
			[]string{"hidden evidence"},
			[]string{"A", "B"},
		},
		{
			"a longer run closes a container fence",
			"A\n> ```\n> hidden evidence\n> ````\nB",
			[]string{"hidden evidence"},
			[]string{"A", "B"},
		},
		{
			"nested fences inside an unordered list item",
			"- ````\n  ```http\n  SECRET_1\n  ```\n  LEAKED_EVIDENCE_HERE\n  ````\nAfter.",
			[]string{"SECRET_1", "LEAKED_EVIDENCE_HERE", "http"},
			[]string{"After."},
		},
		{
			"nested fences inside an ordered list item",
			"1. ````\n   ```http\n   SECRET_1\n   ```\n   LEAKED_EVIDENCE_HERE\n   ````\nAfter.",
			[]string{"SECRET_1", "LEAKED_EVIDENCE_HERE", "http"},
			[]string{"After."},
		},
		{
			"nested fences collapsed to one line",
			"Title ```` ```http hidden evidence ``` ```` after",
			[]string{"hidden evidence"},
			[]string{"Title", "after"},
		},
		{
			"a fence line interrupts a paragraph that has a stray run",
			"text ```\nfoo\n```\nhidden evidence",
			[]string{"foo", "hidden evidence"},
			[]string{"text"},
		},
	}
	for _, c := range cases {
		out := SafeText(c.in, nil, 0)
		for _, leak := range c.leak {
			if strings.Contains(out, leak) {
				t.Errorf("%s: %q leaked in %q", c.name, leak, out)
			}
		}
		for _, keep := range c.keep {
			if !strings.Contains(out, keep) {
				t.Errorf("%s: %q missing in %q", c.name, keep, out)
			}
		}
	}
}

// Inline triple-backtick spans are still dropped, and text around them stays.
func TestSafeTextInlineTripleBackticks(t *testing.T) {
	for in, want := range map[string]string{
		"Use ```id``` here.":                 "Use " + CodeOmitted + " here.",
		"```a``` then prose":                 CodeOmitted + " then prose",
		"two ``x`` backticks stay":           "two ``x`` backticks stay",
		"Found it:\n```\nbody\n```\ndone":    "Found it:\n" + CodeOmitted + "\ndone",
		"Found it:\n~~~ sh\nbody\n~~~\ndone": "Found it:\n" + CodeOmitted + "\ndone",
	} {
		if out := SafeText(in, nil, 0); out != want {
			t.Errorf("SafeText(%q) = %q, want %q", in, out, want)
		}
	}
}

// Mask-only mode (email/webhook): code formatting survives, credentials
// inside it do not.
func TestMaskSecretsKeepsCodeMasksCredentials(t *testing.T) {
	in := "Repro:\n```\ncurl -u admin:Winter2026! https://target.example/api\n```\n\x20   indented AKIAABCDEFGHIJKLMNOP stays as text\ntoken eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl end"
	out := MaskSecrets(in, []string{"caller-secret-value"})
	for _, leak := range []string{"Winter2026!", "AKIAABCDEFGHIJKLMNOP", "eyJhbGci"} {
		if strings.Contains(out, leak) {
			t.Errorf("leaked %q in %q", leak, out)
		}
	}
	for _, keep := range []string{"```", "curl -u", "https://target.example/api", "indented"} {
		if !strings.Contains(out, keep) {
			t.Errorf("mask-only dropped legitimate code formatting %q: %q", keep, out)
		}
	}
	if out := MaskSecrets("the caller value is caller-secret-value here", []string{"caller-secret-value"}); strings.Contains(out, "caller-secret-value") || !strings.Contains(out, Redacted) {
		t.Errorf("caller-supplied secret not masked: %q", out)
	}
	// No trimming or cutting in mask-only mode.
	if out := MaskSecrets("  padded  ", nil); out != "  padded  " {
		t.Errorf("mask-only altered surrounding space: %q", out)
	}
}

func TestChannelSecretsCollectsCfgCredentials(t *testing.T) {
	ding := channelSecrets(map[string]any{
		"webhook": "https://oapi.dingtalk.com/robot/send?access_token=tokvalue123456",
		"secret":  "signsecretvalue",
		"other":   "not-a-credential-field",
	}, dingTalkChannel{})
	for _, want := range []string{"tokvalue123456", "signsecretvalue"} {
		found := false
		for _, s := range ding {
			if s == want {
				found = true
			}
		}
		if !found {
			t.Errorf("channelSecrets(dingtalk) missing %q in %v", want, ding)
		}
	}
	for _, s := range ding {
		if s == "not-a-credential-field" {
			t.Error("channelSecrets collected a non-secret cfg field")
		}
	}

	wh := channelSecrets(map[string]any{
		"url":     "https://hooks.example.com/hook?token=urltokenvalue1",
		"headers": map[string]any{"Authorization": "Bearer headervalue99", "X-Trace": "tracevalue"},
	}, webhookChannel{})
	joined := strings.Join(wh, " ")
	for _, want := range []string{"urltokenvalue1", "headervalue99"} {
		if !strings.Contains(joined, want) {
			t.Errorf("channelSecrets(webhook) missing %q in %v", want, wh)
		}
	}

	// A masked sentinel echoed by the API masks nothing.
	tg := channelSecrets(map[string]any{"bot_token": MaskedValue("123456:realbottokenvalue")}, telegramChannel{})
	for _, s := range tg {
		if strings.Contains(s, "realbottokenvalue") && !strings.HasPrefix(s, MaskedPrefix) {
			t.Errorf("masked sentinel leaked into channelSecrets: %v", tg)
		}
	}
}

func TestSanitizeMessageModes(t *testing.T) {
	m := Message{HomeURL: "https://obsidra.local/?token=homeTokenValue1", Items: []Item{{
		Name:      "Title with ghp_1234567890abcdefghijABCDEFGHIJ012345",
		Summary:   "Before.\n```\nCODEREVEAL\n```\nAfter AKIAABCDEFGHIJKLMNOP.",
		Assets:    []string{"https://user:assetPass99@target.example/login"},
		DetailURL: "https://obsidra.local/detail?id=42",
	}}}
	secrets := []string{"cfgsecretvalue"}

	chat := sanitizeMessage(m, secrets, true)
	it := chat.Items[0]
	for _, leak := range []string{"ghp_1234567890", "CODEREVEAL", "AKIAABCDEFGHIJKLMNOP", "assetPass99", "homeTokenValue1"} {
		if strings.Contains(it.Name+it.Summary+strings.Join(it.Assets, " ")+chat.HomeURL, leak) {
			t.Errorf("chat sanitize leaked %q: %+v home=%q", leak, it, chat.HomeURL)
		}
	}
	if !strings.Contains(it.Summary, "code block omitted") {
		t.Errorf("chat sanitize did not note the dropped code: %q", it.Summary)
	}
	if it.DetailURL != "https://obsidra.local/detail?id=42" {
		t.Errorf("benign detail URL changed: %q", it.DetailURL)
	}
	// The caller's Message is not mutated.
	if !strings.Contains(m.Items[0].Summary, "CODEREVEAL") || !strings.Contains(m.Items[0].Assets[0], "assetPass99") {
		t.Error("sanitizeMessage mutated the caller's Message")
	}

	report := sanitizeMessage(m, secrets, false)
	rit := report.Items[0]
	if !strings.Contains(rit.Summary, "CODEREVEAL") {
		t.Errorf("mask-only sanitize dropped code evidence: %q", rit.Summary)
	}
	for _, leak := range []string{"AKIAABCDEFGHIJKLMNOP", "assetPass99", "homeTokenValue1"} {
		if strings.Contains(rit.Summary+strings.Join(rit.Assets, " ")+report.HomeURL, leak) {
			t.Errorf("mask-only sanitize leaked %q", leak)
		}
	}
}

// TestOutboundSanitizationPerChannel runs one hostile message through every
// channel's real Send (via the deliver harness): chat channels drop the code
// block, email/webhook keep it as report content, and no channel lets a
// credential shape or caller secret out in any field.
func TestOutboundSanitizationPerChannel(t *testing.T) {
	m := Message{Items: []Item{{
		FindingID: 7,
		Name:      "Bearer abcdefghijklmnop finding",
		VulnClass: "SQL injection",
		Severity:  "high",
		Summary:   "Repro:\n```\ncurl -u admin:Winter2026! https://target.example/api # CODEREVEAL\n```\nJWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl AKIAABCDEFGHIJKLMNOP",
		Assets:    []string{"https://user:assetPass99@target.example/login"},
	}}}
	leaks := []string{"abcdefghijklmnop", "Winter2026!", "eyJhbGci", "AKIAABCDEFGHIJKLMNOP", "assetPass99"}

	isChat := map[string]bool{
		KindTelegram: true, KindDingTalk: true, KindFeishu: true, KindWeCom: true,
	}
	for _, kind := range Kinds() {
		t.Run(kind, func(t *testing.T) {
			recv := deliver(t, kind, m)
			out := recv.raw + "\n" + recv.text
			for _, leak := range leaks {
				if strings.Contains(out, leak) {
					t.Errorf("%s leaked %q:\n%s", kind, leak, out)
				}
			}
			if isChat[kind] {
				if strings.Contains(out, "CODEREVEAL") {
					t.Errorf("%s kept fenced code content:\n%s", kind, out)
				}
				if !strings.Contains(out, "code block omitted") {
					t.Errorf("%s dropped code without noting it:\n%s", kind, out)
				}
			} else if !strings.Contains(out, "CODEREVEAL") {
				t.Errorf("%s dropped legitimate report code:\n%s", kind, out)
			}
		})
	}
}

// A channel cfg credential with no recognizable shape (a webhook header
// value) is still masked when it appears in message text, because
// channelSecrets feeds cfg secrets to the sanitizer.
func TestOutboundMasksCfgSecretValue(t *testing.T) {
	srv := capturePost(t, `{}`, func(t *testing.T, body map[string]any, _ *http.Request) {
		raw, _ := body["items"].([]any)
		if len(raw) != 1 {
			t.Fatalf("expected one item, got %v", body)
		}
		summary, _ := raw[0].(map[string]any)["summary"].(string)
		if strings.Contains(summary, "plainheaderclaim99") {
			t.Errorf("cfg header secret reached the webhook body: %q", summary)
		}
		if !strings.Contains(summary, Redacted) {
			t.Errorf("masked cfg secret missing from summary: %q", summary)
		}
	})
	cfg := map[string]any{
		"url":     srv.URL,
		"headers": map[string]any{"X-Deploy-Key": "plainheaderclaim99"},
	}
	m := Message{Items: []Item{{Severity: "high", Name: "note", Summary: "deployed with plainheaderclaim99 today"}}}
	if _, err := (webhookChannel{}).Send(context.Background(), cfg, m); err != nil {
		t.Fatalf("webhook send: %v", err)
	}
}

func TestSafeExcerptPreservesCodeAndMasksSecrets(t *testing.T) {
	in := "request:\n```http\nPOST /api/partner/v1/export HTTP/1.1\nAuthorization: Bearer secret-token-123\n```\nnext line s3cr3t"
	got := SafeExcerpt(in, []string{"secret-token-123", "s3cr3t"}, 400)
	if !strings.Contains(got, "POST /api/partner/v1/export HTTP/1.1") {
		t.Fatalf("SafeExcerpt dropped HTTP request evidence: %q", got)
	}
	if strings.Contains(got, "secret-token-123") || strings.Contains(got, "s3cr3t") {
		t.Fatalf("SafeExcerpt leaked a secret: %q", got)
	}
	if !strings.Contains(got, "Authorization: "+Redacted) || !strings.Contains(got, "next line "+Redacted) {
		t.Fatalf("SafeExcerpt did not redact secret values: %q", got)
	}
	// SafeText still drops fenced code for human-facing notifications.
	if strings.Contains(SafeText(in, nil, 0), "POST /api/partner/v1/export") {
		t.Fatalf("SafeText behavior changed: code should still be omitted")
	}
	long := SafeExcerpt(strings.Repeat("a", 50), nil, 10)
	if utf8.RuneCountInString(long) != 10 || !strings.HasSuffix(long, "…") {
		t.Fatalf("SafeExcerpt cap = %q", long)
	}
}
