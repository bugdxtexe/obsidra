// Session-affinity transport tests (ARTEX llmpolicy port): adapted from
// ARTEX agent/session_affinity_test.go — Copyright the ARTEX contributors,
// used under the GNU Affero General Public License v3.
package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"strings"
	"testing"

	"obsidra-sdk/transcript"
	"obsidra/llmpolicy"
)

type recordingRT struct {
	calls   []recordedCall
	respond func(call int, req *http.Request) *http.Response
}

type recordedCall struct {
	header http.Header
	body   string
}

func (f *recordingRT) RoundTrip(req *http.Request) (*http.Response, error) {
	body, _ := io.ReadAll(req.Body)
	f.calls = append(f.calls, recordedCall{header: req.Header.Clone(), body: string(body)})
	return f.respond(len(f.calls)-1, req), nil
}

func affinityReq(t *testing.T, url string) *http.Request {
	t.Helper()
	ctx := transcript.WithSessionID(context.Background(), "conv-42")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(`{"model":"m"}`))
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func ok200(*http.Request) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("{}"))}
}

func TestAffinityAutoHeaderAndCustomWins(t *testing.T) {
	auto := llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}
	cases := []struct {
		name       string
		url        string
		header     string
		options    llmpolicy.Options
		wantHeader string
		wantValue  string
	}{
		{"auto openrouter", "https://openrouter.ai/api/chat/completions", "", auto, "x-session-id", "conv-42"},
		{"auto tokenhub", "https://tokenhub.tencentmaas.com/v1/chat/completions", "", auto, "X-Session-ID", "conv-42"},
		{"custom wins over auto table", "https://tokenhub.tencentmaas.com/v1/chat/completions", "X-Other", llmpolicy.Options{SessionHeaderMode: llmpolicy.Custom}, "X-Other", "conv-42"},
		{"legacy zero options custom", "https://example.org/v1/chat/completions", "X-Legacy", llmpolicy.Options{}, "X-Legacy", "conv-42"},
		{"off sends nothing", "https://tokenhub.tencentmaas.com/v1/chat/completions", "X-Session-ID", llmpolicy.Options{SessionHeaderMode: llmpolicy.Off}, "", ""},
		{"unknown host auto sends nothing", "https://example.org/v1/chat/completions", "", auto, "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := &recordingRT{respond: func(int, *http.Request) *http.Response { return ok200(nil) }}
			rt := &quotaAwareTransport{base: base, sessionHeaderKey: tc.header, format: "openai", options: tc.options}
			if _, err := rt.RoundTrip(affinityReq(t, tc.url)); err != nil {
				t.Fatalf("RoundTrip: %v", err)
			}
			if len(base.calls) != 1 {
				t.Fatalf("calls=%d, want 1", len(base.calls))
			}
			got := base.calls[0].header
			if tc.wantHeader == "" {
				if v := got.Get("X-Session-ID"); v != "" {
					t.Fatalf("unexpected X-Session-ID=%q", v)
				}
				if v := got.Get("x-session-id"); v != "" {
					t.Fatalf("unexpected x-session-id=%q", v)
				}
				return
			}
			if v := got.Get(tc.wantHeader); v != tc.wantValue {
				t.Fatalf("%s=%q, want %q", tc.wantHeader, v, tc.wantValue)
			}
		})
	}
}

func TestAffinityPromptCacheKeyInjected(t *testing.T) {
	base := &recordingRT{respond: func(int, *http.Request) *http.Response { return ok200(nil) }}
	rt := &quotaAwareTransport{base: base, format: "openai", options: llmpolicy.Options{PromptCacheKeyMode: llmpolicy.Auto}}
	req := affinityReq(t, "https://ark.cn-beijing.volces.com/api/v3/chat/completions")
	if _, err := rt.RoundTrip(req); err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	sum := sha256.Sum256([]byte("conv-42"))
	want := `"` + hex.EncodeToString(sum[:]) + `"`
	if !strings.Contains(base.calls[0].body, `"prompt_cache_key":`+want) {
		t.Fatalf("body=%s, want prompt_cache_key %s", base.calls[0].body, want)
	}
	if !strings.Contains(base.calls[0].body, `"model":"m"`) {
		t.Fatalf("body=%s, original fields must survive", base.calls[0].body)
	}
}

func TestAffinityTokenHub410Recovery(t *testing.T) {
	base := &recordingRT{respond: func(call int, req *http.Request) *http.Response {
		if call == 0 {
			return &http.Response{StatusCode: 410, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":410001,"error":"session expired"}`))}
		}
		return ok200(req)
	}}
	rt := &quotaAwareTransport{base: base, format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Auto, PromptCacheKeyMode: llmpolicy.Off}}
	resp, err := rt.RoundTrip(affinityReq(t, "https://tokenhub.tencentmaas.com/v1/chat/completions"))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d, want recovered 200", resp.StatusCode)
	}
	if len(base.calls) != 2 {
		t.Fatalf("calls=%d, want 2 (initial + recovery)", len(base.calls))
	}
	first := base.calls[0].header.Get("X-Session-ID")
	second := base.calls[1].header.Get("X-Session-ID")
	if first != "conv-42" {
		t.Fatalf("first X-Session-ID=%q, want conv-42", first)
	}
	if second == "" || second == first {
		t.Fatalf("recovery X-Session-ID=%q, want a rotated binding", second)
	}
	// A later attempt for the same session reuses the rotated binding.
	if _, err := rt.RoundTrip(affinityReq(t, "https://tokenhub.tencentmaas.com/v1/chat/completions")); err != nil {
		t.Fatalf("RoundTrip 2: %v", err)
	}
	if got := base.calls[2].header.Get("X-Session-ID"); got != second {
		t.Fatalf("reused binding=%q, want %q", got, second)
	}
}

func TestAffinityRecoveryOffLeaves410(t *testing.T) {
	base := &recordingRT{respond: func(int, *http.Request) *http.Response {
		return &http.Response{StatusCode: 410, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"code":410001}`))}
	}}
	rt := &quotaAwareTransport{base: base, format: "openai", options: llmpolicy.Options{SessionHeaderMode: llmpolicy.Auto, SessionRecoveryMode: llmpolicy.Off, PromptCacheKeyMode: llmpolicy.Off}}
	resp, err := rt.RoundTrip(affinityReq(t, "https://tokenhub.tencentmaas.com/v1/chat/completions"))
	if err != nil {
		t.Fatalf("RoundTrip: %v", err)
	}
	if resp.StatusCode != 410 || len(base.calls) != 1 {
		t.Fatalf("status=%d calls=%d, want untouched 410 with 1 call", resp.StatusCode, len(base.calls))
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != `{"code":410001}` {
		t.Fatalf("410 body=%q, want preserved verbatim", body)
	}
}
