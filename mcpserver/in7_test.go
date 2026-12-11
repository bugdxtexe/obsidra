package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type in7StubBackend struct {
	fakeBackend
	gotReq   EvidenceScreenshotRequest
	gotCtx   context.Context
	rendered bool
}

func (b *in7StubBackend) RenderEvidenceScreenshot(ctx context.Context, req EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	b.rendered = true
	b.gotCtx = ctx
	b.gotReq = req
	return []byte("\x89PNG\r\n\x1a\nfake"), map[string]any{"bytes": 12}, nil
}

func in7Handler(t *testing.T, backend Backend, scopes map[Scope]bool) *Handler {
	t.Helper()
	return New(backend, func(*http.Request) (map[Scope]bool, error) {
		return scopes, nil
	}, "obsidra", "test")
}

func in7Call(t *testing.T, h *Handler, method string, params string) map[string]any {
	t.Helper()
	body := `{"jsonrpc":"2.0","id":1,"method":"` + method + `","params":` + params + `}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v (%s)", err, rec.Body.String())
	}
	return resp
}

// IN-7: screenshot_evidence requires the dedicated evidence_read scope — a
// plain read token must not even SEE it in tools/list, let alone call it.
func TestScreenshotEvidenceRequiresEvidenceReadScope(t *testing.T) {
	backend := &in7StubBackend{}
	h := in7Handler(t, backend, map[Scope]bool{ScopeRead: true})

	list := in7Call(t, h, "tools/list", `{}`)
	raw, _ := json.Marshal(list)
	if strings.Contains(string(raw), "screenshot_evidence") {
		t.Fatalf("read-scope tools/list leaked screenshot_evidence: %s", raw)
	}

	call := in7Call(t, h, "tools/call", `{"name":"screenshot_evidence","arguments":{"finding_id":9}}`)
	raw, _ = json.Marshal(call)
	if !strings.Contains(string(raw), "evidence_read") {
		t.Fatalf("read-scope call should name the evidence_read scope: %s", raw)
	}
	if backend.rendered {
		t.Fatal("read-scope token rendered a screenshot")
	}
}

// IN-7: an evidence_read token sees and calls the tool; the backend receives
// the caller's scopes via ctx; Redact defaults TRUE when the argument is
// omitted, and an explicit false is honoured.
func TestScreenshotEvidenceScopeCtxAndRedactDefault(t *testing.T) {
	backend := &in7StubBackend{}
	h := in7Handler(t, backend, map[Scope]bool{ScopeEvidenceRead: true})

	list := in7Call(t, h, "tools/list", `{}`)
	raw, _ := json.Marshal(list)
	if !strings.Contains(string(raw), "screenshot_evidence") {
		t.Fatalf("evidence_read tools/list missing screenshot_evidence: %s", raw)
	}

	in7Call(t, h, "tools/call", `{"name":"screenshot_evidence","arguments":{"finding_id":9}}`)
	if !backend.rendered {
		t.Fatal("evidence_read token did not render")
	}
	if !backend.gotReq.Redact {
		t.Fatal("redact must default TRUE when omitted")
	}
	if scopes := ScopesFrom(backend.gotCtx); !scopes[ScopeEvidenceRead] {
		t.Fatalf("backend ctx scopes = %v, want evidence_read propagated", scopes)
	}

	in7Call(t, h, "tools/call", `{"name":"screenshot_evidence","arguments":{"finding_id":9,"redact":false}}`)
	if backend.gotReq.Redact {
		t.Fatal("explicit redact:false must be honoured for an evidence-scoped caller")
	}

	in7Call(t, h, "tools/call", `{"name":"screenshot_evidence","arguments":{"finding_id":9,"redact":true}}`)
	if !backend.gotReq.Redact {
		t.Fatal("explicit redact:true must reach the backend")
	}
}
