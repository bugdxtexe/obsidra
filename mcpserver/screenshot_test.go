package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

type screenshotStubBackend struct {
	fakeBackend
	gotReq EvidenceScreenshotRequest
}

func (b *screenshotStubBackend) RenderEvidenceScreenshot(_ context.Context, req EvidenceScreenshotRequest) ([]byte, map[string]any, error) {
	b.gotReq = req
	return []byte("\x89PNG\r\n\x1a\nfake-png-bytes"), map[string]any{"bytes": 22, "api_url": "/api/exploration/findings/9/traffic/3/screenshot"}, nil
}

func TestMCPScreenshotEvidenceReturnsInlineImageAndTextBlocks(t *testing.T) {
	backend := &screenshotStubBackend{}
	h := New(backend, func(*http.Request) (map[Scope]bool, error) {
		// IN-7: screenshot_evidence now requires the dedicated evidence_read
		// scope, not plain read.
		return map[Scope]bool{ScopeEvidenceRead: true}, nil
	}, "obsidra", "test")

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"screenshot_evidence","arguments":{"finding_id":9,"binding_id":3,"layout":"stacked","width_mode":"a4","redact":true,"redact_mode":"blur","highlight":["victim@test"]}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Result struct {
			Content []toolContent `json:"content"`
			IsError bool          `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.Result.IsError || len(resp.Result.Content) != 2 {
		t.Fatalf("unexpected result: %+v", resp.Result)
	}
	img := resp.Result.Content[0]
	if img.Type != "image" || img.MimeType != "image/png" {
		t.Fatalf("expected inline image/png block, got %+v", img)
	}
	decoded, err := base64.StdEncoding.DecodeString(img.Data)
	if err != nil || string(decoded[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("decoded image data invalid: err=%v len=%d", err, len(decoded))
	}
	if backend.gotReq.FindingID != 9 || backend.gotReq.BindingID != 3 || backend.gotReq.Layout != "stacked" || backend.gotReq.WidthMode != "a4" || !backend.gotReq.Redact {
		t.Fatalf("unexpected backend request: %+v", backend.gotReq)
	}
}

// Explicit redact:false with no redact_mode must reach the backend as an
// honoured opt-out (mode "off"), not fall back to the GD-16 omitted default.
func TestMCPScreenshotExplicitRedactFalseEncodesOff(t *testing.T) {
	backend := &screenshotStubBackend{}
	h := New(backend, func(*http.Request) (map[Scope]bool, error) {
		return map[Scope]bool{ScopeEvidenceRead: true}, nil
	}, "obsidra", "test")

	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"screenshot_evidence","arguments":{"finding_id":9,"binding_id":3,"redact":false}}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBufferString(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d body=%s", rec.Code, rec.Body.String())
	}
	if backend.gotReq.Redact || backend.gotReq.RedactMode != "off" {
		t.Fatalf("explicit redact:false must encode mode off, got %+v", backend.gotReq)
	}
}
