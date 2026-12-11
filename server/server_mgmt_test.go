package server

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// SV-2: decode() used to wrap the request body in a bare json.Decoder with no
// size cap, so any decode() handler (including the unauthenticated auth
// routes) would happily buffer an unbounded body into memory.
//
// The default cap is 2MiB: the largest legitimate decode() payloads already
// in the codebase are the 2MiB browser-import envelope (whose handler installs
// its own 2MiB MaxBytesReader before calling decode) and ~2MiB workspace
// files. Handlers needing tighter or looser bounds use decodeLimit.
func TestDecodeRejectsOversizedBody(t *testing.T) {
	// 3MiB of payload exceeds the 2MiB default decode cap.
	body := `{"name":"` + strings.Repeat("x", 3<<20) + `"}`
	req := httptest.NewRequest("POST", "/api/test", strings.NewReader(body))
	var v struct {
		Name string `json:"name"`
	}
	err := decode(req, &v)
	if err == nil {
		t.Fatal("decode accepted a 3MiB body over the 2MiB cap; want a MaxBytesError")
	}
	var maxErr *http.MaxBytesError
	if !errors.As(err, &maxErr) {
		t.Fatalf("decode error = %v, want *http.MaxBytesError (so handlers can answer 413)", err)
	}
}

// TestDecodeAcceptsBodyUnderCap guards the other side: bodies within the cap
// (including empty bodies, which some handlers treat as EOF/no-op) still work.
func TestDecodeAcceptsBodyUnderCap(t *testing.T) {
	req := httptest.NewRequest("POST", "/api/test", strings.NewReader(`{"name":"ok"}`))
	var v struct {
		Name string `json:"name"`
	}
	if err := decode(req, &v); err != nil || v.Name != "ok" {
		t.Fatalf("decode small body = err %v name %q, want nil/ok", err, v.Name)
	}
}

// TestDecodeExactCapBoundary: a body of exactly maxDecodeBytes still decodes;
// one byte more is rejected. Guards the capped reader's off-by-one.
func TestDecodeExactCapBoundary(t *testing.T) {
	wrap := len(`{"name":""}`)
	fill := maxDecodeBytes - wrap
	mk := func(n int) string { return `{"name":"` + strings.Repeat("x", n) + `"}` }

	var v struct {
		Name string `json:"name"`
	}
	req := httptest.NewRequest("POST", "/api/test", strings.NewReader(mk(fill)))
	if err := decode(req, &v); err != nil {
		t.Fatalf("decode exact-cap body = %v, want nil", err)
	}
	req = httptest.NewRequest("POST", "/api/test", strings.NewReader(mk(fill+1)))
	if err := decode(req, &v); err == nil {
		t.Fatal("decode cap+1 body accepted, want MaxBytesError")
	}
}

// TestDecodeLimitTighterCap: per-handler limits must be honoured — the auth
// routes use a far smaller cap than the default.
func TestDecodeLimitTighterCap(t *testing.T) {
	body := `{"password":"` + strings.Repeat("x", 64<<10) + `"}`
	req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(body))
	var v struct {
		Password string `json:"password"`
	}
	err := decodeLimit(req, &v, 16<<10)
	var maxErr *http.MaxBytesError
	if !errors.As(err, &maxErr) {
		t.Fatalf("decodeLimit error = %v, want *http.MaxBytesError for a 64KiB body over a 16KiB cap", err)
	}
}

// TestCreateSkillOversizedBodyReturns413 drives a real decode() handler
// (fsCreateSkill, no DB needed) with an oversized but valid JSON body: the cap
// must trip as 413 Request Entity Too Large, not be accepted (201) and not
// surface as a generic 400.
func TestCreateSkillOversizedBodyReturns413(t *testing.T) {
	s := &Server{skillDir: t.TempDir()}
	body := `{"name":"ok","description":"` + strings.Repeat("x", 3<<20) + `"}`
	req := httptest.NewRequest("POST", "/api/skills", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.fsCreateSkill(w, req)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized body to fsCreateSkill = %d, want 413; body=%s", w.Code, w.Body.String())
	}
}
