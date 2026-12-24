package server

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCORSMiddlewareAllowsPATCHAndAuthorization(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodOptions, "/api/tasks/1", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	methods := rec.Header().Get("Access-Control-Allow-Methods")
	if !strings.Contains(methods, "PATCH") {
		t.Fatalf("Access-Control-Allow-Methods = %q, want PATCH included", methods)
	}
	headers := rec.Header().Get("Access-Control-Allow-Headers")
	if !strings.Contains(headers, "Authorization") {
		t.Fatalf("Access-Control-Allow-Headers = %q, want Authorization included", headers)
	}
}

func TestStartOOBDNSConcurrentNoRaceOrLeak(t *testing.T) {
	s := &Server{}
	defer s.StopOOBDNS()

	const workers = 8
	var okCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := s.StartOOBDNS("127.0.0.1:0"); err == nil {
				okCount.Add(1)
			}
		}()
	}
	close(start)
	wg.Wait()

	if got := okCount.Load(); got != 1 {
		t.Fatalf("concurrent StartOOBDNS succeeded %d times, want exactly 1", got)
	}
}

func TestNoBuiltInSystemToolsDeferredByDefault(t *testing.T) {
	if names := defaultDeferredSystemToolNames(); len(names) != 0 {
		t.Fatalf("built-in system tools must not be deferred by default, got %v", names)
	}
}

func TestSkillFSConfinementBlocksSymlinksAndOversizedRead(t *testing.T) {
	root := t.TempDir()
	skillDir := filepath.Join(root, "myskill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secretFile := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secretFile, []byte("TOP-SECRET"), 0o644); err != nil {
		t.Fatal(err)
	}
	linkFile := filepath.Join(skillDir, "leak.txt")
	if err := os.Symlink(secretFile, linkFile); err != nil {
		t.Fatal(err)
	}
	linkSubdir := filepath.Join(skillDir, "sub")
	if err := os.Symlink(outside, linkSubdir); err != nil {
		t.Fatal(err)
	}

	s := &Server{skillDir: root}

	// 1. fsReadFile via symlink file -> MUST be refused
	req := httptest.NewRequest(http.MethodGet, "/api/skills/myskill/files/leak.txt", nil)
	req.SetPathValue("name", "myskill")
	req.SetPathValue("file", "leak.txt")
	rec := httptest.NewRecorder()
	s.fsReadFile(rec, req)
	if rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), "TOP-SECRET") {
		t.Fatalf("fsReadFile followed symlink outside skill dir: code=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. fsWriteFile via symlinked subdirectory -> MUST be refused and not write outside
	reqW := httptest.NewRequest(http.MethodPut, "/api/skills/myskill/files/sub/pwn.txt", strings.NewReader(`{"content":"pwned"}`))
	reqW.SetPathValue("name", "myskill")
	reqW.SetPathValue("file", "sub/pwn.txt")
	recW := httptest.NewRecorder()
	s.fsWriteFile(recW, reqW)
	if recW.Code == http.StatusOK {
		t.Fatalf("fsWriteFile wrote through symlink outside skill dir: code=%d body=%s", recW.Code, recW.Body.String())
	}
	if _, err := os.Stat(filepath.Join(outside, "pwn.txt")); err == nil {
		t.Fatal("pwn.txt was created outside skill dir via symlink")
	}

	// 3. fsDeletePath via symlinked subdirectory -> MUST be refused and not delete outside
	reqD := httptest.NewRequest(http.MethodDelete, "/api/skills/myskill/files/sub/secret.txt", nil)
	reqD.SetPathValue("name", "myskill")
	reqD.SetPathValue("file", "sub/secret.txt")
	recD := httptest.NewRecorder()
	s.fsDeletePath(recD, reqD)
	if recD.Code == http.StatusOK {
		t.Fatalf("fsDeletePath deleted through symlink outside skill dir: code=%d body=%s", recD.Code, recD.Body.String())
	}
	if _, err := os.Stat(secretFile); err != nil {
		t.Fatal("outside secret.txt was deleted via symlink")
	}

	// 4. fsReadFile on file > 10 MiB -> MUST be refused (413)
	bigFile := filepath.Join(skillDir, "huge.bin")
	if err := os.WriteFile(bigFile, bytes.Repeat([]byte("A"), (10<<20)+64), 0o644); err != nil {
		t.Fatal(err)
	}
	reqBig := httptest.NewRequest(http.MethodGet, "/api/skills/myskill/files/huge.bin", nil)
	reqBig.SetPathValue("name", "myskill")
	reqBig.SetPathValue("file", "huge.bin")
	recBig := httptest.NewRecorder()
	s.fsReadFile(recBig, reqBig)
	if recBig.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("fsReadFile on >10 MiB file = %d, want 413", recBig.Code)
	}
}

func TestSettingsRoundTripEgressScopeModeAndHackerOneUsername(t *testing.T) {
	s := settingsTestServer(t)

	// Invalid egress_scope_mode -> 400
	if code := putSettingsJSON(t, s, `{"egress_scope_mode":"yolo"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid egress_scope_mode = %d, want 400", code)
	}
	// Invalid hackerone_username -> 400
	if code := putSettingsJSON(t, s, `{"hackerone_username":"bad user;rm"}`); code != http.StatusBadRequest {
		t.Fatalf("invalid hackerone_username = %d, want 400", code)
	}
	// Valid update -> 200 and echoed in getSettings
	if code := putSettingsJSON(t, s, `{"egress_scope_mode":"block","hackerone_username":"researcher_1"}`); code != http.StatusOK {
		t.Fatalf("valid PUT settings = %d, want 200", code)
	}
	got := getSettingsJSON(t, s)
	if got["egress_scope_mode"] != "block" {
		t.Fatalf("egress_scope_mode = %v, want block", got["egress_scope_mode"])
	}
	if got["hackerone_username"] != "researcher_1" {
		t.Fatalf("hackerone_username = %v, want researcher_1", got["hackerone_username"])
	}
	// Reset cleanly
	if code := putSettingsJSON(t, s, `{"egress_scope_mode":"warn","hackerone_username":""}`); code != http.StatusOK {
		t.Fatalf("reset PUT settings = %d, want 200", code)
	}
}

func TestNormalizeSettingsEgressScopeModeAndHackerOneUsername(t *testing.T) {
	if got, err := normalizeEgressScopeMode("BLOCK"); err != nil || got != "block" {
		t.Fatalf("normalizeEgressScopeMode(BLOCK) = (%q, %v)", got, err)
	}
	if got, err := normalizeEgressScopeMode(""); err != nil || got != "warn" {
		t.Fatalf("normalizeEgressScopeMode('') = (%q, %v)", got, err)
	}
	if _, err := normalizeEgressScopeMode("invalid"); err == nil {
		t.Fatal("expected error for invalid egress_scope_mode")
	}
	if got, err := normalizeHackerOneUsernameSetting(" researcher_42 "); err != nil || got != "researcher_42" {
		t.Fatalf("normalizeHackerOneUsernameSetting = (%q, %v)", got, err)
	}
	if got, err := normalizeHackerOneUsernameSetting(""); err != nil || got != "" {
		t.Fatalf("normalizeHackerOneUsernameSetting('') = (%q, %v)", got, err)
	}
	if _, err := normalizeHackerOneUsernameSetting("bad name!"); err == nil {
		t.Fatal("expected error for invalid hackerone_username")
	}
}

func TestHostToolsReturnsNonNilDeferredMapEvenWhenCustomToolsFail(t *testing.T) {
	s := &Server{m: &Manager{dir: t.TempDir()}}
	tools, deferred := s.hostTools()
	if len(tools) == 0 {
		t.Fatal("expected system host tools even when custom tools DB is unavailable")
	}
	if deferred == nil {
		t.Fatal("expected non-nil deferred map even when custom tools fail to load")
	}
}
