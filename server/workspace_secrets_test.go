package server

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// H1 regression tests: the workspace root is the data dir (s.m.dir), so the
// platform's signing keys, master key, .env and control-plane stores sit beside
// ordinary explorer-visible files. wsResolve must deny them, wsList must hide
// them, and every handler (list/read/write/mkdir/delete/download/upload) must
// go through that policy.

func wsWriteFixtureFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// wsSecretFixtureEntries mirrors the platform-owned entries a real data dir has
// beside explorer-visible workspace files: the JWT key dir, the root master key,
// .env and the control-plane stores.
var wsSecretFixtureEntries = []string{
	".keys/jwt.key",
	".keys/master.key",
	"master.key",
	"jwt.key",
	".env",
	"transcripts/exp1-worker.jsonl",
	"imports/pasted.txt",
	"archives/tasks/task-1-1.tar.zst",
	"backups/db.dump",
	"blobs/aa/snap.bin",
	"mcp/servers.json",
	"browser-profiles/prof/Cookies",
	"evidence/blobs/snap.bin",
	"traffic/traffic.db",
}

func seedWsSecretFixture(t *testing.T, root string) {
	t.Helper()
	for _, rel := range wsSecretFixtureEntries {
		wsWriteFixtureFile(t, filepath.Join(root, filepath.FromSlash(rel)), "platform-secret-canary")
	}
}

// TestWsResolveDeniesSecretsAndControlPlanePaths pins the deny policy itself.
// Traversal spellings are cleaned before the check, case variants must be
// denied regardless of filesystem case-sensitivity, and ordinary workspace
// files plus data/tasks behavior must stay intact.
func TestWsResolveDeniesSecretsAndControlPlanePaths(t *testing.T) {
	root := t.TempDir()
	seedWsSecretFixture(t, root)
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	wsWriteFixtureFile(t, filepath.Join(root, "tasks", "42", "notes.txt"), "task note")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "tasks", "42", "report.json"), "{}")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "preview", "out.md"), "# preview")
	s := wsTestServer(root)

	denied := []string{
		".keys", ".keys/", ".keys/jwt.key", ".keys/master.key",
		"master.key", "jwt.key", ".env",
		"transcripts", "transcripts/exp1-worker.jsonl",
		"imports", "imports/pasted.txt",
		"archives", "archives/tasks/task-1-1.tar.zst",
		"backups", "backups/db.dump",
		"blobs", "blobs/aa/snap.bin",
		"mcp", "mcp/servers.json",
		"browser-profiles", "browser-profiles/prof/Cookies",
		"evidence", "evidence/blobs/snap.bin",
		"traffic", "traffic/traffic.db",
		".hidden", ".hidden/notes.txt", ".delete-staging/task-1/x",
		"private.key", "server.pem", "store.p12", "client.pfx",
		"master.key.bak", "jwt.key.old",
		// Cleaned/traversal spellings collapse to a denied root.
		"./master.key", "//.keys/jwt.key", " .keys/jwt.key",
		"tasks/../master.key", "data/tasks/../../.keys/jwt.key",
		"data/tasks/../../.env", "data/./protected/tasks/42/js/x.js",
		// Case aliases (the same inode on a case-insensitive filesystem).
		".KEYS/jwt.key", "MASTER.KEY", "Transcripts/exp1-worker.jsonl",
		"Data/Protected/tasks/42/js/x.js",
	}
	for _, rel := range denied {
		if abs, ok := s.wsResolve(rel); ok {
			t.Errorf("wsResolve(%q) = %q, true; want denied", rel, abs)
		}
	}

	for _, rel := range []string{
		"", ".", "notes.txt", "tasks", "tasks/42/notes.txt",
		"data", "data/tasks", "data/tasks/42/report.json", "data/preview/out.md",
	} {
		if _, ok := s.wsResolve(rel); !ok {
			t.Errorf("wsResolve(%q) = false; want ordinary workspace path allowed", rel)
		}
	}
}

// TestWsResolveDeniesSymlinkAliasesOfDeniedPaths covers the "symlink alias"
// half of the finding: a link planted in the workspace is judged by its real
// target, not its own spelling. This includes links to the key dir, key files
// and control-plane dirs, links that stay dangling until a later write creates
// their target, and a dangling link to a file outside the work dir.
func TestWsResolveDeniesSymlinkAliasesOfDeniedPaths(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	for _, rel := range []string{
		".keys/jwt.key", "master.key", ".env", "transcripts/exp1.jsonl",
		"imports/pasted.txt", "browser-profiles/prof/Cookies",
	} {
		wsWriteFixtureFile(t, filepath.Join(root, filepath.FromSlash(rel)), "platform-secret-canary")
	}
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	wsWriteFixtureFile(t, filepath.Join(root, "work", "inside.txt"), "hello")

	links := map[string]string{
		"jwt-link":         filepath.Join(".keys", "jwt.key"),
		"keys-link":        ".keys",
		"master-link":      "master.key",
		"chain-link":       "master-link",
		"env-link":         ".env",
		"transcripts-link": "transcripts",
		"imports-link":     "imports",
		"profiles-link":    "browser-profiles",
		"work/keys-link":   filepath.Join("..", ".keys"),
		"work/jwt-link":    filepath.Join("..", ".keys", "jwt.key"),
		// Dangling links whose target is a denied path: a later write through the
		// link must not be allowed to create the target.
		"future-key":           filepath.Join(".keys", "future.key"),
		"future-protected.js":  filepath.Join("data", "protected", "tasks", "9", "js", "future.js"),
		"future-protected-dir": filepath.Join("data", "protected", "tasks", "9"),
		// A dangling link to a missing file outside the work dir must not turn
		// wsWrite into an arbitrary-file create.
		"escape-new.txt": filepath.Join(outside, "created-by-write.txt"),
	}
	for link, target := range links {
		if err := os.Symlink(target, filepath.Join(root, filepath.FromSlash(link))); err != nil {
			t.Fatalf("symlink %s -> %s: %v", link, target, err)
		}
	}
	if err := os.Symlink("inside.txt", filepath.Join(root, "work", "inside-link.txt")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)

	for _, rel := range []string{
		"jwt-link", "keys-link", "keys-link/jwt.key", "master-link", "chain-link",
		"env-link", "transcripts-link/exp1.jsonl", "imports-link/pasted.txt",
		"profiles-link/prof/Cookies", "work/keys-link/jwt.key", "work/jwt-link",
		"future-key", "future-protected.js", "future-protected-dir/new.js",
		"escape-new.txt",
	} {
		if abs, ok := s.wsResolve(rel); ok {
			t.Errorf("wsResolve(%q) = %q, true; want symlink alias denied", rel, abs)
		}
	}
	if _, ok := s.wsResolve("work/inside-link.txt"); !ok {
		t.Error("an ordinary symlink staying inside the workspace was rejected")
	}

	// HTTP handlers must apply the same policy to alias paths, not just wsResolve.
	for _, rel := range []string{"jwt-link", "master-link", "transcripts-link/exp1.jsonl", "keys-link/jwt.key"} {
		if rec := wsPostJSON(t, s.wsWrite, "/api/workspace/write", map[string]string{"path": rel, "content": "pwned"}); rec.Code != http.StatusBadRequest {
			t.Errorf("wsWrite(%q) via symlink alias = %d, want 400", rel, rec.Code)
		}
		req := httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(rel), nil)
		rec := httptest.NewRecorder()
		s.wsRead(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsRead(%q) via symlink alias = %d, want 400", rel, rec.Code)
		}
		req = httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(rel), nil)
		rec = httptest.NewRecorder()
		s.wsDelete(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsDelete(%q) via symlink alias = %d, want 400", rel, rec.Code)
		}
	}
	if got, err := os.ReadFile(filepath.Join(root, ".keys", "jwt.key")); err != nil || string(got) != "platform-secret-canary" {
		t.Fatalf("jwt.key changed through a symlink alias: %q, %v", got, err)
	}
	if got, err := os.ReadFile(filepath.Join(root, "master.key")); err != nil || string(got) != "platform-secret-canary" {
		t.Fatalf("master.key changed through a symlink alias: %q, %v", got, err)
	}

	body, err := json.Marshal(map[string]string{"path": "escape-new.txt", "content": "escaped"})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/workspace/write", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	s.wsWrite(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("wsWrite through a dangling outside symlink = %d, want 400", rec.Code)
	}
	if _, err := os.Stat(filepath.Join(outside, "created-by-write.txt")); !os.IsNotExist(err) {
		t.Fatalf("a workspace write followed a dangling symlink outside the root: %v", err)
	}
}

func wsListedNames(t *testing.T, s *Server, path string) []string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/workspace/list?path="+url.QueryEscape(path), nil)
	rec := httptest.NewRecorder()
	s.wsList(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("wsList(%q) = %d %s", path, rec.Code, rec.Body.String())
	}
	var out struct {
		Path    string    `json:"path"`
		Entries []wsEntry `json:"entries"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode wsList(%q): %v", path, err)
	}
	names := make([]string, 0, len(out.Entries))
	for _, entry := range out.Entries {
		names = append(names, entry.Name)
	}
	sort.Strings(names)
	return names
}

// TestWsListFiltersDeniedChildren proves listings do not merely return 400 when
// asked for a denied path: they must omit denied children (and symlink aliases
// to them), including data/protected under the otherwise allowed data dir.
func TestWsListFiltersDeniedChildren(t *testing.T) {
	root := t.TempDir()
	seedWsSecretFixture(t, root)
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	wsWriteFixtureFile(t, filepath.Join(root, "tasks", "42", "report.md"), "# task")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "tasks", "42", "scan.txt"), "scan")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "protected", "tasks", "42", "js", "x.js"), "SECRET")
	if err := os.Symlink(".keys", filepath.Join(root, "keys-link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(".keys", "jwt.key"), filepath.Join(root, "jwt-link")); err != nil {
		t.Fatal(err)
	}

	s := wsTestServer(root)
	if got := wsListedNames(t, s, ""); strings.Join(got, ",") != "data,notes.txt,tasks" {
		t.Fatalf("root listing = %v, want only [data notes.txt tasks]", got)
	}
	if got := wsListedNames(t, s, "data"); strings.Join(got, ",") != "tasks" {
		t.Fatalf("data listing = %v, want only [tasks] (data/protected must be hidden)", got)
	}
	for _, path := range []string{".keys", "transcripts", "master.key", ".env", "data/protected", "imports", "keys-link"} {
		req := httptest.NewRequest(http.MethodGet, "/api/workspace/list?path="+url.QueryEscape(path), nil)
		rec := httptest.NewRecorder()
		s.wsList(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsList(%q) = %d, want 400", path, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/workspace/read?path=notes.txt", nil)
	rec := httptest.NewRecorder()
	s.wsRead(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ordinary workspace read = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// TestWsListFiltersDeniedChildrenThroughAliases covers listing a directory that
// was reached through a symlink: the child spelling is then under the alias, so
// only resolving the child catches a denied real target like data/protected.
func TestWsListFiltersDeniedChildrenThroughAliases(t *testing.T) {
	root := t.TempDir()
	wsWriteFixtureFile(t, filepath.Join(root, "data", "protected", "tasks", "7", "js", "x.js"), "SECRET")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "tasks", "7", "report.md"), "report")
	wsWriteFixtureFile(t, filepath.Join(root, ".keys", "jwt.key"), "canary")
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	if err := os.Symlink(".", filepath.Join(root, "rootlink")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("data", filepath.Join(root, "data-link")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)

	if got := wsListedNames(t, s, "rootlink"); strings.Join(got, ",") != "data,data-link,notes.txt,rootlink" {
		t.Fatalf("rootlink listing = %v, want [data data-link notes.txt rootlink]", got)
	}
	for _, alias := range []string{"data-link", "rootlink/data"} {
		if got := wsListedNames(t, s, alias); strings.Join(got, ",") != "tasks" {
			t.Fatalf("%s listing = %v, want only [tasks]", alias, got)
		}
	}
}

func wsPostJSON(t *testing.T, handler func(http.ResponseWriter, *http.Request), target string, payload any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, target, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

// TestWorkspaceMutationEndpointsRefuseDeniedPaths exercises write, mkdir, delete,
// read and download against the protected roots and their key files. No handler
// may return a success code or mutate a canary; ordinary edits must still work.
func TestWorkspaceMutationEndpointsRefuseDeniedPaths(t *testing.T) {
	root := t.TempDir()
	canaries := map[string]string{
		".keys/jwt.key":                 "jwt-key-canary",
		"master.key":                    "master-key-canary",
		".env":                          "env-canary",
		"transcripts/exp1-worker.jsonl": "transcript-canary",
	}
	for rel, body := range canaries {
		wsWriteFixtureFile(t, filepath.Join(root, filepath.FromSlash(rel)), body)
	}
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	s := wsTestServer(root)

	denied := []string{
		".keys/jwt.key", ".keys", "master.key", ".env", "jwt.key",
		"transcripts/exp1-worker.jsonl", "imports/new.txt", "archives/tasks/x",
		"backups/x", "blobs/x", "mcp/x", "browser-profiles/x", "evidence/x",
		"traffic/x", "data/protected/tasks/1/x.js",
		".hidden/x",
	}
	for _, rel := range denied {
		if rec := wsPostJSON(t, s.wsWrite, "/api/workspace/write", map[string]string{"path": rel, "content": "pwned"}); rec.Code != http.StatusBadRequest {
			t.Errorf("wsWrite(%q) = %d, want 400", rel, rec.Code)
		}
		if rec := wsPostJSON(t, s.wsMkdir, "/api/workspace/mkdir", map[string]string{"path": rel}); rec.Code != http.StatusBadRequest {
			t.Errorf("wsMkdir(%q) = %d, want 400", rel, rec.Code)
		}
		req := httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(rel), nil)
		rec := httptest.NewRecorder()
		s.wsDelete(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsDelete(%q) = %d, want 400", rel, rec.Code)
		}
		req = httptest.NewRequest(http.MethodGet, "/api/workspace/read?path="+url.QueryEscape(rel), nil)
		rec = httptest.NewRecorder()
		s.wsRead(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsRead(%q) = %d, want 400", rel, rec.Code)
		}
		req = httptest.NewRequest(http.MethodGet, "/api/workspace/download?path="+url.QueryEscape(rel), nil)
		rec = httptest.NewRecorder()
		s.wsDownload(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsDownload(%q) = %d, want 400", rel, rec.Code)
		}
	}
	for rel, want := range canaries {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || string(got) != want {
			t.Errorf("canary %s = %q, %v; want unchanged %q", rel, got, err, want)
		}
	}
	for _, rel := range []string{
		"imports/new.txt", "archives/tasks/x", "backups/x", "blobs/x", "mcp/x",
		"browser-profiles/x", "evidence/x", "traffic/x",
		".hidden/x",
	} {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); !os.IsNotExist(err) {
			t.Errorf("denied path %s exists after refused write/mkdir (err=%v)", rel, err)
		}
	}

	// Ordinary workspace mutations and data/tasks stay available.
	if rec := wsPostJSON(t, s.wsWrite, "/api/workspace/write", map[string]string{"path": "notes.txt", "content": "updated"}); rec.Code != http.StatusOK {
		t.Fatalf("ordinary write = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "notes.txt")); err != nil || string(got) != "updated" {
		t.Fatalf("ordinary write did not persist: %q, %v", got, err)
	}
	if rec := wsPostJSON(t, s.wsWrite, "/api/workspace/write", map[string]string{"path": "data/tasks/42/report.json", "content": "{}"}); rec.Code != http.StatusOK {
		t.Fatalf("data/tasks write = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if rec := wsPostJSON(t, s.wsMkdir, "/api/workspace/mkdir", map[string]string{"path": "work/sub"}); rec.Code != http.StatusOK {
		t.Fatalf("ordinary mkdir = %d %s, want 200", rec.Code, rec.Body.String())
	}
	req := httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path=work/sub", nil)
	rec := httptest.NewRecorder()
	s.wsDelete(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ordinary delete = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

// TestWorkspaceDeleteRefusesAncestorsOfDeniedPaths: denying the entry itself is
// not enough if deleting an allowed parent (data) or a symlink alias of it takes
// data/protected with it.
func TestWorkspaceDeleteRefusesAncestorsOfDeniedPaths(t *testing.T) {
	root := t.TempDir()
	wsWriteFixtureFile(t, filepath.Join(root, "data", "protected", "tasks", "7", "js", "x.js"), "SECRET")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "tasks", "7", "report.md"), "report")
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	if err := os.Symlink(".", filepath.Join(root, "rootlink")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)

	for _, rel := range []string{"data", "rootlink/data", "rootlink", "data/."} {
		req := httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path="+url.QueryEscape(rel), nil)
		rec := httptest.NewRecorder()
		s.wsDelete(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("wsDelete(%q) = %d %s, want 400", rel, rec.Code, rec.Body.String())
		}
	}
	if _, err := os.Stat(filepath.Join(root, "data", "protected", "tasks", "7", "js", "x.js")); err != nil {
		t.Fatalf("protected artifact was removed through an ancestor delete: %v", err)
	}

	// Ordinary deletes under data/tasks still work.
	req := httptest.NewRequest(http.MethodDelete, "/api/workspace/delete?path=data/tasks/7/report.md", nil)
	rec := httptest.NewRecorder()
	s.wsDelete(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("ordinary data/tasks delete = %d %s, want 200", rec.Code, rec.Body.String())
	}
}

func wsMultipartUpload(t *testing.T, s *Server, dir, name, content string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := part.Write([]byte(content)); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/workspace/upload?path="+url.QueryEscape(dir), &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	s.wsUpload(rec, req)
	return rec
}

// TestWorkspaceUploadRefusesDeniedTargets covers the upload half: a denied
// destination directory, a denied file name dropped at the root, and a denied
// name that resolves under an allowed directory all have to be refused.
func TestWorkspaceUploadRefusesDeniedTargets(t *testing.T) {
	root := t.TempDir()
	canaries := map[string]string{
		".keys/jwt.key": "jwt-key-canary",
		"master.key":    "master-key-canary",
		".env":          "env-canary",
	}
	for rel, body := range canaries {
		wsWriteFixtureFile(t, filepath.Join(root, filepath.FromSlash(rel)), body)
	}
	wsWriteFixtureFile(t, filepath.Join(root, "notes.txt"), "hello")
	wsWriteFixtureFile(t, filepath.Join(root, "tasks", "42", "placeholder.txt"), "x")
	wsWriteFixtureFile(t, filepath.Join(root, "data", "tasks", "42", "placeholder.txt"), "x")
	if err := os.MkdirAll(filepath.Join(root, "data"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(".keys", filepath.Join(root, "keys-link")); err != nil {
		t.Fatal(err)
	}
	s := wsTestServer(root)

	for _, dir := range []string{".keys", "keys-link", "transcripts", "imports", "data/protected", "archives", "browser-profiles"} {
		if rec := wsMultipartUpload(t, s, dir, "uploaded.txt", "pwned"); rec.Code != http.StatusBadRequest {
			t.Errorf("wsUpload into %q = %d %s, want 400", dir, rec.Code, rec.Body.String())
		}
	}
	for _, name := range []string{"master.key", "jwt.key", ".env", "private.key", "server.pem"} {
		if rec := wsMultipartUpload(t, s, "", name, "pwned"); rec.Code != http.StatusBadRequest {
			t.Errorf("wsUpload %q into the root = %d %s, want 400", name, rec.Code, rec.Body.String())
		}
	}
	// "data" is allowed as a directory, but a filename that lands on a denied
	// child (data/protected) is not.
	if rec := wsMultipartUpload(t, s, "data", "protected", "pwned"); rec.Code != http.StatusBadRequest {
		t.Errorf("wsUpload data/protected = %d %s, want 400", rec.Code, rec.Body.String())
	}
	for rel, want := range canaries {
		got, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
		if err != nil || string(got) != want {
			t.Errorf("canary %s = %q, %v; want unchanged %q", rel, got, err, want)
		}
	}

	// Uploads into ordinary workspace directories still work.
	if rec := wsMultipartUpload(t, s, "tasks/42", "artifact.txt", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("ordinary upload = %d %s, want 200", rec.Code, rec.Body.String())
	}
	if got, err := os.ReadFile(filepath.Join(root, "tasks", "42", "artifact.txt")); err != nil || string(got) != "ok" {
		t.Fatalf("ordinary upload did not persist: %q, %v", got, err)
	}
	if rec := wsMultipartUpload(t, s, "data/tasks/42", "artifact.txt", "ok"); rec.Code != http.StatusOK {
		t.Fatalf("data/tasks upload = %d %s, want 200", rec.Code, rec.Body.String())
	}
}
