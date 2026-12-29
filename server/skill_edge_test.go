package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const demoSkillMD = "---\nname: demo-skill\ndescription: Demo skill\n---\n\nDemo body.\n"

func writeSkillFile(t *testing.T, dir, name, rel, content string) {
	t.Helper()
	full := filepath.Join(dir, name, rel)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFsListSkillsSkipsHiddenTempAndMissingSkillMD(t *testing.T) {
	dir := t.TempDir()
	writeSkillFile(t, dir, "real-skill", "SKILL.md", "---\nname: real-skill\ndescription: Real\n---\nbody\n")
	// upload temp dir (hidden) and a directory without SKILL.md must not be listed
	if err := os.MkdirAll(filepath.Join(dir, ".upload-abc"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeSkillFile(t, dir, "no-skill-md", "notes.md", "notes")
	if err := os.MkdirAll(filepath.Join(dir, "._appledouble"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeSkillFile(t, dir, "._appledouble", "SKILL.md", "---\nname: garbage\ndescription: junk\n---\n")
	s := &Server{skillDir: dir, m: &Manager{}}
	rr := httptest.NewRecorder()
	s.fsListSkills(rr, httptest.NewRequest(http.MethodGet, "/api/skills", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("list skills = %d (%s)", rr.Code, rr.Body.String())
	}
	var out struct {
		Skills []skillFileNode `json:"skills"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Skills) != 1 || out.Skills[0].Name != "real-skill" {
		t.Fatalf("listed skills = %+v, want only real-skill", out.Skills)
	}
}

func TestFsWriteFileProtectsSkillMDValidity(t *testing.T) {
	dir := t.TempDir()
	writeSkillFile(t, dir, "demo-skill", "SKILL.md", demoSkillMD)
	s := &Server{skillDir: dir}
	put := func(rel, content string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"content": content})
		req := httptest.NewRequest(http.MethodPut, "/api/skills/demo-skill/files/"+rel, bytes.NewReader(body))
		req.SetPathValue("name", "demo-skill")
		req.SetPathValue("file", rel)
		rr := httptest.NewRecorder()
		s.fsWriteFile(rr, req)
		return rr
	}
	for _, bad := range []string{
		"not frontmatter",
		"---\nname: other-name\ndescription: Demo\n---\nbody\n",
		"---\nname: demo-skill\ndescription: \"\"\n---\nbody\n",
		"---\nname: demo-skill\ndescription: [broken\n---\nbody\n",
	} {
		if rr := put("SKILL.md", bad); rr.Code != http.StatusBadRequest {
			t.Fatalf("invalid SKILL.md write = %d (%s), want 400", rr.Code, rr.Body.String())
		}
	}
	got, _ := os.ReadFile(filepath.Join(dir, "demo-skill", "SKILL.md"))
	if string(got) != demoSkillMD {
		t.Fatalf("invalid writes modified SKILL.md: %q", got)
	}
	updated := "---\nname: demo-skill\ndescription: Demo skill\n---\n\nUpdated instructions.\n"
	if rr := put("SKILL.md", updated); rr.Code != http.StatusOK {
		t.Fatalf("valid SKILL.md write = %d (%s)", rr.Code, rr.Body.String())
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "demo-skill", "SKILL.md")); string(got) != updated {
		t.Fatalf("valid SKILL.md write did not persist: %q", got)
	}
	if rr := put("notes.txt", "free text"); rr.Code != http.StatusOK {
		t.Fatalf("non-SKILL.md write = %d (%s)", rr.Code, rr.Body.String())
	}
}

func TestFsDeletePathRefusesSkillMD(t *testing.T) {
	dir := t.TempDir()
	writeSkillFile(t, dir, "demo-skill", "SKILL.md", demoSkillMD)
	writeSkillFile(t, dir, "demo-skill", "notes.txt", "hi")
	s := &Server{skillDir: dir}
	del := func(rel string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodDelete, "/api/skills/demo-skill/files/"+rel, nil)
		req.SetPathValue("name", "demo-skill")
		req.SetPathValue("file", rel)
		rr := httptest.NewRecorder()
		s.fsDeletePath(rr, req)
		return rr
	}
	if rr := del("SKILL.md"); rr.Code != http.StatusBadRequest {
		t.Fatalf("delete SKILL.md = %d (%s), want 400", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "demo-skill", "SKILL.md")); err != nil {
		t.Fatalf("SKILL.md was deleted: %v", err)
	}
	if rr := del("notes.txt"); rr.Code != http.StatusOK {
		t.Fatalf("delete notes.txt = %d (%s)", rr.Code, rr.Body.String())
	}
}

func uploadZipTo(t *testing.T, s *Server, url, filename string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatal(err)
	}
	mw.Close()
	req := httptest.NewRequest(http.MethodPost, url, &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rr := httptest.NewRecorder()
	s.fsUploadSkill(rr, req)
	return rr
}

func TestUploadSkillOverwriteSwapsAtomicallyAndCleansBackup(t *testing.T) {
	dir := t.TempDir()
	writeSkillFile(t, dir, "demo-skill", "SKILL.md", demoSkillMD)
	writeSkillFile(t, dir, "demo-skill", "old-only.txt", "old")
	s := &Server{skillDir: dir}
	data := buildZip(t,
		zipFile{name: "demo-skill/SKILL.md", body: "---\nname: demo-skill\ndescription: New description\n---\nNew body.\n", method: zip.Deflate},
		zipFile{name: "demo-skill/notes.txt", body: "new", method: zip.Deflate},
	)
	rr := uploadZipTo(t, s, "/api/skills/upload?overwrite=true", "demo-skill.zip", data)
	if rr.Code != http.StatusCreated {
		t.Fatalf("overwrite upload = %d (%s)", rr.Code, rr.Body.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "demo-skill", "notes.txt")); err != nil {
		t.Fatalf("new file missing after overwrite: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "demo-skill", "old-only.txt")); !os.IsNotExist(err) {
		t.Fatalf("old file survived overwrite: %v", err)
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".backup-") {
			t.Fatalf("backup dir left behind: %s", e.Name())
		}
	}
}
