package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustSymlink(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Fatalf("symlink %q -> %q: %v", newname, oldname, err)
	}
}

func TestLoadSkillsConfinedSymlinks(t *testing.T) {
	base := t.TempDir()
	skillDir := filepath.Join(base, "skills")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	outsideMD := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(outsideMD, []byte("---\nname: leaked\ndescription: secret desc\n---\nSECRET_INSTRUCTIONS\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1. Valid regular skill.
	goodDir := filepath.Join(skillDir, "good-skill")
	if err := os.MkdirAll(goodDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(goodDir, "SKILL.md"), []byte("---\nname: good-skill\ndescription: ok\n---\nGOOD_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Skill whose SKILL.md is an in-skill symlink staying inside its directory.
	inLinkDir := filepath.Join(skillDir, "inlink-skill")
	if err := os.MkdirAll(inLinkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inLinkDir, "real.md"), []byte("---\nname: inlink-skill\ndescription: inside link\n---\nINLINK_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "real.md", filepath.Join(inLinkDir, "SKILL.md"))

	// 3. Skill whose SKILL.md is a symlink pointing outside skillDir.
	evilDir := filepath.Join(skillDir, "evil-skill")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outsideMD, filepath.Join(evilDir, "SKILL.md"))

	// 4. Skill whose SKILL.md is a relative ".." symlink escaping outside skillDir.
	relEscapeDir := filepath.Join(skillDir, "rel-escape-skill")
	if err := os.MkdirAll(relEscapeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join("..", "..", "outside", "secret.md"), filepath.Join(relEscapeDir, "SKILL.md"))

	// 5. Skill whose SKILL.md is a broken symlink.
	brokenDir := filepath.Join(skillDir, "broken-skill")
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, filepath.Join(outside, "missing.md"), filepath.Join(brokenDir, "SKILL.md"))

	// 6. Skill whose SKILL.md is a symlink loop.
	loopDir := filepath.Join(skillDir, "loop-skill")
	if err := os.MkdirAll(loopDir, 0o755); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, "loop-b.md", filepath.Join(loopDir, "SKILL.md"))
	mustSymlink(t, "SKILL.md", filepath.Join(loopDir, "loop-b.md"))

	// 7. Bare .md symlink at top level pointing outside.
	mustSymlink(t, outsideMD, filepath.Join(skillDir, "bare-evil.md"))

	reg, err := loadSkillsConfined(skillDir)
	if err != nil {
		t.Fatalf("loadSkillsConfined: %v", err)
	}

	// Valid skills (regular + in-skill symlink) must still load with original Dir restored.
	good, ok := reg.Get("good-skill")
	if !ok || !strings.Contains(good.Instructions, "GOOD_BODY") {
		t.Fatalf("good-skill not loaded properly: ok=%v skill=%+v", ok, good)
	}
	if good.Dir != goodDir {
		t.Fatalf("good-skill Dir = %q, want %q", good.Dir, goodDir)
	}
	inlink, ok := reg.Get("inlink-skill")
	if !ok || !strings.Contains(inlink.Instructions, "INLINK_BODY") {
		t.Fatalf("inlink-skill not loaded properly: ok=%v skill=%+v", ok, inlink)
	}
	if inlink.Dir != inLinkDir {
		t.Fatalf("inlink-skill Dir = %q, want %q", inlink.Dir, inLinkDir)
	}

	// Escaping, broken, and looping skills must NOT be loaded.
	for _, sk := range reg.List() {
		if strings.Contains(sk.Instructions, "SECRET_INSTRUCTIONS") || sk.Name == "leaked" || sk.Name == "evil-skill" || sk.Name == "rel-escape-skill" || sk.Name == "broken-skill" || sk.Name == "loop-skill" || sk.Name == "bare-evil" {
			t.Fatalf("unsafe skill leaked into registry: %+v", sk)
		}
	}

	// fsListSkills must not expose metadata from escaping SKILL.md symlinks.
	s := &Server{skillDir: skillDir, m: &Manager{}}
	req := httptest.NewRequest(http.MethodGet, "/api/skills", nil)
	rr := httptest.NewRecorder()
	s.fsListSkills(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("fsListSkills = %d (%s), want 200", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Body.String(), "secret desc") || strings.Contains(rr.Body.String(), "SECRET_INSTRUCTIONS") {
		t.Fatalf("fsListSkills leaked outside skill metadata: %s", rr.Body.String())
	}
}

func TestLoadSkillsConfinedNormalLoad(t *testing.T) {
	skillDir := t.TempDir()
	dir := filepath.Join(skillDir, "plain-skill")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("---\nname: plain-skill\ndescription: plain\n---\nPLAIN_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// Bare .md inside the root is a valid skill shape for the SDK loader.
	if err := os.WriteFile(filepath.Join(skillDir, "bare.md"), []byte("---\nname: bare\ndescription: bare\n---\nBARE_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	reg, err := loadSkillsConfined(skillDir)
	if err != nil {
		t.Fatalf("loadSkillsConfined: %v", err)
	}
	plain, ok := reg.Get("plain-skill")
	if !ok || !strings.Contains(plain.Instructions, "PLAIN_BODY") || plain.Dir != dir {
		t.Fatalf("plain-skill not loaded properly: ok=%v skill=%+v", ok, plain)
	}
	bare, ok := reg.Get("bare")
	if !ok || !strings.Contains(bare.Instructions, "BARE_BODY") {
		t.Fatalf("bare skill not loaded properly: ok=%v skill=%+v", ok, bare)
	}
}
