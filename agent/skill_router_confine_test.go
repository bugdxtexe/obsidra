package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSkillRouterConfinedSKILLMD(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "skills")
	outside := filepath.Join(base, "outside")
	for _, d := range []string{root, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret.md")
	if err := os.WriteFile(secret, []byte("---\nname: leaked\ndescription: secret token\n---\nSECRET_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	write := func(slug, body string) {
		t.Helper()
		dir := filepath.Join(root, slug)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("good-skill", "---\nname: good-skill\ndescription: good token\n---\nGOOD_BODY\n")

	// SKILL.md symlink staying inside its own skill directory: allowed.
	inDir := filepath.Join(root, "inlink-skill")
	if err := os.MkdirAll(inDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inDir, "real.md"), []byte("---\nname: inlink-skill\ndescription: inside token\n---\nINLINK_BODY\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.md", filepath.Join(inDir, "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	// SKILL.md symlink escaping the skill catalog: refused.
	evilDir := filepath.Join(root, "evil-skill")
	if err := os.MkdirAll(evilDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(evilDir, "SKILL.md")); err != nil {
		t.Fatal(err)
	}

	if got := loadSkillDigest(root, "evil-skill", 1200); got != "" || strings.Contains(got, "SECRET_BODY") {
		t.Fatalf("loadSkillDigest followed escaping symlink: %q", got)
	}
	if got := loadSkillDigest(root, "good-skill", 1200); !strings.Contains(got, "GOOD_BODY") {
		t.Fatalf("loadSkillDigest lost regular skill: %q", got)
	}
	if got := loadSkillDigest(root, "inlink-skill", 1200); !strings.Contains(got, "INLINK_BODY") {
		t.Fatalf("loadSkillDigest refused in-root symlink: %q", got)
	}

	idx := loadSkillCatalogIndex(root)
	slugs := map[string]bool{}
	for _, m := range idx {
		slugs[m.Slug] = true
		if strings.Contains(m.Haystack, "secret") && m.Slug == "evil-skill" {
			t.Fatalf("catalog index leaked escaping SKILL.md: %+v", m)
		}
	}
	if slugs["evil-skill"] {
		t.Fatalf("catalog index included escaping skill: %v", slugs)
	}
	if !slugs["good-skill"] || !slugs["inlink-skill"] {
		t.Fatalf("catalog index missing legit skills: %v", slugs)
	}
}
