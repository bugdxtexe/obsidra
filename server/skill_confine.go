package server

import (
	"os"
	"path/filepath"
	"strings"

	"obsidra-sdk/skill"
	"obsidra/pathguard"
)

// loadSkillsConfined loads skills from dir using skill.LoadDir while refusing
// to follow symlinks whose real target leaves dir (or leaves its skill
// subdirectory for <dir>/<name>/SKILL.md). Symlinks whose resolved target
// stays inside the confining root are permitted.
func loadSkillsConfined(dir string) (*skill.Registry, error) {
	realRoot, err := pathguard.ResolveRealRoot(dir)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(realRoot)
	if err != nil {
		return nil, err
	}

	type safeEntry struct {
		isDir      bool
		entryName  string
		sourcePath string
	}

	hasUnsafe := false
	var safe []safeEntry

	for _, e := range entries {
		name := e.Name()
		switch {
		case e.IsDir():
			// os.ReadDir reports e.IsDir() == false for symlinks, so <realRoot>/<name>
			// is a real directory under realRoot. Verify its SKILL.md stays inside it.
			skillRoot := filepath.Join(realRoot, name)
			cp, rerr := pathguard.ResolveWithinRoot(skillRoot, "SKILL.md", false)
			if rerr != nil {
				hasUnsafe = true
				continue
			}
			if !cp.Exists {
				continue
			}
			if fi, serr := os.Stat(cp.RealPath); serr != nil || fi.IsDir() {
				continue
			}
			safe = append(safe, safeEntry{
				isDir:      true,
				entryName:  name,
				sourcePath: cp.RealPath,
			})
		case strings.HasSuffix(name, ".md"):
			cp, rerr := pathguard.ResolveWithinRoot(realRoot, name, false)
			if rerr != nil {
				hasUnsafe = true
				continue
			}
			if !cp.Exists {
				continue
			}
			if fi, serr := os.Stat(cp.RealPath); serr != nil || fi.IsDir() {
				continue
			}
			safe = append(safe, safeEntry{
				isDir:      false,
				entryName:  name,
				sourcePath: cp.RealPath,
			})
		}
	}

	// Fast path: every skill file candidate in dir is safely confined.
	if !hasUnsafe {
		return skill.LoadDir(dir)
	}

	// Safe fallback: stage only verified files into a temporary directory so
	// skill.LoadDir never opens or reads escaping/broken/looping symlinks, then
	// restore each Skill.Dir to match dir.
	if len(safe) == 0 {
		return skill.NewRegistry(), nil
	}
	tmp, err := os.MkdirTemp("", "obsidra-skills-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	for _, item := range safe {
		data, rerr := os.ReadFile(item.sourcePath)
		if rerr != nil {
			continue
		}
		if item.isDir {
			sub := filepath.Join(tmp, item.entryName)
			if err := os.MkdirAll(sub, 0o755); err != nil {
				continue
			}
			_ = os.WriteFile(filepath.Join(sub, "SKILL.md"), data, 0o600)
		} else {
			_ = os.WriteFile(filepath.Join(tmp, item.entryName), data, 0o600)
		}
	}

	loaded, err := skill.LoadDir(tmp)
	if err != nil {
		return nil, err
	}
	out := skill.NewRegistry()
	for _, sk := range loaded.List() {
		if sk.Dir == tmp {
			sk.Dir = dir
		} else if rel, relErr := filepath.Rel(tmp, sk.Dir); relErr == nil && rel != "." {
			sk.Dir = filepath.Join(dir, rel)
		}
		out.Add(sk)
	}
	return out, nil
}
