// Package pathguard blocks the agent's file tools from reading or writing the
// platform's own control-plane secrets: the JWT signing key, the config file,
// the environment file and the test-account vault. Target data is not its
// business; only the process's own credentials are.
//
// Paths are compared after resolving symlinks, so a link planted inside an
// agent work dir cannot turn a read into an escape, and the comparison also
// covers paths that do not exist yet (a write target), by resolving the deepest
// existing ancestor.
//
// This is a deterministic check on the file tools' path argument. It does not
// parse shell commands: a Bash call that cats a secret is left to the intercept
// rules and the fallback judge.
package pathguard

import (
	"os"
	"path/filepath"
	"strings"

	"obsidra/account"
	"obsidra/config"
)

// Guard holds the resolved protected paths.
type Guard struct {
	protected []string
}

// New builds a guard for the given paths. Empty and duplicate entries are
// dropped; relative entries are resolved against the current working directory.
func New(paths ...string) *Guard {
	g := &Guard{}
	seen := make(map[string]bool, len(paths))
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		p = realPath(p)
		if seen[p] {
			continue
		}
		seen[p] = true
		g.protected = append(g.protected, p)
	}
	return g
}

// Default returns the control-plane secret set for this process: the JWT
// signing key and environment file next to the executable, the resolved config
// file, and the local test-account vault. Extra entries extend the set with
// roots the process only knows at runtime — production wires the server data
// dir's transcript store (revealed account credentials, persisted verbatim)
// and its protected evidence subtree this way. Each extra entry may name a
// directory; the whole subtree under it is then protected, not one file.
func Default(extra ...string) *Guard {
	base := config.BaseDir()
	paths := []string{
		filepath.Join(base, "jwt.key"),
		filepath.Join(base, ".env"),
		config.Path(),
	}
	if accounts, mail, err := account.DefaultPaths(); err == nil {
		paths = append(paths, accounts, mail)
	}
	// GD-13: the egress gateway's credential files (~/.obsidra/egress/
	// upstreams.txt) are platform secrets on the same footing as the vault.
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".obsidra", "egress"))
	}
	paths = append(paths, extra...)
	return New(paths...)
}

// Blocked reports whether path (absolute, or relative to workDir) resolves to a
// protected file, and returns the protected entry it matched.
func (g *Guard) Blocked(path, workDir string) (string, bool) {
	if g == nil || len(g.protected) == 0 {
		return "", false
	}
	p := strings.TrimSpace(path)
	if p == "" {
		return "", false
	}
	if !filepath.IsAbs(p) {
		if workDir == "" {
			wd, err := os.Getwd()
			if err != nil {
				return "", false
			}
			workDir = wd
		}
		p = filepath.Join(workDir, p)
	}
	real := realPath(p)
	for _, protected := range g.protected {
		if real == protected || strings.HasPrefix(real, protected+string(os.PathSeparator)) {
			return protected, true
		}
	}
	return "", false
}

// Contains reports whether path (resolved like Blocked) is a directory that
// contains a protected entry — for search tools (Grep/Glob/LS) pointing at a
// parent tree of a secret is as much an escape as naming the file (GD-13).
func (g *Guard) Contains(path, workDir string) (string, bool) {
	if g == nil || len(g.protected) == 0 {
		return "", false
	}
	p := strings.TrimSpace(path)
	if p == "" {
		return "", false
	}
	if !filepath.IsAbs(p) {
		if workDir == "" {
			wd, err := os.Getwd()
			if err != nil {
				return "", false
			}
			workDir = wd
		}
		p = filepath.Join(workDir, p)
	}
	real := realPath(p)
	for _, protected := range g.protected {
		if strings.HasPrefix(protected, real+string(os.PathSeparator)) {
			return protected, true
		}
	}
	return "", false
}

// realPath resolves symlinks on the deepest existing ancestor of p and
// re-appends the part that does not exist yet. When no ancestor resolves it
// returns the cleaned path unchanged.
func realPath(p string) string {
	p = filepath.Clean(p)
	cur := p
	var suffix []string
	for {
		real, err := filepath.EvalSymlinks(cur)
		if err == nil {
			real = filepath.Clean(real)
			if len(suffix) == 0 {
				return real
			}
			return filepath.Join(append([]string{real}, suffix...)...)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		suffix = append([]string{filepath.Base(cur)}, suffix...)
		cur = parent
	}
}
