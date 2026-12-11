//go:build windows

package tool

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Windows has no setuid credential drop, so a requested sandbox cannot be
// honored here: apply() refuses loudly instead of running unconfined (GD-14).
func sandboxCredentialSupported() bool { return false }

func applySandboxCredential(cmd *exec.Cmd, uid, gid uint32) {}

// pathWithin mirrors the unix implementation: resolve symlinks on the deepest
// existing ancestor, then require the result to be root or under it. GD-14
// replaces the former always-true stub, which silently disabled RootedPath
// confinement on Windows.
func pathWithin(root, path string) bool {
	if root == "" || path == "" {
		return true
	}
	rootReal := realPathLite(root)
	pathReal := realPathLite(path)
	rel, err := filepath.Rel(rootReal, pathReal)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func realPathLite(p string) string {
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
