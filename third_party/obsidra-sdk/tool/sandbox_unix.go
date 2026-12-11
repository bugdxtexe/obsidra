//go:build !windows

package tool

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
)

func sandboxCredentialSupported() bool { return true }

func applySandboxCredential(cmd *exec.Cmd, uid, gid uint32) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	// Groups MUST be cleared explicitly. NoSetGroups:true skips setgroups
	// altogether, which leaves the child with the parent's supplementary groups —
	// measured: the sandbox uid kept group 0 and could therefore open the
	// root:root 0660 /var/run/docker.sock and drive the Docker API (host root).
	// A non-nil (even empty) Groups slice makes Go call setgroups(0), so the child
	// carries only its own gid. In a user namespace where setgroups is denied the
	// launch fails instead of silently running privileged: fail closed, never
	// inherit root's groups.
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid:    uid,
		Gid:    gid,
		Groups: []uint32{},
	}
}

// pathWithin reports whether path is inside root after resolving symlinks on the
// deepest existing ancestor. It is used for read and write paths, so a symlink
// planted inside the work dir cannot turn a file tool into an escape.
func pathWithin(root, path string) bool {
	if root == "" {
		return true
	}
	if path == "" {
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
