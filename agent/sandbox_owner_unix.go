//go:build !windows

package agent

import (
	"os"
	"syscall"
)

// ownershipDiffers reports whether path already carries the target uid/gid and
// permission bits. The startup hardening pass walks every task and session file;
// chown is a heavy metadata write, so it must only run when the value actually
// changed. Reading the same metadata costs a stat that is already in cache.
func ownershipDiffers(fi os.FileInfo, uid, gid int, mode os.FileMode) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return true
	}
	return int(st.Uid) != uid || int(st.Gid) != gid || fi.Mode().Perm() != mode.Perm()
}

// dirAlreadyOwned reports whether a task/session/profile root already carries
// the target ownership and mode. Startup hardening uses it to skip the
// recursive walk for the steady-state tree: on the live install the data tree
// holds ~5.6M files / ~100GB, and re-walking it cost ~4 minutes of every
// restart. Legacy root-owned 0755 roots still fail this check and are walked.
func dirAlreadyOwned(path string, uid, gid int, mode os.FileMode) bool {
	fi, err := os.Lstat(path)
	if err != nil || !fi.IsDir() {
		return false
	}
	return !ownershipDiffers(fi, uid, gid, mode)
}
