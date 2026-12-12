//go:build !unix && !windows

package tool

import (
	"fmt"
	"os"
)

// openFileRooted is the non-unix, non-windows fallback (plan9/wasi-class
// platforms with no O_NOFOLLOW open flag, no openat2, and no fd-walk — the
// root argument is accepted only for signature parity and cannot anchor
// the open here). When noFollowFinal is set, an Lstat check refuses a
// pre-planted final-component symlink. Documented residual: a symlink
// swapped in between the Lstat and the open is still followed on these
// platforms — the check-to-open window that O_NOFOLLOW closes on unix
// remains open here, as does the parent-directory swap window. Windows
// has its own rooted walk (files_nofollow_windows.go).
func openFileRooted(path string, flag int, perm os.FileMode, _ string, noFollowFinal bool) (*os.File, error) {
	if noFollowFinal {
		if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing to follow symlink: %s", path)
		}
	}
	return os.OpenFile(path, flag, perm)
}
