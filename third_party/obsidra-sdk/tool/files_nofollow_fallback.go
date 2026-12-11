//go:build !unix

package tool

import (
	"fmt"
	"os"
)

// openFileNoFollow is the non-unix fallback (windows has no O_NOFOLLOW
// open flag): Lstat-check-then-open refuses a pre-planted final-component
// symlink. Documented residual: a symlink swapped in between the Lstat
// and the open is still followed on this platform — the check-to-open
// window that O_NOFOLLOW closes on unix remains open here. Parent-dir
// component swaps are likewise out of scope (see files_nofollow_unix.go).
func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to follow symlink: %s", path)
	}
	return os.OpenFile(path, flag, perm)
}
