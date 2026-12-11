//go:build unix && !linux

package tool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openFileRooted on non-linux unix (darwin has no openat2): the root
// argument is accepted for signature parity with the linux implementation
// but cannot anchor the open here, so this is the plain path-based open —
// O_NOFOLLOW covers only the final component when noFollowFinal is set.
//
// Residual (darwin/other-unix): a parent-directory symlink swapped in after
// resolvePathE's check still redirects the open. A pre-planted escaping
// parent symlink is refused earlier by resolvePathE/pathWithin; only the
// swap-after-check window remains, and it closes only on linux.
func openFileRooted(path string, flag int, perm os.FileMode, _ string, noFollowFinal bool) (*os.File, error) {
	if noFollowFinal {
		flag |= syscall.O_NOFOLLOW
	}
	f, err := os.OpenFile(path, flag, perm)
	if err != nil {
		if noFollowFinal && errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink: %s: %w", path, err)
		}
		return nil, err
	}
	return f, nil
}
