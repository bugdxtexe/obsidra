//go:build unix

package tool

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// openFileNoFollow opens path with O_NOFOLLOW: if the final component is a
// symlink the open fails (ELOOP) instead of following it, so a symlink
// swapped in after resolvePathE's checks cannot redirect a Write/Edit.
// Regular-file overwrite and new-file creation are unaffected.
//
// Residual (all platforms): O_NOFOLLOW covers only the final component.
// A symlink swapped into a parent directory still redirects the open;
// closing that needs fd-relative resolution (openat2-style), which is out
// of scope here.
func openFileNoFollow(path string, flag int, perm os.FileMode) (*os.File, error) {
	f, err := os.OpenFile(path, flag|syscall.O_NOFOLLOW, perm)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink: %s: %w", path, err)
		}
		return nil, err
	}
	return f, nil
}
