//go:build windows

package agent

import "os"

// ownershipDiffers always reports a difference on Windows: the sandbox model is
// Unix-only, so the callers there behave exactly as before this optimization.
func ownershipDiffers(fi os.FileInfo, uid, gid int, mode os.FileMode) bool {
	return true
}

func dirAlreadyOwned(path string, uid, gid int, mode os.FileMode) bool {
	return false
}
