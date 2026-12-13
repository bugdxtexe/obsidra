//go:build !unix

package agent

import "io/fs"

// extraHardLinks: the link count is not available here; on non-unix builds a
// hard link planted in the working directory cannot be told apart this way,
// and os.Root confinement still refuses links that escape the root.
func extraHardLinks(fs.FileInfo) bool { return false }
