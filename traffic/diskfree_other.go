//go:build !unix && !windows

package traffic

// diskFreeGB is unavailable on platforms without a free-space query; the
// health log reports -1.
func diskFreeGB(dir string) int64 {
	return -1
}
