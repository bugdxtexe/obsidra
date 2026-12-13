package sandbox

import "testing"

// Regression: the stock Obsidra compose mounts the shared data dir as a named
// volume at /app/data while WorkspaceRoot is /app/data/tasks. Discovery must
// resolve through the volume mount prefix, or workers get an empty host dir
// and exec fails chdir'ing into /workspace/i< intent >.
func TestHostPathFromMountsVolumePrefix(t *testing.T) {
	mounts := []mountPair{
		{Type: "volume", Source: "/var/lib/docker/volumes/obsidra_obsidra-data/_data", Destination: "/app/data"},
		{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"},
		{Type: "tmpfs", Source: "", Destination: "/tmp"},
	}
	got := hostPathFromMounts(mounts, "/app/data/tasks")
	want := "/var/lib/docker/volumes/obsidra_obsidra-data/_data/tasks"
	if got != want {
		t.Fatalf("tasks root: got %q want %q", got, want)
	}
	got = hostPathFromMounts(mounts, "/app/data")
	if got != "/var/lib/docker/volumes/obsidra_obsidra-data/_data" {
		t.Fatalf("exact dest: got %q", got)
	}
	// Longest prefix wins over a shorter covering mount.
	mounts = append(mounts, mountPair{Type: "bind", Source: "/host/data", Destination: "/app"})
	got = hostPathFromMounts(mounts, "/app/data/tasks")
	if got != want {
		t.Fatalf("longest-prefix: got %q want %q", got, want)
	}
	// Uncovered dest and relative sources resolve to "".
	if got := hostPathFromMounts(mounts, "/etc/obsidra-capture"); got != "" {
		t.Fatalf("uncovered: got %q want empty", got)
	}
	rel := []mountPair{{Type: "volume", Source: "relative-vol", Destination: "/app/data"}}
	if got := hostPathFromMounts(rel, "/app/data/tasks"); got != "" {
		t.Fatalf("relative source: got %q want empty", got)
	}
}
