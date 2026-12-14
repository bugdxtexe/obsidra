package agent

import (
	"hash/fnv"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
)

// Per-task sandbox identity. These UID/GID ranges are deliberately outside the
// normal login range and never 0 (root) or 65534 (nobody).
const (
	sandboxTaskUIDBase    = 20000
	sandboxTaskUIDSpan    = 900000
	sandboxSessionUIDBase = 1000000
	sandboxSessionUIDSpan = 900000
	// Custom-tool tests are operator-debugged, model-authored scripts with no task
	// context; they get their own range so a test can never touch a real task's dirs.
	sandboxToolUIDBase = 1900000
	sandboxToolUIDSpan = 90000
)

// SandboxIdentity is the OS identity and private directories for one agent run.
type SandboxIdentity struct {
	UID     int
	GID     int
	TaskDir string
	RootDir string
	HomeDir string
	TempDir string
}

func sandboxDisabledByEnv() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("OBSIDRA_AGENT_SANDBOX"))) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

func taskUID(taskID int64) int {
	if taskID <= 0 {
		return sandboxTaskUIDBase
	}
	return sandboxTaskUIDBase + int(taskID%sandboxTaskUIDSpan)
}

func sessionUID(sessionID string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return sandboxSessionUIDBase + int(h.Sum32()%sandboxSessionUIDSpan)
}

// SandboxIdentityForTask returns the deterministic sandbox for a task. The same
// task always gets the same uid so its files stay readable across runs; two tasks
// never share one. rootDir is the directory the file tools are confined to.
func SandboxIdentityForTask(dataDir string, taskID int64, rootDir string) SandboxIdentity {
	uid := taskUID(taskID)
	taskDir := filepath.Join(dataDir, "tasks", strconv.FormatInt(taskID, 10))
	return SandboxIdentity{
		UID:     uid,
		GID:     uid,
		TaskDir: taskDir,
		RootDir: rootDir,
		HomeDir: filepath.Join(taskDir, ".home"),
		TempDir: filepath.Join(taskDir, ".tmp"),
	}
}

// SandboxIdentityForSession returns the deterministic sandbox for a chat session.
func SandboxIdentityForSession(dataDir, sessionID, rootDir string) SandboxIdentity {
	uid := sessionUID(sessionID)
	sessionDir := filepath.Join(dataDir, "sessions", sessionID)
	return SandboxIdentity{
		UID:     uid,
		GID:     uid,
		TaskDir: sessionDir,
		RootDir: rootDir,
		HomeDir: filepath.Join(sessionDir, ".home"),
		TempDir: filepath.Join(sessionDir, ".tmp"),
	}
}

// SandboxIdentityForCustomTool returns the sandbox for the custom-tool test runner.
// These are model-authored scripts the operator executes from the tool editor: they
// must not inherit the server's credentials nor another run's files.
func SandboxIdentityForCustomTool(dataDir, rootDir string) SandboxIdentity {
	h := fnv.New32a()
	_, _ = h.Write([]byte(rootDir))
	uid := sandboxToolUIDBase + int(h.Sum32()%sandboxToolUIDSpan)
	return SandboxIdentity{
		UID:     uid,
		GID:     uid,
		TaskDir: rootDir,
		RootDir: rootDir,
		HomeDir: filepath.Join(rootDir, ".home"),
		TempDir: filepath.Join(rootDir, ".tmp"),
	}
}

// Prepare creates and chowns the sandbox tree. Exported because the custom-tool
// test runner lives in another package and must set the dir up before the child
// starts: a root-owned 0700 work dir is exactly what the child cannot traverse.
func (s SandboxIdentity) Prepare() { s.prepare() }

// Own creates dir (if needed) and gives it to the sandbox uid at 0700.
func (s SandboxIdentity) Own(dir string) {
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	if sandboxDisabledByEnv() || os.Geteuid() != 0 {
		return
	}
	_ = os.Chmod(dir, 0o700)
	_ = os.Chown(dir, s.UID, s.GID)
}

// Env returns the internal markers consumed by the SDK's tool sandbox. They are
// stripped from the child environment by withEnv.
func (s SandboxIdentity) Env() []string {
	if sandboxDisabledByEnv() {
		return nil
	}
	return actool.SandboxEnv(s.UID, s.GID, s.HomeDir, s.TempDir, s.RootDir)
}

func (s SandboxIdentity) prepare() {
	if sandboxDisabledByEnv() || os.Geteuid() != 0 {
		return
	}
	for _, d := range []string{s.TaskDir, s.HomeDir, s.TempDir} {
		if d == "" {
			continue
		}
		_ = os.MkdirAll(d, 0o700)
		_ = os.Chmod(d, 0o700)
		_ = os.Chown(d, s.UID, s.GID)
	}
}

// PrepareTaskRunDir creates a task/intent directory tree owned by the task's
// sandbox uid. The server (root) can still write to it; other tasks cannot.
func PrepareTaskRunDir(dataDir string, taskID int64, dir string) {
	id := SandboxIdentityForTask(dataDir, taskID, dir)
	id.prepare()
	id.Own(dir)
}

// PrepareSessionRunDir is the chat-session equivalent of PrepareTaskRunDir.
func PrepareSessionRunDir(dataDir, sessionID, dir string) {
	id := SandboxIdentityForSession(dataDir, sessionID, dir)
	id.prepare()
	if sandboxDisabledByEnv() || os.Geteuid() != 0 {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	_ = os.Chmod(dir, 0o700)
	_ = os.Chown(dir, id.UID, id.GID)
}

// HardenSkillsDir makes the skills tree root-owned and world-readable but not
// world-writable, so a sandboxed agent can load skills yet cannot poison a later
// task. Only meaningful on a uid-enforcing filesystem (named volumes, Linux binds).
func HardenSkillsDir(dir string) {
	if dir == "" || sandboxDisabledByEnv() || os.Geteuid() != 0 {
		return
	}
	if fi, err := os.Stat(dir); err != nil || !fi.IsDir() {
		return
	}
	_ = os.Chown(dir, 0, 0)
	_ = os.Chmod(dir, 0o755)
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Chown(p, 0, 0)
		if d.IsDir() {
			_ = os.Chmod(p, 0o755)
		} else {
			_ = os.Chmod(p, 0o644)
		}
		return nil
	})
}

// HardenDataDirLayout removes cross-task and control-plane reads that the old
// "everything is 0755 root" layout allowed. It is called once at server startup
// and is idempotent.
func HardenDataDirLayout(dataDir string) {
	if sandboxDisabledByEnv() || os.Geteuid() != 0 {
		return
	}
	start := time.Now()
	// Control-plane subtrees: only root (the server) may traverse them.
	for _, name := range []string{
		"transcripts", "evidence", "archives",
		"backups", "data", "protected", "blobs", "mcp", ".keys", ".delete-staging",
	} {
		p := filepath.Join(dataDir, name)
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			_ = os.Chown(p, 0, 0)
			_ = os.Chmod(p, 0o700)
		}
	}
	// Top-level files that are secrets or control-plane state.
	for _, name := range []string{
		"master.key", "jwt.key", ".env", "traffic.db", "index.sqlite",
		"index.sqlite-wal", "index.sqlite-shm",
	} {
		p := filepath.Join(dataDir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			_ = os.Chown(p, 0, 0)
			_ = os.Chmod(p, 0o600)
		}
	}
	// The recording proxy's CA *certificate* must stay readable by sandboxed
	// agents (they verify the MITM cert), while the private key and captured
	// traffic stay root-only. Directory execute bits allow exact-path traversal
	// without listing, and the cert files are world-readable.
	hardenTrafficLayout(dataDir)
	// The Obscura browser engine runs as uid/gid 65532 (its image USER). Give it
	// exclusive ownership of the profile tree so it keeps working while agent
	// sandboxes cannot read other tasks' cookies/sessions.
	if p := filepath.Join(dataDir, "browser-profiles"); dirExists(p) && !dirAlreadyOwned(p, 65532, 65532, 0o700) {
		chownTreeAll(p, 65532, 65532)
	}
	// Shared tooling directories stay world-readable but become root-owned and
	// non-writable, so a target cannot poison tools used by later tasks.
	if p := filepath.Join(dataDir, "mobile"); dirExists(p) && !dirAlreadyOwned(p, 0, 0, 0o755) {
		makeTreeReadOnly(p)
	}
	// Task and chat-session roots must remain traversable (0755) while each
	// individual task/session directory is private to its sandbox uid.
	for _, rootName := range []string{"tasks", "sessions"} {
		root := filepath.Join(dataDir, rootName)
		_ = os.MkdirAll(root, 0o755)
		_ = os.Chown(root, 0, 0)
		_ = os.Chmod(root, 0o755)
	}
	taskCount, sessionCount := 0, 0
	if entries, err := os.ReadDir(filepath.Join(dataDir, "tasks")); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			id, err := strconv.ParseInt(ent.Name(), 10, 64)
			if err != nil {
				continue
			}
			taskDir := filepath.Join(dataDir, "tasks", ent.Name())
			if dirAlreadyOwned(taskDir, taskUID(id), taskUID(id), 0o700) {
				taskCount++
				continue // steady state: already hardened when created/last walked
			}
			chownTreeAll(taskDir, taskUID(id), taskUID(id))
			taskCount++
		}
	}
	if entries, err := os.ReadDir(filepath.Join(dataDir, "sessions")); err == nil {
		for _, ent := range entries {
			if !ent.IsDir() {
				continue
			}
			sid := SandboxIdentityForSession(dataDir, ent.Name(), "")
			sessionDir := filepath.Join(dataDir, "sessions", ent.Name())
			if dirAlreadyOwned(sessionDir, sid.UID, sid.GID, 0o700) {
				sessionCount++
				continue
			}
			chownTreeAll(sessionDir, sid.UID, sid.GID)
			sessionCount++
		}
	}
	log.Printf("[sandbox] data dir hardened: %d task dirs, %d session dirs, control-plane subtrees private (%s)",
		taskCount, sessionCount, time.Since(start).Round(time.Millisecond))
}

func withTaskSandbox(dataDir string, taskID int64, rootDir string, env []string) []string {
	id := SandboxIdentityForTask(dataDir, taskID, rootDir)
	id.prepare()
	return append(env, id.Env()...)
}

func withSessionSandbox(dataDir, sessionID, rootDir string, env []string) []string {
	id := SandboxIdentityForSession(dataDir, sessionID, rootDir)
	id.prepare()
	return append(env, id.Env()...)
}

func hardenTrafficLayout(dataDir string) {
	trafficDir := filepath.Join(dataDir, "traffic")
	if !dirExists(trafficDir) {
		return
	}
	_ = os.Chown(trafficDir, 0, 0)
	_ = os.Chmod(trafficDir, 0o711)
	for _, name := range []string{"index.sqlite", "index.sqlite-wal", "index.sqlite-shm", "traffic.db"} {
		p := filepath.Join(trafficDir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			_ = os.Chown(p, 0, 0)
			_ = os.Chmod(p, 0o600)
		}
	}
	for _, name := range []string{"_index", "_blobs"} {
		p := filepath.Join(trafficDir, name)
		if dirExists(p) {
			_ = os.Chown(p, 0, 0)
			_ = os.Chmod(p, 0o700)
		}
	}
	caDir := filepath.Join(trafficDir, "_ca")
	if !dirExists(caDir) {
		return
	}
	_ = os.Chown(caDir, 0, 0)
	_ = os.Chmod(caDir, 0o711)
	entries, err := os.ReadDir(caDir)
	if err != nil {
		return
	}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		p := filepath.Join(caDir, ent.Name())
		_ = os.Chown(p, 0, 0)
		switch ent.Name() {
		case "mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer":
			_ = os.Chmod(p, 0o644)
		default:
			// mitmproxy-ca.pem is the private signing key.
			_ = os.Chmod(p, 0o600)
		}
	}
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// chownTreeAll changes ownership of a whole tree and makes directories
// traversable by their owner only, preserving the executable bit on files that
// already have it. Used for the browser engine's profile tree.
func chownTreeAll(root string, uid, gid int) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		fi, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		mode := os.FileMode(0o600)
		if d.IsDir() {
			mode = 0o700
		} else if fi.Mode()&0o111 != 0 {
			mode = 0o700
		}
		if ownershipDiffers(fi, uid, gid, mode) {
			_ = os.Chown(path, uid, gid)
			_ = os.Chmod(path, mode)
		}
		return nil
	})
}

// makeTreeReadOnly gives root ownership of a shared tooling tree while keeping
// it readable/executable by sandbox uids: directories 0755, files 0644, and
// existing executables 0755. Agent uids cannot modify it.
func makeTreeReadOnly(root string) {
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		_ = os.Chown(path, 0, 0)
		if d.IsDir() {
			_ = os.Chmod(path, 0o755)
			return nil
		}
		mode := os.FileMode(0o644)
		if fi, statErr := d.Info(); statErr == nil && fi.Mode()&0o111 != 0 {
			mode = 0o755
		}
		_ = os.Chmod(path, mode)
		return nil
	})
}
