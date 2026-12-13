package tool

import (
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ExecSandbox is the OS-level confinement for one agent run's subprocesses.
//
// ArtexPot and GHSA-9fqx-7xv3-gj58 both end the same way: a model that read hostile
// target content chooses to run it, and the child process inherits everything the
// server can reach. Prompt fences and approval rules cannot be that boundary —
// they are advice to the model. This is the boundary: a per-task uid/gid with no
// supplementary groups, a per-task HOME/TMP, and (for file tools) a root the
// process cannot escape.
//
// The zero value means "no sandbox" and is what non-root development runs get.
//
// Known limitation (GD-14): there is NO network namespace. The uid/gid drop
// confines file access, but a sandboxed child can still dial host loopback
// and the container network namespace it shares with the server. Network
// egress policy therefore lives in the egress gateway / netguard layer, not
// here; do not treat the sandbox as a network boundary.
type ExecSandbox struct {
	UID     int
	GID     int
	HomeDir string
	TempDir string
	RootDir string
}

const (
	sbxUID  = "__OBSIDRA_SBX_UID"
	sbxGID  = "__OBSIDRA_SBX_GID"
	sbxHome = "__OBSIDRA_SBX_HOME"
	sbxTmp  = "__OBSIDRA_SBX_TMP"
	sbxRoot = "__OBSIDRA_SBX_ROOT"
)

// SandboxEnv returns the internal marker variables that carry a sandbox through
// ToolContext.Env / BashEnv. withEnv strips them before the child sees them.
func SandboxEnv(uid, gid int, homeDir, tempDir, rootDir string) []string {
	if uid <= 0 || gid < 0 {
		return nil
	}
	return []string{
		fmt.Sprintf("%s=%d", sbxUID, uid),
		fmt.Sprintf("%s=%d", sbxGID, gid),
		fmt.Sprintf("%s=%s", sbxHome, homeDir),
		fmt.Sprintf("%s=%s", sbxTmp, tempDir),
		fmt.Sprintf("%s=%s", sbxRoot, rootDir),
	}
}

func sandboxEnvValue(env []string, key string) string {
	prefix := key + "="
	for i := len(env) - 1; i >= 0; i-- {
		if strings.HasPrefix(env[i], prefix) {
			return strings.TrimPrefix(env[i], prefix)
		}
	}
	return ""
}

func atoiPositive(s string) int {
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			return 0
		}
		n = n*10 + int(r-'0')
		if n > 1<<30 {
			return 0
		}
	}
	return n
}

// SandboxFromEnv parses the internal markers. It returns nil when no sandbox was
// attached (host tooling that runs outside an agent task, or a non-root dev run).
func SandboxFromEnv(env []string) *ExecSandbox {
	uid := atoiPositive(sandboxEnvValue(env, sbxUID))
	if uid <= 0 {
		return nil
	}
	gid := atoiPositive(sandboxEnvValue(env, sbxGID))
	if gid <= 0 {
		gid = uid
	}
	return &ExecSandbox{
		UID:     uid,
		GID:     gid,
		HomeDir: sandboxEnvValue(env, sbxHome),
		TempDir: sandboxEnvValue(env, sbxTmp),
		RootDir: sandboxEnvValue(env, sbxRoot),
	}
}

func isSandboxMarker(key string) bool {
	switch key {
	case sbxUID, sbxGID, sbxHome, sbxTmp, sbxRoot:
		return true
	}
	return false
}

// Env applies the sandbox's per-task HOME/TMP and hardening variables to a child
// environment, replacing any inherited values.
func (s *ExecSandbox) Env(env []string) []string {
	if s == nil {
		return env
	}
	set := func(key, value string) {
		prefix := key + "="
		out := env[:0]
		for _, kv := range env {
			if !strings.HasPrefix(kv, prefix) {
				out = append(out, kv)
			}
		}
		env = append(out, prefix+value)
	}
	if s.HomeDir != "" {
		set("HOME", s.HomeDir)
		set("XDG_CONFIG_HOME", s.HomeDir+"/.config")
		set("XDG_CACHE_HOME", s.HomeDir+"/.cache")
	}
	if s.TempDir != "" {
		set("TMPDIR", s.TempDir)
		set("TMP", s.TempDir)
		set("TEMP", s.TempDir)
	}
	// Do not leak the host account identity into the sandbox.
	set("USER", "user")
	set("LOGNAME", "user")
	// Startup-file and interpreter hardening. These are hygiene, not the boundary:
	// the uid/gid is the boundary. They stop accidental cross-task persistence and
	// the most common "file executes on read" tricks from running at all.
	set("ENV", "/dev/null")
	set("BASH_ENV", "/dev/null")
	set("PYTHONNOUSERSITE", "1")
	set("PYTHONSAFEPATH", "1")
	set("PYTHONDONTWRITEBYTECODE", "1")
	// Redirect any bytecode cache out of the workspace. PYTHONDONTWRITEBYTECODE
	// is the primary guard; this covers tools that explicitly py_compile or
	// otherwise write .pyc despite it, mirroring ARTEX (sandbox/docker.go sets
	// PYTHONPYCACHEPREFIX to a dedicated prefix). Derive the prefix from the
	// per-run TempDir already computed above so concurrent runs do not collide
	// and the cache is cleaned up with the run; fall back to HOME/.cache, then
	// to os.TempDir()/obsidra-pycache for UID-only sandboxes that carry neither.
	pycachePrefix := ""
	switch {
	case s.TempDir != "":
		pycachePrefix = filepath.Join(s.TempDir, "pycache")
	case s.HomeDir != "":
		pycachePrefix = filepath.Join(s.HomeDir, ".cache", "pycache")
	default:
		pycachePrefix = filepath.Join(os.TempDir(), "obsidra-pycache")
	}
	set("PYTHONPYCACHEPREFIX", pycachePrefix)
	set("PIP_DISABLE_PIP_VERSION_CHECK", "1")
	set("PIP_CONFIG_FILE", "/dev/null")
	set("WGETRC", "/dev/null")
	set("NPM_CONFIG_GLOBALCONFIG", "/dev/null")
	set("NPM_CONFIG_USERCONFIG", "/dev/null")
	// Git: no system/global config, no terminal prompt, no hooks, no fsmonitor,
	// no pager or credential-helper command from repo config, and no ext::
	// transport (which executes an arbitrary command). core.pager and
	// protocol.ext.allow are safe appends: they do not affect normal https
	// (or ssh/file) clones. credential.helper=/bin/true is kept from before.
	// NOT fixed here: per-filter smudge/clean drivers (filter.<name>.clean/
	// .smudge in repo-local config, selected via .gitattributes) cannot be
	// globally disabled — git has no single "disable filters" key and driver
	// names are repo-defined, so filter.<known>.clean=cat style entries cannot
	// enumerate them. Mitigation for filter checkout-exec remains the sandbox
	// uid/root and the intercept layer, not this env. diff.external and
	// merge.tool are likewise left unset: empty values do not reliably
	// neutralize repo-local settings and risk breaking legitimate diffs.
	set("GIT_CONFIG_NOSYSTEM", "1")
	set("GIT_CONFIG_GLOBAL", "/dev/null")
	set("GIT_CONFIG_SYSTEM", "/dev/null")
	set("GIT_TERMINAL_PROMPT", "0")
	set("GIT_ASKPASS", "/bin/true")
	set("GIT_CONFIG_COUNT", "5")
	set("GIT_CONFIG_KEY_0", "core.hooksPath")
	set("GIT_CONFIG_VALUE_0", "/dev/null")
	set("GIT_CONFIG_KEY_1", "core.fsmonitor")
	set("GIT_CONFIG_VALUE_1", "false")
	set("GIT_CONFIG_KEY_2", "credential.helper")
	set("GIT_CONFIG_VALUE_2", "/bin/true")
	set("GIT_CONFIG_KEY_3", "core.pager")
	set("GIT_CONFIG_VALUE_3", "cat")
	set("GIT_CONFIG_KEY_4", "protocol.ext.allow")
	set("GIT_CONFIG_VALUE_4", "never")
	return env
}

// apply installs the sandbox credential. GD-14: when a sandbox was requested
// (markers present) but this process cannot honor it — non-root euid, or a
// platform without credential support — it returns an error instead of
// silently running the child unconfined as the server uid. Callers either
// propagate the error (sync Bash) or log it loudly (spawn paths that cannot
// fail the already-constructed task without stranding it). A nil receiver
// (no sandbox requested) stays a no-op success.
func (s *ExecSandbox) apply(cmd *exec.Cmd) error {
	if s == nil || s.UID <= 0 {
		return nil
	}
	if !sandboxCredentialSupported() {
		return fmt.Errorf("sandbox requested (uid %d) but this platform has no credential isolation; refusing to run unconfined", s.UID)
	}
	if os.Geteuid() != 0 {
		return fmt.Errorf("sandbox requested (uid %d) but server euid is %d, not root; refusing to run unconfined", s.UID, os.Geteuid())
	}
	applySandboxCredential(cmd, uint32(s.UID), uint32(s.GID))
	return nil
}

// RootedPath enforces the file-tool root: absolute paths and .. escapes outside
// the run's working directory are refused, including through symlinks.
func (s *ExecSandbox) RootedPath(path string) error {
	if s == nil || s.RootDir == "" {
		return nil
	}
	if pathWithin(s.RootDir, path) {
		return nil
	}
	return fmt.Errorf("path %q is outside this run's working directory", path)
}

// ChildEnv builds the environment for a child process from env, applying the
// sandbox markers it carries: server secrets are stripped and per-run HOME/TMP
// are set. Exported for hosts that spawn processes outside the Bash tool (the
// custom-tool script runner), so no host path can bypass the scrub.
func ChildEnv(env []string) []string { return withEnv(env) }

// ApplyToCommand applies the sandbox identity carried by env to cmd. A nil or
// marker-free env is a no-op (host tooling outside an agent run). The exported
// signature is preserved for host callers (server custom-tool runner); a
// failure to honor a requested sandbox is logged loudly here because this
// helper cannot fail the caller's already-built command (GD-14).
func ApplyToCommand(cmd *exec.Cmd, env []string) {
	if sb := SandboxFromEnv(env); sb != nil {
		if err := sb.apply(cmd); err != nil {
			log.Printf("[sandbox] FATAL: refusing unconfined child would be unsafe: %v", err)
		}
	}
}

// OwnSandboxPath hands a single path to the sandbox uid carried by env, so a file
// the root server staged is readable by the child. No-op without markers/privilege.
func OwnSandboxPath(path string, env []string) {
	sb := SandboxFromEnv(env)
	if sb == nil || os.Geteuid() != 0 {
		return
	}
	_ = os.Chown(path, int(sb.UID), int(sb.GID))
}

// OwnSandboxTree hands path and any intermediate directories created beneath
// sb.RootDir to the sandbox uid/gid carried by env, so scripts created via
// Write/Edit/MultiEdit are immediately readable and executable by Bash running
// under the task sandbox uid. No-op without markers or root privilege.
func OwnSandboxTree(path string, env []string) {
	sb := SandboxFromEnv(env)
	if sb == nil || os.Geteuid() != 0 {
		return
	}
	for _, p := range sandboxOwnedPaths(path, sb.RootDir) {
		_ = os.Chown(p, int(sb.UID), int(sb.GID))
	}
}

func sandboxOwnedPaths(path, rootDir string) []string {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return []string{path}
	}
	out := []string{absPath}
	if strings.TrimSpace(rootDir) == "" {
		return out
	}
	absRoot, err := filepath.Abs(rootDir)
	if err != nil {
		return out
	}
	cur := filepath.Dir(absPath)
	for cur != "" && cur != "/" && cur != "." && cur != absRoot {
		rel, rerr := filepath.Rel(absRoot, cur)
		if rerr != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			break
		}
		out = append(out, cur)
		next := filepath.Dir(cur)
		if next == cur {
			break
		}
		cur = next
	}
	return out
}
