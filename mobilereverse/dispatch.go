package mobilereverse

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	maxClassBytes      = 400
	maxMemberNameBytes = 300
)

var (
	decompileClass = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*(\.[A-Za-z_$][A-Za-z0-9_$]*)*$`)
	classDescr     = regexp.MustCompile(`^L[A-Za-z0-9_$/]+;$`)
	nativeMember   = regexp.MustCompile(`^lib/[A-Za-z0-9_-]+/[A-Za-z0-9_.+-]+\.so$`)
)

func execLookPath(name string) (string, error) { return exec.LookPath(name) }

func absPath(path string) string {
	if path == "" {
		return ""
	}
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return filepath.Clean(path)
}

// Normalize validates selectors and resolves the one ambiguity in the Biaz
// request contract: a JADX decompile request with no class selector and no
// explicit mode:full is a DEX class index request (no JVM), never a full pass.
func Normalize(in Request) (Request, error) {
	r := in
	r.Action = strings.ToLower(strings.TrimSpace(r.Action))
	r.TaskID = strings.TrimSpace(r.TaskID)
	r.Path = strings.TrimSpace(r.Path)
	r.Class = strings.TrimSpace(r.Class)
	r.Members()
	r.Retry = in.Retry
	if r.Action == "status" {
		return r, fmt.Errorf("status is read-only; use Queue.Status")
	}
	if _, _, _, _, ok := resourceFor(r.Action); !ok {
		return r, fmt.Errorf("unknown action %q (want index|decompile|apktool|manifest|signatures|native_strings)", in.Action)
	}
	if r.Path == "" {
		return r, fmt.Errorf("path is required")
	}
	// normalize an optional JVM descriptor (Lcom/example/A;) into the dotted
	// JADX spelling used by the class index and --single-class.
	if classDescr.MatchString(r.Class) {
		r.Class = strings.ReplaceAll(r.Class[1:len(r.Class)-1], "/", ".")
	}
	switch r.Action {
	case "decompile":
		mode := strings.ToLower(strings.TrimSpace(r.Mode))
		switch mode {
		case "", "auto":
			r.Mode = ""
		case "full":
			r.Mode = "full"
		default:
			return r, fmt.Errorf("mode must be auto or full")
		}
		if r.Mode == "full" {
			if r.Class != "" || len(r.Classes) > 0 {
				return r, fmt.Errorf("mode:full does not accept class/classes selectors")
			}
			if r.Retry {
				return r, fmt.Errorf("full decompile jobs cannot be retried; reuse the partial artifacts and request missing classes")
			}
		} else if r.Retry && r.Class == "" && len(r.Classes) == 0 {
			return r, fmt.Errorf("only targeted jobs can be retried")
		}
		if r.Class != "" && len(r.Classes) > 0 {
			return r, fmt.Errorf("class and classes cannot be used together")
		}
		if len(r.Classes) > 1 {
			return r, fmt.Errorf("class batch decompile requires the Java batch helper, which this lite port omits; request one class per job or mode:full")
		}
		if len(r.Classes) == 1 {
			if strings.TrimSpace(r.Classes[0]) != "" {
				r.Class = strings.TrimSpace(r.Classes[0])
			}
			r.Classes = nil
		}
		if r.Class != "" {
			if len(r.Class) > maxClassBytes || !decompileClass.MatchString(r.Class) {
				return r, fmt.Errorf("invalid jadx class name %q", r.Class)
			}
		}
		if r.Mode != "full" && r.Class == "" {
			// Default JADX request: build the lightweight class index only.
			r.Action = "index"
			r.Mode = ""
			if r.Retry {
				return r, fmt.Errorf("only targeted jobs can be retried; the class index is deterministic and never uses a JVM")
			}
		}
		if r.Member != "" {
			return r, fmt.Errorf("decompile does not accept member")
		}
		r.Classes = nil
	case "index":
		if r.Class != "" || len(r.Classes) > 0 || r.Mode != "" || r.Member != "" {
			return r, fmt.Errorf("index does not accept class/classes/mode/member selectors")
		}
		if r.Retry {
			return r, fmt.Errorf("the class index is deterministic and does not use retry")
		}
	case "apktool", "manifest", "signatures":
		if r.Class != "" || len(r.Classes) > 0 || r.Mode != "" || r.Member != "" {
			return r, fmt.Errorf("%s does not accept class/classes/mode/member selectors", r.Action)
		}
		if r.Action == "manifest" && r.Retry {
			return r, fmt.Errorf("manifest query is deterministic and does not use retry")
		}
		if r.Action == "signatures" && r.Retry {
			return r, fmt.Errorf("signature query is deterministic and does not use retry")
		}
	case "native_strings":
		if r.Class != "" || len(r.Classes) > 0 || r.Mode != "" {
			return r, fmt.Errorf("native_strings only accepts the path and a lib/<ABI>/<name>.so member")
		}
		if len(r.Member) > maxMemberNameBytes || !nativeMember.MatchString(r.Member) {
			return r, fmt.Errorf("native_strings member must be lib/<ABI>/<name>.so")
		}
	}
	if r.Member != "" && r.Action != "native_strings" {
		return r, fmt.Errorf("%s does not accept member", r.Action)
	}
	return r, nil
}

// Members normalizes selector whitespace in place; kept separate so Normalize
// stays readable and the validation order is explicit.
func (r *Request) Members() {
	trimmed := make([]string, 0, len(r.Classes))
	for _, c := range r.Classes {
		if c = strings.TrimSpace(c); c != "" {
			trimmed = append(trimmed, c)
		}
	}
	r.Classes = trimmed
	r.Mode = strings.TrimSpace(r.Mode)
	r.Member = strings.TrimSpace(r.Member)
}

// toolInfo is the content-addressed identity of the resolved toolchain.
type toolInfo struct {
	binary   string
	identity string
	javaHome string
	profile  string
}

func javaHome() string {
	home := strings.TrimSpace(os.Getenv("JAVA_HOME"))
	if home == "" {
		return ""
	}
	return filepath.Clean(home)
}

// jadxLibraries mirrors Biaz's lookup of the official ZIP layout and
// Homebrew's libexec layout; a batch helper would use the same jars.
func jadxLibraries(binary string) []string {
	p, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return nil
	}
	for _, dir := range []string{
		filepath.Join(filepath.Dir(p), "..", "lib"),
		filepath.Join(filepath.Dir(p), "..", "libexec", "lib"),
	} {
		jars, _ := filepath.Glob(filepath.Join(dir, "*.jar"))
		found := false
		for _, jar := range jars {
			if strings.HasPrefix(filepath.Base(jar), "jadx-") {
				found = true
			}
		}
		if found {
			slices.Sort(jars)
			return jars
		}
	}
	return nil
}

// statIdentity returns a stable token for a resolved executable or jar.
func statIdentity(path string) (string, error) {
	resolved := path
	if real, err := filepath.EvalSymlinks(path); err == nil {
		resolved = real
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s:%d:%d", resolved, info.Size(), info.ModTime().UnixNano()), nil
}

func (q *Queue) lookPath(name string) (string, error) {
	path, err := q.cfg.LookPath(name)
	if err != nil {
		return "", err
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "", fmt.Errorf("%s not found", name)
	}
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	return path, nil
}

// resolveTool resolves the executable and computes the tool identity/profile.
// The identity covers binary stat, JADX jars and the java binary so a rebuilt
// toolchain cannot reuse an old cache entry.
func (q *Queue) resolveTool(r Request) (toolInfo, error) {
	info := toolInfo{javaHome: javaHome()}
	if r.Action == "index" {
		info.identity = "builtin:dex-index:v1"
		info.profile = profileFor(info.identity, info.javaHome)
		return info, nil
	}
	name := ""
	switch r.Action {
	case "decompile":
		name = "jadx"
	case "apktool":
		name = "apktool"
	case "manifest":
		name = "aapt"
	case "signatures":
		name = "apksigner"
	case "native_strings":
		name = "strings"
	}
	binary, err := q.lookPath(name)
	if err != nil {
		return toolInfo{}, fmt.Errorf("%s is not available: %w", name, err)
	}
	info.binary = binary
	parts := []string{}
	stat, err := statIdentity(binary)
	if err != nil {
		return toolInfo{}, fmt.Errorf("%s is not executable: %w", name, err)
	}
	parts = append(parts, stat)
	if r.Action == "decompile" {
		for _, jar := range jadxLibraries(binary) {
			st, err := statIdentity(jar)
			if err != nil {
				return toolInfo{}, err
			}
			parts = append(parts, st)
		}
	}
	// jadx/apktool/apksigner wrappers may invoke java; fold its identity in.
	if r.Action == "decompile" || r.Action == "apktool" || r.Action == "signatures" {
		if java, err := q.lookPath("java"); err == nil {
			if st, err := statIdentity(java); err == nil {
				parts = append(parts, "java:"+st)
			}
		}
	}
	info.identity = strings.Join(parts, "\x00")
	info.profile = profileFor(info.identity, info.javaHome)
	return info, nil
}

func profileFor(identity, javaHome string) string {
	h := sha256.Sum256([]byte(identity + "\x00" + javaHome + "\x00" + profileVersion))
	return hex.EncodeToString(h[:])
}

// options builds the canonical execution-options string folded into the job ID.
func optionsFor(r Request) string {
	switch r.Action {
	case "index":
		return "dex_index\x00builtin:dex-index:v1\x00profile-v1"
	case "decompile":
		return "jadx\x00no-res,j4,xmx4096m,v1\x00" + r.Mode + "\x00" + r.Class
	case "apktool":
		return "apktool\x00\x00profile-v1"
	case "manifest":
		return "manifest\x00\x00profile-v1"
	case "signatures":
		return "apk_signatures\x00\x00profile-v1"
	case "native_strings":
		return "native_strings\x00" + r.Member + "\x00profile-v1"
	}
	return ""
}

func jobID(sampleSHA string, info toolInfo, r Request) string {
	h := sha256.Sum256([]byte(sampleSHA + "\x00" + info.identity + "\x00" + info.javaHome + "\x00" + optionsFor(r) + "\x00" + info.profile))
	return hex.EncodeToString(h[:])
}

// fullJobID computes the deterministic ID of the full-pass JADX job for the
// same sample/toolchain, used for zero-JVM class reuse.
func fullJobID(sampleSHA string, info toolInfo) string {
	return jobID(sampleSHA, info, Request{Action: "decompile", Mode: "full"})
}

// classSourceRel is the JADX output path for a dotted class name.
func classSourceRel(class string) string {
	return filepath.Join("sources", filepath.FromSlash(strings.ReplaceAll(class, ".", "/"))+".java")
}

func classSourcePath(outputDir, class string) string {
	return filepath.Join(outputDir, classSourceRel(class))
}
