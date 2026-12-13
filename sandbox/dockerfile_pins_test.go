package sandbox

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every sandbox Dockerfile's base images must be pinned by digest
// (tag@sha256:...), so a rebuild runs the reviewed base and not whatever
// the tag points to that day. Scoped to the sandbox images ported here:
// Obsidra's main Dockerfile pins by bare digest (golang@sha256:...) and
// Dockerfile.bench is unpinned pre-existing content; both are outside
// this port's scope and must not be silently rewritten to satisfy this
// test.
func TestDockerfileBaseImagesArePinnedByDigest(t *testing.T) {
	var files []string
	for _, name := range []string{"Dockerfile.runner", "Dockerfile.worker", "Dockerfile.egress-proxy"} {
		f := filepath.Join("..", name)
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("%s not found next to the module root: %v", name, err)
		}
		files = append(files, f)
	}
	digest := regexp.MustCompile(`^[^@\s]+:[^@\s]+@sha256:[0-9a-f]{64}$`)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("read %s: %v", f, err)
		}
		stages := map[string]bool{}
		froms := 0
		for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 0 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			froms++
			args := fields[1:]
			for len(args) > 0 && strings.HasPrefix(args[0], "--") {
				args = args[1:]
			}
			if len(args) == 0 {
				t.Errorf("%s:%d: FROM without an image", f, i+1)
				continue
			}
			image := args[0]
			if !stages[strings.ToLower(image)] && image != "scratch" && !digest.MatchString(image) {
				t.Errorf("%s:%d: FROM %s is not pinned as tag@sha256:<digest>", f, i+1, image)
			}
			if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
				stages[strings.ToLower(args[2])] = true
			}
		}
		if froms == 0 {
			t.Errorf("%s: no FROM line", f)
		}
	}
}

// Dockerfile.worker must install a pinned ffuf release with verified
// SHA-256 checksums, place the binary on /usr/local/bin/ffuf alongside
// /opt/wordlists. Obsidra's main Dockerfile ships no ffuf, so the pinned
// values (ported from ARTEX, where worker and main pins must match) are
// asserted directly here.
func TestWorkerDockerfilePinsFfuf(t *testing.T) {
	parseArgs := func(path string) (string, map[string]string) {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		text := strings.ReplaceAll(string(raw), "\r\n", "\n")
		args := map[string]string{}
		for _, line := range strings.Split(text, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.HasPrefix(trimmed, "ARG ") {
				continue
			}
			kv := strings.TrimSpace(strings.TrimPrefix(trimmed, "ARG "))
			k, v, ok := strings.Cut(kv, "=")
			if ok {
				args[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		return text, args
	}

	workerText, workerArgs := parseArgs(filepath.Join("..", "Dockerfile.worker"))
	wantPins := map[string]string{
		"FFUF_VERSION":      "v2.3.0",
		"FFUF_SHA256_AMD64": "b2a3c725fcb9da175159682f54d6e9149f2905b00d84d155e7efc5d599975ceb",
		"FFUF_SHA256_ARM64": "e2d712615d53da797ee929006e41f2df5a7960a5353133db9c150ddaa22ae4e8",
	}

	sha256Re := regexp.MustCompile(`^[0-9a-f]{64}$`)
	for key, want := range wantPins {
		got := workerArgs[key]
		if got == "" {
			t.Fatalf("Dockerfile.worker missing ARG %s", key)
		}
		if got != want {
			t.Errorf("Dockerfile.worker %s = %q, want pinned %q", key, got, want)
		}
		if strings.Contains(key, "SHA256") && !sha256Re.MatchString(got) {
			t.Errorf("Dockerfile.worker %s = %q is not a 64-hex SHA-256 digest", key, got)
		}
	}
	for _, needle := range []string{"sha256sum", "/usr/local/bin/ffuf", "FFUF_WORDLISTS_DIR=/opt/wordlists"} {
		if !strings.Contains(workerText, needle) {
			t.Errorf("Dockerfile.worker missing expected %q", needle)
		}
	}
}

// The Skill tool's base directory and ${SKILL_DIR} name the panel skill dir,
// and in sandbox mode the agent's Bash runs in the worker, so the worker must
// ship skills at the panel path for skill scripts/ and references/ to resolve.
func TestWorkerImageShipsSkillsAtPanelPath(t *testing.T) {
	read := func(f string) string {
		raw, err := os.ReadFile(filepath.Join("..", f))
		if err != nil {
			t.Fatal(err)
		}
		return strings.ReplaceAll(string(raw), "\r\n", "\n")
	}
	for _, f := range []string{"Dockerfile", "Dockerfile.worker"} {
		if !strings.Contains(read(f), "\nCOPY skills/ /app/skills/\n") {
			t.Errorf("%s does not COPY skills/ to /app/skills/", f)
		}
	}
	if !strings.Contains(read("Dockerfile.worker"), "\nRUN chmod -R a+rX /app/skills\n") {
		t.Error("Dockerfile.worker does not make /app/skills readable by the worker user")
	}

	for _, line := range strings.Split(read(".dockerignore"), "\n") {
		switch strings.TrimSpace(line) {
		case "skills", "skills/", "/skills", "skills/**":
			t.Errorf(".dockerignore excludes skills/ from the build context: %q", line)
		}
	}
}
