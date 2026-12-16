package db

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// Artifact validation and canonical digests for RSI benchmark evidence.
//
// Artifact references are local files under configured artifact roots (default
// bench/results and data, override with OBSIDRA_RSI_ARTIFACT_ROOTS). URLs are
// never fetched; absolute paths, traversal, and symlink escapes are refused.
// Digests are SHA-256 over canonical JSON (sorted object keys, no whitespace).

const (
	rsiArtifactRefMax  = 500
	rsiArtifactMaxSize = 8 << 20
)

func rsiArtifactRoots(override []string) []string {
	if len(override) > 0 {
		return override
	}
	if raw := strings.TrimSpace(os.Getenv("OBSIDRA_RSI_ARTIFACT_ROOTS")); raw != "" {
		var out []string
		for _, part := range strings.Split(raw, string(filepath.ListSeparator)) {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, p)
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return []string{"bench/results", "data"}
}

// ValidateRSIArtifactRef validates a local artifact reference and returns the
// resolved regular-file path. It never performs network access.
func ValidateRSIArtifactRef(ref string, roots []string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", fmt.Errorf("artifact_ref is required")
	}
	if len(ref) > rsiArtifactRefMax {
		return "", fmt.Errorf("artifact_ref exceeds %d characters", rsiArtifactRefMax)
	}
	if strings.ContainsRune(ref, 0) || strings.Contains(ref, "\\") {
		return "", fmt.Errorf("artifact_ref contains forbidden characters")
	}
	lower := strings.ToLower(ref)
	if strings.Contains(lower, "://") || strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") || strings.HasPrefix(lower, "file:") {
		return "", fmt.Errorf("artifact_ref must be a local file reference, not a URL")
	}
	if filepath.IsAbs(ref) || strings.HasPrefix(ref, "/") || (len(ref) >= 2 && ref[1] == ':') {
		return "", fmt.Errorf("artifact_ref must be relative to a configured artifact root")
	}
	for _, seg := range strings.Split(ref, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("artifact_ref must not contain empty or traversal segments")
		}
	}
	cleaned := filepath.Clean(filepath.FromSlash(ref))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("artifact_ref escapes its artifact root")
	}
	for _, root := range rsiArtifactRoots(roots) {
		root = strings.TrimSpace(root)
		if root == "" {
			continue
		}
		rootAbs, err := filepath.Abs(root)
		if err != nil {
			continue
		}
		rootResolved, err := filepath.EvalSymlinks(rootAbs)
		if err != nil {
			continue // missing root is skipped; another root may exist
		}
		rootInfo, err := os.Stat(rootResolved)
		if err != nil || !rootInfo.IsDir() {
			continue
		}
		candidate := filepath.Join(rootAbs, cleaned)
		rel, err := filepath.Rel(rootAbs, candidate)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			continue
		}
		relResolved, err := filepath.Rel(rootResolved, resolved)
		if err != nil || relResolved == ".." || strings.HasPrefix(relResolved, ".."+string(filepath.Separator)) || filepath.IsAbs(relResolved) {
			return "", fmt.Errorf("artifact_ref resolves outside its configured artifact root")
		}
		info, err := os.Stat(resolved)
		if err != nil {
			continue
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("artifact_ref must point to a regular file")
		}
		if info.Size() > rsiArtifactMaxSize {
			return "", fmt.Errorf("artifact file exceeds %d bytes", rsiArtifactMaxSize)
		}
		return resolved, nil
	}
	return "", fmt.Errorf("artifact_ref not found under configured artifact roots")
}

// CanonicalJSONDigest returns the SHA-256 hex digest of canonical JSON: object
// keys sorted, no insignificant whitespace, numbers preserved verbatim.
func CanonicalJSONDigest(raw []byte) (string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("empty JSON document")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return "", fmt.Errorf("invalid JSON: %v", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return "", fmt.Errorf("invalid JSON: trailing content")
	}
	canonical, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("canonicalize JSON: %v", err)
	}
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:]), nil
}

// StrategyArtifactDigest is the canonical digest of a candidate's patch
// artifact. Promoted strategy versions use the same digest scheme.
func StrategyArtifactDigest(patch json.RawMessage) (string, error) {
	return CanonicalJSONDigest([]byte(patch))
}
