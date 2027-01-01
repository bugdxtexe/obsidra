package jsanalysis

import (
	"encoding/base64"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Source-map handling never fetches anything. A sourceMappingURL declares a
// candidate for later scoped retrieval; recovery reads only data URIs carried
// inside the analyzed body or files already present under the trusted
// workspace, with traversal, symlink and size bounds.
const (
	// maxSourceMapBytes bounds a workspace-local map file (and any map read
	// from disk). Inline data: URIs get a larger bound below because production
	// bundles routinely carry 5-20 MB inline maps.
	maxSourceMapBytes        = 2 << 20
	maxInlineSourceMapBytes  = 24 << 20
	maxSourceMapContentBytes = 32 << 20
	maxSourceMapSources      = 400
	maxSourceNameLength      = 512
)

var sourceMappingURLPattern = regexp.MustCompile(`//[#@]\s*sourceMappingURL=(.*)`)

type sourceMapResult struct {
	reference string
	url       string
	recovered bool
	sources   []string
	files     []sourceMapFile
	content   []byte
	warnings  []string
	degraded  bool
}

// analyzeSourceMap finds the last sourceMappingURL declaration, records its
// resolved candidate URL and, when safely possible, recovers the original
// source names and paired sourcesContent files. It also handles standalone
// SourceMap v3 JSON bodies (such as a directly captured .js.map file).
func analyzeSourceMap(body []byte, opts Options, resolver referenceResolver) sourceMapResult {
	var out sourceMapResult
	// Standalone .js.map body captured directly.
	if looksLikeStandaloneSourceMap(body) {
		files, err := parseSourceMapFiles(body)
		if err == nil && len(files) > 0 {
			out.reference = "inline-standalone-map"
			out.recovered = true
			out.files = files
			out.sources, out.content = flattenSourceMapFiles(files)
			return out
		}
	}
	// Search the WHOLE body for the declaration, not just its tail. The tail window
	// was 8 KiB while the decoder accepts inline maps up to 2 MiB, and an inline
	// base64 map is virtually always larger than 8 KiB (a 400-source map is ~28 KB),
	// so the declaration sat outside the window: real inline maps were never found,
	// no warning was emitted, and the 2 MiB bound and the "inline base64" support
	// were dead code for anything but toy inputs.
	//
	// The value itself is still bounded: only the declaration line is taken, and the
	// decoder enforces maxSourceMapBytes.
	search := body
	var reference string
	for _, location := range sourceMappingURLPattern.FindAllSubmatchIndex(search, -1) {
		value := string(search[location[2]:location[3]])
		if newline := strings.IndexByte(value, '\n'); newline >= 0 {
			value = value[:newline]
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value != "" {
			reference = value
		}
	}
	if reference == "" {
		return out
	}
	out.reference = reference
	if strings.HasPrefix(reference, "data:") {
		out.url = reference
		files, err := decodeInlineSourceMapFiles(reference)
		if err != nil {
			if strings.Contains(err.Error(), "size limit") {
				out.warnings = append(out.warnings, "The inline source map exceeds the recovery size limit, so original sources were not recovered.")
			} else {
				out.warnings = append(out.warnings, "The inline source map could not be parsed, so original sources were not recovered.")
			}
			out.degraded = true
			return out
		}
		out.recovered = true
		out.files = files
		out.sources, out.content = flattenSourceMapFiles(files)
		return out
	}
	kind := classifyReference(reference)
	if kind == "" {
		kind = refPath
	}
	resolved, _ := resolver.resolve(reference, kind)
	out.url = resolved
	if strings.TrimSpace(opts.Workspace) == "" {
		return out
	}
	files, ok, warning := recoverLocalSourceMapFiles(reference, strings.TrimSpace(opts.Workspace))
	if warning != "" {
		out.warnings = append(out.warnings, warning)
		out.degraded = true
		return out
	}
	if ok {
		out.recovered = true
		out.files = files
		out.sources, out.content = flattenSourceMapFiles(files)
	}
	return out
}

func flattenSourceMapFiles(files []sourceMapFile) ([]string, []byte) {
	sources := make([]string, 0, len(files))
	var contentBuf strings.Builder
	for _, f := range files {
		sources = append(sources, f.Name)
		srcBody := strings.TrimSpace(f.Code)
		if srcBody == "" || contentBuf.Len() >= maxSourceMapContentBytes {
			continue
		}
		rem := maxSourceMapContentBytes - contentBuf.Len()
		if len(srcBody) > rem {
			srcBody = srcBody[:rem]
		}
		if contentBuf.Len() > 0 {
			contentBuf.WriteByte('\n')
		}
		contentBuf.WriteString(srcBody)
	}
	return sources, []byte(contentBuf.String())
}

// recoverLocalSourceMapFiles reads a workspace-local source map. It returns a
// warning when the reference or the local layout is unsafe; a plain missing
// file is not a warning because recovery is opportunistic.
func recoverLocalSourceMapFiles(reference, workspace string) (files []sourceMapFile, ok bool, warning string) {
	if urlSchemePattern.MatchString(reference) || strings.HasPrefix(reference, "//") {
		// Remote references stay candidates; no local file can satisfy them.
		return nil, false, ""
	}
	if strings.HasPrefix(reference, "/") || strings.ContainsAny(reference, "\\\x00") {
		return nil, false, "The source map reference is not path-local, so local recovery was skipped."
	}
	for _, segment := range strings.Split(reference, "/") {
		if segment == ".." || segment == "" {
			return nil, false, "The source map reference escapes the workspace, so local recovery was skipped."
		}
	}
	root, err := os.Lstat(workspace)
	if err != nil || !root.IsDir() || root.Mode()&os.ModeSymlink != 0 {
		return nil, false, "The source map workspace is not a trusted directory, so recovery was refused."
	}
	clean := filepath.Clean(filepath.FromSlash(reference))
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) || filepath.IsAbs(clean) {
		return nil, false, "The source map reference escapes the workspace, so local recovery was skipped."
	}
	current := workspace
	components := strings.Split(clean, string(filepath.Separator))
	var final os.FileInfo
	for i, component := range components {
		current = filepath.Join(current, component)
		info, err := os.Lstat(current)
		if err != nil {
			if os.IsNotExist(err) && i == len(components)-1 {
				return nil, false, ""
			}
			return nil, false, "The local source map could not be inspected, so recovery was skipped."
		}
		if info.Mode()&os.ModeSymlink != 0 {
			if i == len(components)-1 {
				return nil, false, "The local source map is a symlink, so recovery was refused."
			}
			return nil, false, "The local source map path crosses a symlink, so recovery was refused."
		}
		if i < len(components)-1 && !info.IsDir() {
			return nil, false, "The local source map path crosses a non-directory, so recovery was refused."
		}
		if i == len(components)-1 {
			final = info
		}
	}
	if final == nil || !final.Mode().IsRegular() {
		return nil, false, "The local source map is not a regular file, so recovery was refused."
	}
	if final.Size() > maxSourceMapBytes {
		return nil, false, "The local source map exceeds the recovery size limit, so it was not read."
	}
	raw, err := os.ReadFile(filepath.Join(workspace, clean))
	if err != nil {
		return nil, false, "The local source map could not be read, so recovery was skipped."
	}
	files, err = parseSourceMapFiles(raw)
	if err != nil {
		return nil, false, "The local source map could not be parsed, so original sources were not recovered."
	}
	return files, true, ""
}

func decodeInlineSourceMapFiles(reference string) ([]sourceMapFile, error) {
	comma := strings.Index(reference, ",")
	if comma < 0 {
		return nil, errors.New("jsanalysis: data source map has no payload")
	}
	payload := reference[comma+1:]
	var raw []byte
	if strings.Contains(reference[:comma], ";base64") {
		// Percent-encoded base64 (%2B/%2F/%3D) and unpadded payloads are both
		// common in inline data: URIs. PathUnescape (not QueryUnescape) keeps
		// literal '+' characters intact.
		if unescaped, err := url.PathUnescape(payload); err == nil {
			payload = unescaped
		}
		payload = strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			}
			return r
		}, payload)
		if len(payload) > maxInlineSourceMapBytes*2 {
			return nil, errors.New("jsanalysis: data source map exceeds the recovery size limit")
		}
		decoded, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(payload)
		}
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(payload)
		}
		if err != nil {
			return nil, err
		}
		raw = decoded
	} else {
		if unescaped, err := url.PathUnescape(payload); err == nil {
			payload = unescaped
		}
		raw = []byte(payload)
	}
	if len(raw) > maxInlineSourceMapBytes {
		return nil, errors.New("jsanalysis: data source map exceeds the recovery size limit")
	}
	return parseSourceMapFiles(raw)
}
