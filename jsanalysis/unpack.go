package jsanalysis

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// LogicalModule represents one addressable unit of code inside a captured JS
// bundle: either an original source file unpacked from a SourceMap, a Webpack
// module entry, or a top-level beautified section cut cleanly on brace-depth 0.
type LogicalModule struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"` // sourcemap | webpack_module | beautified_section
	Vendor    bool   `json:"vendor,omitempty"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Bytes     int    `json:"bytes"`
	Code      string `json:"-"` // never dumped wholesale into DB metadata
}

// ModuleSummary is the compact metadata persisted in js_analysis_records.
type ModuleSummary struct {
	Name      string `json:"name"`
	Kind      string `json:"kind"`
	Vendor    bool   `json:"vendor,omitempty"`
	StartLine int    `json:"start_line"`
	EndLine   int    `json:"end_line"`
	Bytes     int    `json:"bytes"`
}

const (
	maxUnpackedModules    = 120
	maxSectionTargetLines = 260
	maxSectionHardLines   = 360
	maxWebpackScanBytes   = 2 << 20
)

var (
	webpackModuleEntryPattern = regexp.MustCompile(`(?m)^\s*(?:["']([^"'\n]{1,120})["']|(\d{1,8}))\s*:\s*(?:function\s*\([^)]*\)|(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>)\s*\{`)
)

// looksLikeStandaloneSourceMap checks whether raw bytes are a SourceMap v3 JSON
// document (e.g. a directly captured .js.map response).
func looksLikeStandaloneSourceMap(body []byte) bool {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) < 20 || trimmed[0] != '{' {
		return false
	}
	// Production source maps put these keys in arbitrary order: Stripe's maps
	// start with a multi-megabyte "mappings" string before "version"/"sources",
	// while others list hundreds of long sources before "sourcesContent".
	// Search the whole JSON body instead of a fixed head window.
	if !bytes.Contains(trimmed, []byte(`"version"`)) ||
		!bytes.Contains(trimmed, []byte(`"sources"`)) ||
		(!bytes.Contains(trimmed, []byte(`"mappings"`)) && !bytes.Contains(trimmed, []byte(`"sourcesContent"`))) {
		return false
	}
	// Require actual SourceMap v3 JSON shape: a JS object literal that merely
	// contains the strings "version"/"sources"/"mappings" is not a source map.
	var probe struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		Mappings       string   `json:"mappings"`
		SourcesContent []string `json:"sourcesContent"`
	}
	return json.Unmarshal(trimmed, &probe) == nil && probe.Version > 0 &&
		len(probe.Sources) > 0 && (probe.Mappings != "" || len(probe.SourcesContent) > 0)
}

// sourceMapFile pairs one original source path with its recovered source body.
type sourceMapFile struct {
	Name   string
	Code   string
	Vendor bool
}

// parseSourceMapFiles extracts paired (sourcePath, sourceContent) entries from
// a raw SourceMap v3 JSON document.
func parseSourceMapFiles(raw []byte) ([]sourceMapFile, error) {
	var doc struct {
		Version        int      `json:"version"`
		Sources        []string `json:"sources"`
		SourcesContent []string `json:"sourcesContent"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	out := make([]sourceMapFile, 0, min(len(doc.Sources), maxSourceMapSources))
	totalBytes := 0
	for i, srcName := range doc.Sources {
		if len(out) >= maxSourceMapSources {
			break
		}
		srcName = strings.TrimSpace(srcName)
		if srcName == "" || len(srcName) > maxSourceNameLength {
			continue
		}
		code := ""
		if i < len(doc.SourcesContent) {
			code = doc.SourcesContent[i]
		}
		if totalBytes+len(code) > maxSourceMapContentBytes {
			code = ""
		} else {
			totalBytes += len(code)
		}
		out = append(out, sourceMapFile{
			Name:   srcName,
			Code:   code,
			Vendor: isVendorSourcePath(srcName),
		})
	}
	return out, nil
}

func isVendorSourcePath(src string) bool {
	lower := strings.ToLower(strings.ReplaceAll(src, "\\", "/"))
	return strings.Contains(lower, "/node_modules/") ||
		strings.HasPrefix(lower, "node_modules/") ||
		strings.Contains(lower, "webpack/runtime/") ||
		strings.Contains(lower, "webpack/bootstrap") ||
		strings.Contains(lower, "(webpack)/")
}

// UnpackModules splits a captured JS body (and any recovered source map) into
// clean, addressable LogicalModules suitable for workbench reading (`js_read`),
// search (`js_search`), and per-module deep reverse engineering.
func UnpackModules(body []byte, smFiles []sourceMapFile) []LogicalModule {
	// 1. Standalone source map or recovered sourcesContent: best possible fidelity.
	if len(smFiles) == 0 && looksLikeStandaloneSourceMap(body) {
		if parsed, err := parseSourceMapFiles(body); err == nil {
			smFiles = parsed
		}
	}
	// Inline source maps (data: URIs) are recoverable without a workspace, so
	// js_read/js_search/js_deep_analyze can address their original modules too.
	if len(smFiles) == 0 && bytes.Contains(body, []byte("sourceMappingURL=")) {
		if sm := analyzeSourceMap(body, Options{}, referenceResolver{}); len(sm.files) > 0 {
			smFiles = sm.files
		}
	}
	var fromMap []LogicalModule
	// First-party sources come first and get the module budget before vendor
	// sources; a map whose first 120 sources are node_modules must not starve
	// first-party code out of js_read/js_search/deep RE.
	for _, f := range smFiles {
		if f.Vendor || strings.TrimSpace(f.Code) == "" {
			continue
		}
		formatted := string(BeautifyJS([]byte(f.Code)))
		lines := countLines([]byte(formatted))
		fromMap = append(fromMap, LogicalModule{
			Name:      cleanModuleName(f.Name),
			Kind:      "sourcemap",
			Vendor:    f.Vendor,
			StartLine: 1,
			EndLine:   lines,
			Bytes:     len(formatted),
			Code:      formatted,
		})
		if len(fromMap) >= maxUnpackedModules {
			break
		}
	}
	if len(fromMap) < maxUnpackedModules {
		for _, f := range smFiles {
			if !f.Vendor || strings.TrimSpace(f.Code) == "" {
				continue
			}
			formatted := string(BeautifyJS([]byte(f.Code)))
			lines := countLines([]byte(formatted))
			fromMap = append(fromMap, LogicalModule{
				Name:      cleanModuleName(f.Name),
				Kind:      "sourcemap",
				Vendor:    true,
				StartLine: 1,
				EndLine:   lines,
				Bytes:     len(formatted),
				Code:      formatted,
			})
			if len(fromMap) >= maxUnpackedModules {
				break
			}
		}
	}
	if len(fromMap) > 0 {
		return fromMap
	}

	beautified := BeautifyJS(body)
	if len(beautified) == 0 {
		return nil
	}

	// 2. Try splitting Webpack module map entries when present.
	if bytes.Contains(body, []byte("webpackChunk")) || bytes.Contains(body, []byte("__webpack_modules__")) ||
		bytes.Contains(body, []byte("__webpack_require__")) {
		if mods := splitWebpackModules(beautified); len(mods) >= 2 {
			return mods
		}
	}

	// 3. Fall back to clean brace-depth-0 sections over the beautified file so
	// deep-read chunks never slice mid-function.
	return splitBeautifiedSections(string(beautified))
}

func cleanModuleName(name string) string {
	n := strings.TrimSpace(name)
	n = strings.TrimPrefix(n, "webpack:///")
	n = strings.TrimPrefix(n, "webpack://")
	n = strings.TrimPrefix(n, "./")
	if n == "" {
		return "unnamed.js"
	}
	return n
}

// splitWebpackModules extracts individual `{ modId: (e, t, r) => { ... } }`
// modules from a beautified Webpack bundle.
func splitWebpackModules(beautified []byte) []LogicalModule {
	src := beautified
	if len(src) > maxWebpackScanBytes {
		src = src[:maxWebpackScanBytes]
	}
	matches := webpackModuleEntryPattern.FindAllSubmatchIndex(src, -1)
	if len(matches) < 2 {
		return nil
	}
	var out []LogicalModule
	lineIx := newLineIndex(src) // TR-15
	lastEnd := 0
	for _, m := range matches {
		if len(out) >= maxUnpackedModules {
			break
		}
		if m[0] < lastEnd {
			continue
		}
		openBrace := m[1] - 1
		closeBrace := matchBalancedBrace(src, openBrace)
		if closeBrace <= openBrace {
			continue
		}
		modBody := string(src[m[0] : closeBrace+1])
		// Skip tiny 1-line stub/re-export entries unless there are very few modules.
		if len(modBody) < 60 {
			continue
		}
		modID := ""
		if m[2] >= 0 && m[3] > m[2] {
			modID = string(src[m[2]:m[3]])
		} else if m[4] >= 0 && m[5] > m[4] {
			modID = string(src[m[4]:m[5]])
		}
		startLine := lineIx.lineAt(m[0])
		endLine := lineIx.lineAt(closeBrace)
		out = append(out, LogicalModule{
			Name:      "webpack:" + modID,
			Kind:      "webpack_module",
			Vendor:    isVendorSourcePath(modID),
			StartLine: startLine,
			EndLine:   endLine,
			Bytes:     len(modBody),
			Code:      modBody,
		})
		lastEnd = closeBrace + 1
	}
	return out
}

// matchBalancedBrace finds the closing `}` matching the `{` at openIdx,
// respecting string literals, template literals, and comments.
func matchBalancedBrace(src []byte, openIdx int) int {
	if openIdx < 0 || openIdx >= len(src) || src[openIdx] != '{' {
		return -1
	}
	depth := 0
	const (
		sCode = iota
		sSingle
		sDouble
		sTemplate
		sLine
		sBlock
	)
	state := sCode
	for i := openIdx; i < len(src); i++ {
		c := src[i]
		switch state {
		case sCode:
			if c == '/' && i+1 < len(src) && src[i+1] == '/' {
				state = sLine
				i++
				continue
			}
			if c == '/' && i+1 < len(src) && src[i+1] == '*' {
				state = sBlock
				i++
				continue
			}
			if c == '\'' {
				state = sSingle
			} else if c == '"' {
				state = sDouble
			} else if c == '`' {
				state = sTemplate
			} else if c == '{' {
				depth++
			} else if c == '}' {
				depth--
				if depth == 0 {
					return i
				}
			}
		case sSingle:
			if c == '\\' {
				i++
			} else if c == '\'' || c == '\n' {
				state = sCode
			}
		case sDouble:
			if c == '\\' {
				i++
			} else if c == '"' || c == '\n' {
				state = sCode
			}
		case sTemplate:
			if c == '\\' {
				i++
			} else if c == '`' {
				state = sCode
			}
		case sLine:
			if c == '\n' {
				state = sCode
			}
		case sBlock:
			if c == '*' && i+1 < len(src) && src[i+1] == '/' {
				state = sCode
				i++
			}
		}
	}
	return -1
}

// splitBeautifiedSections slices beautified JS into logical sections of
// ~260 lines, preferring top-level brace-depth-0 boundaries so functions and
// classes stay intact.
func splitBeautifiedSections(text string) []LogicalModule {
	lines := strings.Split(text, "\n")
	if len(lines) <= maxSectionHardLines {
		return []LogicalModule{{
			Name:      "section_1",
			Kind:      "beautified_section",
			StartLine: 1,
			EndLine:   len(lines),
			Bytes:     len(text),
			Code:      text,
		}}
	}
	var out []LogicalModule
	start := 0
	depth := 0
	secIdx := 1
	for i, line := range lines {
		// Approximate top-level brace depth per line (ignores strings quickly via count).
		for _, ch := range line {
			if ch == '{' {
				depth++
			} else if ch == '}' && depth > 0 {
				depth--
			}
		}
		span := i - start + 1
		isBoundary := (span >= maxSectionTargetLines && depth == 0) || span >= maxSectionHardLines || i == len(lines)-1
		if isBoundary {
			chunk := strings.Join(lines[start:i+1], "\n")
			out = append(out, LogicalModule{
				Name:      "section_" + strconv.Itoa(secIdx),
				Kind:      "beautified_section",
				StartLine: start + 1,
				EndLine:   i + 1,
				Bytes:     len(chunk),
				Code:      chunk,
			})
			secIdx++
			start = i + 1
			if len(out) >= maxUnpackedModules {
				break
			}
		}
	}
	return out
}

// SummarizeModules strips raw code bodies for safe persistence in DB metadata.
func SummarizeModules(mods []LogicalModule) []ModuleSummary {
	out := make([]ModuleSummary, 0, len(mods))
	for _, m := range mods {
		out = append(out, ModuleSummary{
			Name:      m.Name,
			Kind:      m.Kind,
			Vendor:    m.Vendor,
			StartLine: m.StartLine,
			EndLine:   m.EndLine,
			Bytes:     m.Bytes,
		})
	}
	return out
}
