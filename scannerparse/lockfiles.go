package scannerparse

import (
	"encoding/json"
	"path"
	"sort"
	"strconv"
	"strings"
)

// ParseLockfiles extracts dependencies from lockfiles keyed by filename:
// requirements.txt, package-lock.json, go.mod/go.sum, Cargo.lock.
func ParseLockfiles(files map[string]string) []PackageDep {
	keys := make([]string, 0, len(files))
	for k := range files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []PackageDep
	for _, name := range keys {
		content := files[name]
		switch path.Base(strings.ReplaceAll(name, `\`, "/")) {
		case "requirements.txt":
			out = append(out, parseRequirements(content, name)...)
		case "package-lock.json":
			out = append(out, parsePackageLock(content, name)...)
		case "go.mod":
			out = append(out, parseGoMod(content, name)...)
		case "go.sum":
			out = append(out, parseGoSum(content, name)...)
		case "Cargo.lock":
			out = append(out, parseCargoLock(content, name)...)
		}
	}
	return out
}

// parseRequirements handles "name==ver", "name>=ver", bare "name",
// extras ("name[extra]==ver") and environment markers ("name==ver; ...").
func parseRequirements(content, source string) []PackageDep {
	var out []PackageDep
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, `\`))
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
			continue
		}
		if idx := strings.Index(line, " #"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if idx := strings.Index(line, ";"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		if line == "" {
			continue
		}
		name, version := "", ""
		if idx := strings.Index(line, " @ "); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
		} else if idx, opLen := requirementOperator(line); idx >= 0 {
			name = strings.TrimSpace(line[:idx])
			rest := strings.TrimSpace(line[idx+opLen:])
			// rest can be empty ("foo==") or consist only of separators:
			// FieldsFunc then returns no fields, and an unchecked [0]
			// panics on one malformed untrusted line.
			if fields := strings.FieldsFunc(rest, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t' || r == ';'
			}); len(fields) > 0 {
				version = fields[0]
			}
		} else {
			name = line
		}
		if idx := strings.Index(name, "["); idx >= 0 {
			name = strings.TrimSpace(name[:idx])
		}
		if name == "" || strings.ContainsAny(name, " \t") {
			continue
		}
		out = append(out, PackageDep{Ecosystem: "pypi", Name: name, Version: version, Source: source})
	}
	return out
}

var requirementOps = []string{"===", "==", ">=", "<=", "~=", "!=", ">", "<"}

// requirementOperator returns the index and length of the earliest
// version operator in line, or -1.
func requirementOperator(line string) (int, int) {
	best, bestLen := -1, 0
	for _, op := range requirementOps {
		if idx := strings.Index(line, op); idx >= 0 && (best < 0 || idx < best) {
			best, bestLen = idx, len(op)
		}
	}
	return best, bestLen
}

type packageLockEntry struct {
	Version string `json:"version"`
}

type packageLockDep struct {
	Version      string                    `json:"version"`
	Dependencies map[string]packageLockDep `json:"dependencies"`
}

type packageLock struct {
	Packages     map[string]packageLockEntry `json:"packages"`
	Dependencies map[string]packageLockDep   `json:"dependencies"`
}

// parsePackageLock reads lockfileVersion 2/3 "packages" keys
// ("node_modules/<name>", name taken after the last node_modules/ so
// nested copies resolve to the inner package), falling back to the
// v1 nested "dependencies" tree when no packages entries yield deps.
func parsePackageLock(content, source string) []PackageDep {
	var lock packageLock
	if err := json.Unmarshal([]byte(content), &lock); err != nil {
		return nil
	}
	var out []PackageDep
	seen := map[string]bool{}
	add := func(name, version string) {
		if name == "" {
			return
		}
		key := name + "@" + version
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, PackageDep{Ecosystem: "npm", Name: name, Version: version, Source: source})
	}
	if len(lock.Packages) > 0 {
		keys := make([]string, 0, len(lock.Packages))
		for k := range lock.Packages {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			idx := strings.LastIndex(k, "node_modules/")
			if idx < 0 {
				continue
			}
			add(k[idx+len("node_modules/"):], lock.Packages[k].Version)
		}
	}
	if len(out) == 0 && len(lock.Dependencies) > 0 {
		var walk func(deps map[string]packageLockDep)
		walk = func(deps map[string]packageLockDep) {
			names := make([]string, 0, len(deps))
			for n := range deps {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				dep := deps[n]
				add(n, dep.Version)
				if len(dep.Dependencies) > 0 {
					walk(dep.Dependencies)
				}
			}
		}
		walk(lock.Dependencies)
	}
	return out
}

// parseGoMod emits the module line (version "") plus every require,
// single-line and block forms. Comments ("// indirect") are dropped;
// exclude/replace/toolchain directives are ignored.
func parseGoMod(content, source string) []PackageDep {
	var out []PackageDep
	inRequireBlock := false
	for _, raw := range strings.Split(content, "\n") {
		line := raw
		if idx := strings.Index(line, "//"); idx >= 0 {
			line = line[:idx]
		}
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		if inRequireBlock {
			if fields[0] == ")" {
				inRequireBlock = false
				continue
			}
			version := ""
			if len(fields) > 1 {
				version = fields[1]
			}
			out = append(out, PackageDep{Ecosystem: "go", Name: fields[0], Version: version, Source: source})
			continue
		}
		switch fields[0] {
		case "module":
			if len(fields) > 1 {
				out = append(out, PackageDep{Ecosystem: "go", Name: fields[1], Source: source})
			}
		case "require":
			if len(fields) > 1 && fields[1] == "(" {
				inRequireBlock = true
			} else if len(fields) > 2 {
				out = append(out, PackageDep{Ecosystem: "go", Name: fields[1], Version: fields[2], Source: source})
			}
		}
	}
	return out
}

// parseGoSum reads "module version h1:hash=" lines (plus their
// "/go.mod" hash variants), deduplicated by module@version.
func parseGoSum(content, source string) []PackageDep {
	var out []PackageDep
	seen := map[string]bool{}
	for _, raw := range strings.Split(content, "\n") {
		fields := strings.Fields(raw)
		if len(fields) < 2 {
			continue
		}
		name := fields[0]
		version := strings.TrimSuffix(fields[1], "/go.mod")
		key := name + "@" + version
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, PackageDep{Ecosystem: "go", Name: name, Version: version, Source: source})
	}
	return out
}

// parseCargoLock reads [[package]] blocks' name/version pairs in order.
func parseCargoLock(content, source string) []PackageDep {
	var out []PackageDep
	inPackage := false
	name, version := "", ""
	flush := func() {
		if inPackage && name != "" {
			out = append(out, PackageDep{Ecosystem: "cargo", Name: name, Version: version, Source: source})
		}
		name, version = "", ""
	}
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSpace(raw)
		if strings.HasPrefix(line, "[[") {
			flush()
			inPackage = line == "[[package]]"
			continue
		}
		if !inPackage {
			continue
		}
		if strings.HasPrefix(line, "name") {
			name = quotedValue(line)
		} else if strings.HasPrefix(line, "version") {
			version = quotedValue(line)
		}
	}
	flush()
	return out
}

// quotedValue extracts the quoted string after "=" in a TOML line.
func quotedValue(line string) string {
	idx := strings.Index(line, "=")
	if idx < 0 {
		return ""
	}
	v := strings.TrimSpace(line[idx+1:])
	if unq, err := strconv.Unquote(v); err == nil {
		return unq
	}
	return strings.Trim(v, `"`)
}
