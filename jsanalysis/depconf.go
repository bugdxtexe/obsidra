package jsanalysis

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// DependencyLead captures a potential dependency-confusion or private supply-chain
// package/registry reference mined statically from JS bundles, embedded package.json
// blocks, webpack module comments, or source-map paths.
//
// Detection is strictly passive: it identifies candidate internal package names
// and private registries for verification (never publishes or mutates anything).
type DependencyLead struct {
	Package    string `json:"package"`
	Kind       string `json:"kind"` // unscoped_internal | scoped_org | workspace_pkg | private_registry
	Source     string `json:"source"`
	Confidence string `json:"confidence"` // high | medium | low
	Version    string `json:"version,omitempty"`
	Reason     string `json:"reason"`
}

const maxDependencyLeads = 100

var (
	// Matches node_modules/@scope/pkg or node_modules/pkg in source maps, webpack comments, or bundle paths.
	nodeModulesPkgPattern = regexp.MustCompile(`(?i)node_modules/(?:(@[a-z0-9][a-z0-9._-]{0,60}/[a-z0-9][a-z0-9._-]{0,80})|([a-z0-9][a-z0-9._-]{1,80}))(?:[/'"\s?]|$)`)
	// Matches webpack://@scope/pkg/... or webpack:///pkg-name/src/...
	webpackPkgPattern = regexp.MustCompile(`(?i)webpack:///?(?:(@[a-z0-9][a-z0-9._-]{0,60}/[a-z0-9][a-z0-9._-]{0,80})|([a-z0-9][a-z0-9_-]{2,64}))/(?:src|dist|lib|packages|components|utils|shared)/`)
	// Matches monorepo workspace paths like packages/my-internal-sdk/src
	workspacePkgPattern = regexp.MustCompile(`(?i)(?:^|[/'"\s])(?:packages|libs|modules|apps)/([a-z0-9][a-z0-9_-]{2,64})/(?:src|dist|lib|index)`)
	// Matches JS require("pkg") or import ... from "pkg" (bare specifiers, not relative ./ or /).
	bareImportPattern = regexp.MustCompile(`(?:require\s*\(\s*|\bfrom\s+)["']((?:@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{1,80})["']`)
	// Matches embedded package.json name + dependencies blocks inside bundles or source maps.
	embeddedPkgJSONPattern = regexp.MustCompile(`\{\s*"name"\s*:\s*"((?:@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{1,80})"\s*,\s*"version"\s*:\s*"([^"]{1,40})"`)
	depBlockPattern        = regexp.MustCompile(`"(?:dependencies|devDependencies|peerDependencies|optionalDependencies)"\s*:\s*(\{[^{}]+\})`)
	// Private artifact registry URLs leaked inside JS/source maps.
	privateRegistryPattern = regexp.MustCompile(`https?://[a-zA-Z0-9._-]*(?:artifactory|jfrog\.io|nexus|codeartifact|verdaccio|pkgs\.dev\.azure\.com|npm\.pkg\.github\.com|gitlab\.com/api/v4/projects/\d+/packages/npm)[a-zA-Z0-9._:/~-]{0,160}`)

	validNpmPkgPattern = regexp.MustCompile(`^(?:@[a-z0-9][a-z0-9._-]{0,60}/)?[a-z0-9][a-z0-9._-]{1,80}$`)
)

// internalPkgHints flag package names strongly suggestive of private/internal packages.
var internalPkgHints = []string{
	"internal", "private", "corp", "enterprise", "shared", "common", "design-system",
	"ui-kit", "sdk", "auth-client", "billing", "payments", "telemetry", "analytics-sdk",
	"core-ui", "web-core", "app-core", "config", "schemas", "proto", "grpc",
}

// wellKnownPublicPackages skips the most ubiquitous public npm packages and
// Node built-ins so dependency-confusion leads stay high-signal.
var wellKnownPublicPackages = map[string]bool{
	"react": true, "react-dom": true, "react-router": true, "react-router-dom": true,
	"react-redux": true, "redux": true, "next": true, "vue": true, "vuex": true,
	"vue-router": true, "nuxt": true, "angular": true, "svelte": true, "solid-js": true,
	"jquery": true, "lodash": true, "lodash-es": true, "underscore": true, "ramda": true,
	"axios": true, "fetch": true, "node-fetch": true, "isomorphic-fetch": true, "got": true,
	"superagent": true, "ky": true, "swr": true, "graphql": true, "apollo-client": true,
	"moment": true, "dayjs": true, "date-fns": true, "luxon": true, "uuid": true,
	"nanoid": true, "clsx": true, "classnames": true, "prop-types": true, "tslib": true,
	"core-js": true, "core-js-pure": true, "regenerator-runtime": true, "scheduler": true,
	"object-assign": true, "loose-envify": true, "invariant": true, "warning": true,
	"history": true, "path-to-regexp": true, "qs": true, "query-string": true,
	"url-parse": true, "whatwg-fetch": true, "whatwg-url": true, "buffer": true,
	"process": true, "events": true, "stream": true, "util": true, "path": true,
	"crypto": true, "fs": true, "http": true, "https": true, "os": true, "net": true,
	"tls": true, "zlib": true, "url": true, "querystring": true, "assert": true,
	"timers": true, "punycode": true, "string_decoder": true, "browserify": true,
	"webpack": true, "vite": true, "esbuild": true, "rollup": true, "parcel": true,
	"babel": true, "typescript": true, "eslint": true, "prettier": true, "jest": true,
	"vitest": true, "mocha": true, "chai": true, "cypress": true, "playwright": true,
	"tailwindcss": true, "postcss": true, "autoprefixer": true, "sass": true, "less": true,
	"styled-components": true, "emotion": true, "bootstrap": true, "antd": true,
	"formik": true, "yup": true, "zod": true, "joi": true, "ajv": true, "immer": true,
	"rxjs": true, "mobx": true, "zustand": true, "recoil": true, "jotai": true,
	"chart.js": true, "d3": true, "echarts": true, "highcharts": true, "recharts": true,
	"three": true, "leaflet": true, "mapbox-gl": true, "dompurify": true, "marked": true,
	"highlight.js": true, "prismjs": true, "codemirror": true, "monaco-editor": true,
	"i18next": true, "react-i18next": true, "intl": true, "numeral": true, "accounting": true,
	"crypto-js": true, "bcryptjs": true, "jsonwebtoken": true, "jose": true, "jwt-decode": true,
	"js-cookie": true, "universal-cookie": true, "localforage": true, "idb": true,
	"socket.io": true, "socket.io-client": true, "ws": true, "pusher-js": true,
	"firebase": true, "aws-amplify": true, "stripe": true, "braintree-web": true,
	"algoliasearch": true, "datadog": true, "sentry": true, "mixpanel-browser": true,
	"posthog-js": true, "launchdarkly-js-client-sdk": true, "ldclient-js": true,
	"framer-motion": true, "gsap": true, "lottie-web": true, "swiper": true,
	"react-hook-form": true, "react-query": true, "react-select": true, "react-table": true,
	"react-toastify": true, "react-modal": true, "react-dnd": true, "react-icons": true,
	"lucide-react": true, "heroicons": true, "feather-icons": true, "fontawesome": true,
	"popper.js": true, "tippy.js": true, "floating-ui": true, "focus-trap": true,
	"mitt": true, "eventemitter3": true, "debug": true, "ms": true, "semver": true,
	"chalk": true, "minimist": true, "yargs": true, "dotenv": true, "cross-env": true,
	"express": true, "koa": true, "fastify": true, "next-auth": true, "trpc": true,
	"style-loader": true, "css-loader": true, "file-loader": true, "url-loader": true,
	"mini-css-extract-plugin": true, "webpack-dev-server": true, "react-refresh": true,
	"hoist-non-react-statics": true, "shallowequal": true, "memoize-one": true,
	"use-sync-external-store": true, "use-subscription": true, "react-is": true,
	"tiny-invariant": true, "tiny-warning": true, "fast-deep-equal": true,
	"dequal": true, "klona": true, "dlv": true, "dset": true, "ohash": true,
	"defu": true, "ufo": true, "ofetch": true, "unctx": true, "consola": true,
	"cookie": true, "set-cookie-parser": true, "ua-parser-js": true, "bowser": true,
	"normalize.css": true, "sanitize.css": true, "reset-css": true,
}

var wellKnownPublicScopes = map[string]bool{
	"@babel": true, "@types": true, "@emotion": true, "@mui": true, "@material-ui": true,
	"@radix-ui": true, "@headlessui": true, "@tanstack": true, "@reduxjs": true,
	"@apollo": true, "@sentry": true, "@datadog": true, "@aws-sdk": true, "@aws-amplify": true,
	"@azure": true, "@google-cloud": true, "@firebase": true, "@stripe": true,
	"@testing-library": true, "@storybook": true, "@next": true, "@vercel": true,
	"@vitejs": true, "@vue": true, "@nuxt": true, "@angular": true, "@sveltejs": true,
	"@remix-run": true, "@trpc": true, "@prisma": true, "@graphql-tools": true,
	"@floating-ui": true, "@dnd-kit": true, "@hookform": true, "@heroicons": true,
	"@fortawesome": true, "@iconify": true, "@chakra-ui": true, "@mantine": true,
	"@ant-design": true, "@popperjs": true, "@formatjs": true, "@i18next": true,
	"@auth0": true, "@okta": true, "@clerk": true, "@supabase": true, "@algolia": true,
	"@segment": true, "@amplitude": true, "@launchdarkly": true, "@opentelemetry": true,
	"@grpc": true, "@bufbuild": true, "@protobuf-ts": true, "@sinclair": true,
	"@jridgewell": true, "@swc": true, "@esbuild": true, "@rollup": true,
	"@webpack-contrib": true, "@pmmmwh": true, "@hot-loader": true, "@remix-run/router": true,
}

// extractDependencyConfusionLeads passively mines internal npm package names
// and private registry URLs from JS bodies and source maps.
func extractDependencyConfusionLeads(body []byte, baseURL string, sm sourceMapResult) []DependencyLead {
	orgTokens := deriveOrgTokens(baseURL)
	seen := map[string]DependencyLead{}

	record := func(lead DependencyLead) {
		pkg := strings.ToLower(strings.TrimSpace(lead.Package))
		if pkg == "" {
			return
		}
		lead.Package = pkg
		if existing, ok := seen[pkg]; ok {
			if depConfidenceRank(lead.Confidence) <= depConfidenceRank(existing.Confidence) {
				return
			}
		}
		seen[pkg] = lead
	}

	considerPkg := func(pkg, version, source string) {
		pkg = strings.ToLower(strings.TrimSpace(pkg))
		if !validNpmPkgPattern.MatchString(pkg) {
			return
		}
		if strings.HasPrefix(pkg, "node:") || strings.HasPrefix(pkg, ".") {
			return
		}
		if strings.HasPrefix(pkg, "@") {
			scope := pkg[:strings.IndexByte(pkg, '/')]
			if wellKnownPublicScopes[scope] {
				return
			}
			conf := "medium"
			reason := "non-standard scoped package observed in " + source
			if matchesOrgToken(pkg, orgTokens) || matchesInternalHint(pkg) {
				conf = "high"
				reason = "org/internal-looking scoped package observed in " + source
			}
			record(DependencyLead{
				Package:    pkg,
				Kind:       "scoped_org",
				Source:     source,
				Confidence: conf,
				Version:    version,
				Reason:     reason,
			})
			return
		}
		if wellKnownPublicPackages[pkg] {
			return
		}
		// Require either a strong org/internal signal OR provenance from package.json /
		// node_modules / webpack:// so random English strings aren't flagged.
		isOrg := matchesOrgToken(pkg, orgTokens)
		isInternal := matchesInternalHint(pkg)
		switch {
		case isOrg:
			record(DependencyLead{
				Package:    pkg,
				Kind:       "unscoped_internal",
				Source:     source,
				Confidence: "high",
				Version:    version,
				Reason:     "unscoped package matches target domain/org token in " + source + " (verify on registry.npmjs.org)",
			})
		case isInternal && (source == "package_json" || source == "sourcemap" || source == "webpack" || source == "workspace"):
			record(DependencyLead{
				Package:    pkg,
				Kind:       "unscoped_internal",
				Source:     source,
				Confidence: "high",
				Version:    version,
				Reason:     "unscoped internal-named package in " + source + " (verify on registry.npmjs.org)",
			})
		case source == "package_json" || source == "workspace":
			record(DependencyLead{
				Package:    pkg,
				Kind:       "workspace_pkg",
				Source:     source,
				Confidence: "medium",
				Version:    version,
				Reason:     "unscoped package referenced in " + source + " (verify availability on registry.npmjs.org)",
			})
		}
	}

	// 1. Source map paths (highest fidelity for real node_modules and monorepo packages).
	for _, src := range sm.sources {
		norm := strings.ReplaceAll(src, "\\", "/")
		for _, m := range nodeModulesPkgPattern.FindAllStringSubmatch(norm, -1) {
			pkg := firstNonEmpty(m[1], m[2])
			considerPkg(pkg, "", "sourcemap")
		}
		for _, m := range webpackPkgPattern.FindAllStringSubmatch(norm, -1) {
			pkg := firstNonEmpty(m[1], m[2])
			considerPkg(pkg, "", "webpack")
		}
		for _, m := range workspacePkgPattern.FindAllStringSubmatch(norm, -1) {
			considerPkg(m[1], "", "workspace")
		}
	}

	// 2. Scan both the JS body and recovered source-map content.
	scanBodies := [][]byte{body}
	if len(sm.content) > 0 {
		scanBodies = append(scanBodies, sm.content)
	}
	for _, buf := range scanBodies {
		if len(buf) == 0 {
			continue
		}
		// Embedded package.json blocks
		for _, m := range embeddedPkgJSONPattern.FindAllSubmatch(buf, 40) {
			considerPkg(string(m[1]), string(m[2]), "package_json")
		}
		for _, m := range depBlockPattern.FindAllSubmatch(buf, 40) {
			var deps map[string]string
			if json.Unmarshal(m[1], &deps) == nil {
				for pkg, ver := range deps {
					considerPkg(pkg, ver, "package_json")
				}
			}
		}
		// node_modules / webpack:// / workspace references in comments or strings
		for _, m := range nodeModulesPkgPattern.FindAllSubmatch(buf, 200) {
			pkg := firstNonEmpty(string(m[1]), string(m[2]))
			considerPkg(pkg, "", "bundle_path")
		}
		for _, m := range webpackPkgPattern.FindAllSubmatch(buf, 100) {
			pkg := firstNonEmpty(string(m[1]), string(m[2]))
			considerPkg(pkg, "", "webpack")
		}
		for _, m := range workspacePkgPattern.FindAllSubmatch(buf, 100) {
			considerPkg(string(m[1]), "", "workspace")
		}
		for _, m := range bareImportPattern.FindAllSubmatch(buf, 200) {
			considerPkg(string(m[1]), "", "import")
		}
		// Private registry URLs
		for _, raw := range privateRegistryPattern.FindAll(buf, 20) {
			regURL := strings.TrimRight(string(raw), `"'.,;)`)
			record(DependencyLead{
				Package:    regURL,
				Kind:       "private_registry",
				Source:     "bundle",
				Confidence: "high",
				Reason:     "private package registry URL leaked inside client bundle",
			})
		}
	}

	out := make([]DependencyLead, 0, len(seen))
	for _, lead := range seen {
		out = append(out, lead)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := depConfidenceRank(out[i].Confidence), depConfidenceRank(out[j].Confidence)
		if ri != rj {
			return ri > rj
		}
		return out[i].Package < out[j].Package
	})
	if len(out) > maxDependencyLeads {
		out = out[:maxDependencyLeads]
	}
	return out
}

func deriveOrgTokens(rawURL string) []string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return nil
	}
	host := strings.ToLower(u.Hostname())
	parts := strings.Split(host, ".")
	var tokens []string
	skip := map[string]bool{
		"www": true, "app": true, "api": true, "cdn": true, "static": true, "assets": true,
		"js": true, "com": true, "net": true, "org": true, "io": true, "co": true, "dev": true,
		"ai": true, "cloud": true, "gov": true, "edu": true, "localhost": true,
	}
	for _, p := range parts {
		if len(p) < 4 || skip[p] {
			continue
		}
		// Ignore hex instance hashes like 820b9f6ec0615de096fb.
		if isMostlyHex(p) {
			continue
		}
		tokens = append(tokens, p)
	}
	return tokens
}

func isMostlyHex(s string) bool {
	if len(s) < 8 {
		return false
	}
	hexCount := 0
	for _, c := range s {
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			hexCount++
		}
	}
	return hexCount*10 >= len(s)*8
}

func matchesOrgToken(pkg string, tokens []string) bool {
	for _, tok := range tokens {
		if strings.Contains(pkg, tok) {
			return true
		}
	}
	return false
}

func matchesInternalHint(pkg string) bool {
	for _, h := range internalPkgHints {
		if strings.Contains(pkg, "-"+h) || strings.HasPrefix(pkg, h+"-") || strings.HasSuffix(pkg, "/"+h) || strings.Contains(pkg, "/"+h+"-") {
			return true
		}
	}
	return false
}

func depConfidenceRank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
