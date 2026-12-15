// Package mobileanalysis performs deterministic static security analysis over
// Android (.apk, .xapk, .apks) and iOS (.ipa) application packages.
//
// Every archive is treated as untrusted input: extraction enforces strict size,
// entry-count, and zip-slip bounds, never executes target code, never performs
// network requests, and never emits raw secret values (fingerprints & redacted
// snippets only).
package mobileanalysis

// Platform constants.
const (
	PlatformAndroid = "android"
	PlatformIOS     = "ios"
	PlatformUnknown = "unknown"
)

// Framework constants.
const (
	FrameworkAndroidNative = "android_native"
	FrameworkIOSNative     = "ios_native"
	FrameworkFlutter       = "flutter"
	FrameworkReactNative   = "react_native"
	FrameworkXamarin       = "xamarin"
	FrameworkCapacitor     = "capacitor"
	FrameworkCordova       = "cordova"
	FrameworkUnknown       = "unknown"
)

// ExportedComponent captures an Android exported Activity/Service/Receiver/Provider.
type ExportedComponent struct {
	Kind        string   `json:"kind"` // activity | service | receiver | provider
	Name        string   `json:"name"`
	Permission  string   `json:"permission,omitempty"`
	Actions     []string `json:"actions,omitempty"`
	Schemes     []string `json:"schemes,omitempty"`
	Authorities []string `json:"authorities,omitempty"`
}

// DeepLink records a custom URL scheme or App Link / Universal Link entry point.
type DeepLink struct {
	Scheme      string `json:"scheme"`
	Host        string `json:"host,omitempty"`
	Path        string `json:"path,omitempty"`
	PathPrefix  string `json:"path_prefix,omitempty"`
	PathPattern string `json:"path_pattern,omitempty"`
	// Component and AutoVerify identify the owning exported activity and
	// whether Android App Links verification is requested. Runtime deep-link
	// probes use Component to target `am start -n` deterministically.
	Component  string `json:"component,omitempty"`
	AutoVerify bool   `json:"auto_verify,omitempty"`
	Source     string `json:"source"`
}

// StaticFinding records one deterministic mobile security weakness or hardening
// issue with file provenance and redacted snippet (no raw credentials).
type StaticFinding struct {
	Kind     string `json:"kind"`
	Severity string `json:"severity"` // high | medium | low | info
	Title    string `json:"title"`
	Source   string `json:"source"`
	Detail   string `json:"detail"`
	Snippet  string `json:"snippet,omitempty"`
}

// SecretFingerprint records a detected credential without exposing its raw value.
type SecretFingerprint struct {
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Fingerprint string `json:"fingerprint"`
	Length      int    `json:"length"`
}

// ExtractedJSBundle holds an embedded React Native / Capacitor / Cordova JS
// bundle recovered from a mobile archive for handoff to jsanalysis.
type ExtractedJSBundle struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
	Body   []byte `json:"-"`
}

// MobileReport is the complete deterministic static audit result for one archive.
type MobileReport struct {
	ArchivePath        string              `json:"archive_path"`
	ArchiveSHA256      string              `json:"archive_sha256"`
	Platform           string              `json:"platform"`
	Framework          string              `json:"framework"`
	FrameworkSignals   []string            `json:"framework_signals,omitempty"`
	PackageID          string              `json:"package_id,omitempty"`
	VersionName        string              `json:"version_name,omitempty"`
	MinSDK             string              `json:"min_sdk,omitempty"`
	TargetSDK          string              `json:"target_sdk,omitempty"`
	SplitAPKs          []string            `json:"split_apks,omitempty"`
	Permissions        []string            `json:"permissions,omitempty"`
	ExportedComponents []ExportedComponent `json:"exported_components,omitempty"`
	DeepLinks          []DeepLink          `json:"deep_links,omitempty"`
	Findings           []StaticFinding     `json:"findings,omitempty"`
	Secrets            []SecretFingerprint `json:"secrets,omitempty"`
	APIEndpoints       []string            `json:"api_endpoints,omitempty"`
	// CandidateHosts lists every non-vendor host the app actually talks to (Firebase
	// RTDB instances, API gateways, telemetry sinks). These are the hosts an operator
	// or planner must declare in scope before the app's traffic can be tested.
	CandidateHosts []string            `json:"candidate_hosts,omitempty"`
	CustomHeaders  []string            `json:"custom_headers,omitempty"`
	JSBundles      []ExtractedJSBundle `json:"js_bundles,omitempty"`
	// DexClasses holds distinct DEX class descriptors (e.g.
	// "Lcom/example/A;"), sorted, gathered from classes*.dex members across
	// the APK and any nested split APKs. Capped at 5000 entries; see
	// DexClassCount / DexClassesTruncated. Empty for non-Android archives or
	// when no valid DEX member was found.
	DexClasses []string `json:"dex_classes,omitempty"`
	// DexClassCount is the total number of class definitions seen across all
	// indexed DEX files (before the DexClasses store cap/dedup).
	DexClassCount int `json:"dex_class_count,omitempty"`
	// DexClassesTruncated reports that the class index is partial: the
	// 5000-name store cap, the 256-DEX file cap, the 2M-class budget, the
	// 256 MiB per-DEX cap, the archive read budget, or a malformed DEX cut
	// the index short (reason in Warnings).
	DexClassesTruncated bool           `json:"dex_classes_truncated,omitempty"`
	Counts              map[string]int `json:"counts"`
	Warnings            []string       `json:"warnings,omitempty"`
	// TruncatedEntries names archive entries whose reads were cut at a size
	// cap (per-entry or the aggregate budget) — their findings may be partial
	// (IN-29).
	TruncatedEntries []string `json:"truncated_entries,omitempty"`
}
