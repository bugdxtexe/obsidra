package mobileanalysis

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"obsidra/jsanalysis"
)

const (
	maxArchiveEntries   = 25000
	maxTotalScanBytes   = 48 << 20
	maxAPIEndpoints     = 300
	maxExtractedJSBytes = 12 << 20
	maxExtractedJSFiles = 20
)

// maxEntryReadBytes caps one entry read; maxTotalReadBytes caps the TOTAL
// bytes read across every entry of an archive (IN-29), so a decompression
// bomb made of many individually-small entries is still bounded. Vars so
// tests can shrink them.
var (
	maxEntryReadBytes int64 = 8 << 20
	maxTotalReadBytes int64 = 256 << 20
)

// Options controls deterministic archive analysis.
type Options struct {
	// DecodedManifestPath, if provided (e.g. from apktool d), supplies a decoded
	// text AndroidManifest.xml for full XML parsing when the archive's own
	// AndroidManifest.xml is compiled binary AXML.
	DecodedManifestPath string
	// DecodedDir, if provided (e.g. an apktool/jadx/il output directory), is also
	// scanned for text XML configs, network_security_config.xml, and source leads.
	DecodedDir string
}

// AnalyzeArchive inspects one .apk, .xapk, .apks, or .ipa archive statically
// without executing any code or making any network calls.
func AnalyzeArchive(archivePath string, opts Options) (*MobileReport, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, fmt.Errorf("mobileanalysis: open archive: %w", err)
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: stat archive: %w", err)
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: hash archive: %w", err)
	}
	archiveSHA := hex.EncodeToString(h.Sum(nil))
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, err
	}
	zr, err := zip.NewReader(f, info.Size())
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("mobileanalysis: invalid zip/apk/ipa archive: %w", err)
	}
	defer f.Close()

	rep := &MobileReport{
		ArchivePath:   archivePath,
		ArchiveSHA256: archiveSHA,
		Platform:      PlatformUnknown,
		Framework:     FrameworkUnknown,
	}

	// Collect top-level entries; if this is an .xapk / .apks bundle containing
	// nested .apk files, inspect base.apk (or largest apk) recursively in memory!
	ctx := newScanAccumulator()
	var nestedAPKs []*zip.File
	for idx, zf := range zr.File {
		if idx >= maxArchiveEntries {
			rep.Warnings = append(rep.Warnings, "archive entry count exceeded cap; remaining entries skipped")
			break
		}
		name := cleanZipName(zf.Name)
		if name == "" {
			continue
		}
		ctx.recordPath(name)
		lower := strings.ToLower(name)
		if strings.HasSuffix(lower, ".apk") && !strings.Contains(lower, "__macosx") {
			rep.SplitAPKs = append(rep.SplitAPKs, name)
			nestedAPKs = append(nestedAPKs, zf)
			continue
		}
		ctx.inspectZipEntry(zf, name, rep)
	}

	// Unpack nested base.apk + config splits inside .xapk / .apks bundles.
	if len(nestedAPKs) > 0 {
		rep.Platform = PlatformAndroid
		sort.Slice(nestedAPKs, func(i, j int) bool {
			li, lj := strings.ToLower(nestedAPKs[i].Name), strings.ToLower(nestedAPKs[j].Name)
			bi := strings.HasSuffix(li, "base.apk") || !strings.Contains(li, "config.")
			bj := strings.HasSuffix(lj, "base.apk") || !strings.Contains(lj, "config.")
			if bi != bj {
				return bi
			}
			return nestedAPKs[i].UncompressedSize64 > nestedAPKs[j].UncompressedSize64
		})
		for i, naf := range nestedAPKs {
			if i >= 6 {
				break
			}
			rawAPK, truncated, rerr := readZipEntryBounded(naf, 64<<20)
			if truncated {
				rep.TruncatedEntries = append(rep.TruncatedEntries, naf.Name)
				rep.Warnings = append(rep.Warnings, "entry "+naf.Name+" truncated at 67108864 bytes; nested archive skipped")
				continue
			}
			if rerr != nil || len(rawAPK) == 0 {
				continue
			}
			nzr, nerr := zip.NewReader(bytes.NewReader(rawAPK), int64(len(rawAPK)))
			if nerr != nil {
				continue
			}
			for j, sub := range nzr.File {
				if j >= maxArchiveEntries {
					break
				}
				sname := cleanZipName(sub.Name)
				if sname == "" {
					continue
				}
				ctx.recordPath(sname)
				ctx.inspectZipEntry(sub, naf.Name+"!"+sname, rep)
			}
		}
	}

	// Optional decoded manifest (e.g. from apktool) overrides binary AXML.
	if p := strings.TrimSpace(opts.DecodedManifestPath); p != "" {
		if raw, rerr := os.ReadFile(p); rerr == nil && len(raw) > 0 {
			parseAndroidManifestXML(raw, p, rep, ctx)
		}
	}
	if d := strings.TrimSpace(opts.DecodedDir); d != "" {
		scanDecodedDirectory(d, rep, ctx)
	}

	finalizeReport(rep, ctx)
	return rep, nil
}

type scanAccumulator struct {
	paths        map[string]bool
	endpoints    map[string]bool
	hosts        map[string]bool
	headers      map[string]bool
	findings     map[string]StaticFinding
	secrets      map[string]SecretFingerprint
	deepLinks    map[string]DeepLink
	permissions  map[string]bool
	totalScanned int64
	jsTotalBytes int
	// totalReadBytes is every byte read from archive entries so far, charged
	// against maxTotalReadBytes (IN-29); budgetWarned dedupes the warning.
	totalReadBytes int64
	budgetWarned   bool
	truncatedSeen  map[string]bool
	// DEX class index state (see dex.go): dexFiles counts classes*.dex
	// members accepted for indexing, dexClassTotal counts class definitions
	// seen, dexClasses/dexClassSeen hold the capped distinct descriptors.
	dexFiles      int
	dexClassTotal int
	dexClasses    []string
	dexClassSeen  map[string]bool
	dexTruncated  bool
	dexCapWarned  bool
}

func newScanAccumulator() *scanAccumulator {
	return &scanAccumulator{
		paths:       map[string]bool{},
		hosts:       map[string]bool{},
		endpoints:   map[string]bool{},
		headers:     map[string]bool{},
		findings:    map[string]StaticFinding{},
		secrets:     map[string]SecretFingerprint{},
		deepLinks:   map[string]DeepLink{},
		permissions: map[string]bool{},
	}
}

func (a *scanAccumulator) recordPath(p string) {
	a.paths[strings.ToLower(p)] = true
}

func (a *scanAccumulator) addFinding(f StaticFinding) {
	f.Snippet, _ = jsanalysis.RedactText(strings.TrimSpace(f.Snippet))
	if len(f.Snippet) > 220 {
		f.Snippet = f.Snippet[:220] + "..."
	}
	key := f.Kind + "|" + f.Title + "|" + f.Source
	if _, exists := a.findings[key]; !exists {
		a.findings[key] = f
	}
}

func (a *scanAccumulator) addDeepLink(dl DeepLink) {
	dl.Scheme = strings.ToLower(strings.TrimSpace(dl.Scheme))
	if dl.Scheme == "" {
		return
	}
	key := dl.Scheme + "|" + dl.Host + "|" + dl.Path + "|" + dl.Component
	if _, exists := a.deepLinks[key]; !exists {
		a.deepLinks[key] = dl
	}
}

// knownTLDs gates host acceptance. The URL regex cannot tell where a hostname ends
// and following minified script bytes begin, so a match like
// "https://paylite-sit.firebaseio.cominationBeforeClo" must be shaved label by label
// until the trailing label is a real TLD — otherwise the real backend host is
// reported mangled and becomes unusable for scope declaration.
var knownTLDs = map[string]bool{
	"com": true, "net": true, "org": true, "io": true, "dev": true, "app": true,
	"co": true, "ai": true, "me": true, "xyz": true, "info": true, "biz": true,
	"edu": true, "gov": true, "mil": true, "tv": true, "cc": true, "sh": true,
	"cloud": true, "site": true, "page": true, "tech": true, "online": true,
	"sg": true, "mm": true, "jp": true, "uk": true, "us": true, "de": true,
	"fr": true, "au": true, "ca": true, "in": true, "cn": true, "hk": true,
	"kr": true, "th": true, "vn": true, "id": true, "my": true, "ph": true,
	"nz": true, "za": true, "br": true, "mx": true, "es": true, "it": true,
	"nl": true, "se": true, "no": true, "fi": true, "dk": true, "ch": true,
	"at": true, "be": true, "ie": true, "pt": true, "pl": true, "cz": true,
	"ru": true, "ua": true, "tr": true, "il": true, "ae": true, "sa": true,
	"local": true, "test": true, "internal": true, "lan": true, "corp": true,
	"example": true, "invalid": true,
}

// vendorDocHosts are library/framework documentation, issue trackers and CDN hosts.
// They appear thousands of times in a React Native/Hermes bundle (developer.mozilla.org
// alone was 451 matches on the CTF APK) and would otherwise bury the handful of real
// backend hosts.
var vendorDocHosts = []string{
	"developer.mozilla.org", "mozilla.org", "mozilla.com", "w3.org", "csswg.org",
	"fxtf.org", "json-schema.org", "github.com", "github.io", "reactnavigation.org",
	"react.dev", "redux.js.org", "redux-toolkit.js.org", "momentjs.com", "dottoro.com",
	"swmansion.com", "msdn.microsoft.com", "microsoft.com", "webkit.org", "google.com",
	"drive.google.com", "docs.expo.dev", "expo.dev", "dev.to", "sitepoint.com",
	"i18next.com", "rnfirebase.io", "npms.io", "mrousavy.com", "flagsapi.com", "notifee.app",
	"bugzilla.mozilla.org", "bit.ly", "goo.gl", "apple.com", "phrogz.net",
	"cssdot.ru", "css-infos.net", "youtrack.jetbrains.com", "jetbrains.com",
	"crbug.com", "issuetracker.google.com", "fb.me", "android.com",
	"schemas.android.com", "xml.org", "apache.org", "xmlns.com", "purl.org",
	"ns.adobe.com", "play.google.com", "itunes.apple.com", "fonts.googleapis.com",
	"googleapis.com", "gstatic.com", "google-analytics.com", "googletagmanager.com",
	"firebase.google.com", "firebase.com", "localhost", "127.0.0.1", "0.0.0.0",
	"example.com", "example.org",
	// Mobile attribution, analytics, crash reporting, push, and ad SDKs that
	// ship inside every commercial APK and must never pollute task scope/routes.
	"appsflyersdk.com", "appsflyer.com", "appsflyer-skadnetwork.com",
	"adjust.com", "branch.io", "app.link",
	"amplitude.com", "mixpanel.com", "segment.io", "segment.com", "sentry.io",
	"bugsnag.com", "crashlytics.com", "app-measurement.com", "doubleclick.net",
	"googlesyndication.com", "googleadservices.com", "braze.com", "onesignal.com",
	"datadoghq.com", "newrelic.com", "instabug.com", "urbanairship.com",
	"clevertap.com", "moengage.com", "kochava.com", "singular.net", "airbridge.io",
	"adcolony.com", "applovin.com", "unity3d.com", "vungle.com", "pangle-global.com",
	// Common third-party SDK/docs/payment/analytics/XML-schema/public-RPC hosts
	// observed polluting bug-bounty task_scope when extracted from mobile APKs.
	"stripe.com", "posthog.com", "spotlightjs.com", "xmlpull.org", "moonpay.com",
	"solana.com", "drpc.org", "sumsub.com", "walletconnect.com", "walletconnect.org",
	"reown.com", "etherscan.io", "sourcify.dev", "intercom.io", "zendesk.com",
	"twilio.com", "plaid.com", "recaptcha.net", "hcaptcha.com", "cloudflareinsights.com",
	"facebook.com", "fbcdn.net", "twitter.com", "x.com", "youtube.com", "youtu.be",
	"ietf.org", "rfc-editor.org", "openssl.org", "gnu.org", "creativecommons.org",
}

// isVendorDocHost reports whether host belongs to framework/vendor documentation or
// analytics boilerplate rather than the application's own backends.
func isVendorDocHost(host string) bool {
	h := strings.ToLower(strings.TrimPrefix(host, "www."))
	for _, pref := range []string{"docs.", "maven.", "repo.", "schemas."} {
		if strings.HasPrefix(h, pref) {
			return true
		}
	}
	for _, v := range vendorDocHosts {
		if h == v || strings.HasSuffix(h, "."+v) {
			return true
		}
	}
	return false
}

// trimGluedURLLabels shaves trailing host labels that are not real TLDs, then
// re-validates the remaining string. Returns "" when nothing host-like survives.
func trimGluedURLLabels(raw string) string {
	u := strings.TrimRight(strings.TrimSpace(raw), `"'.,;)>]}`)
	if len(u) < 10 || len(u) > 300 {
		return ""
	}
	scheme := ""
	rest := u
	for _, s := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(u), s) {
			scheme = s
			rest = u[len(s):]
			break
		}
	}
	if scheme == "" {
		return ""
	}
	host, tail := rest, ""
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		host, tail = rest[:i], rest[i:]
	}
	portSuffix := ""
	hostOnly := host
	if i := strings.IndexByte(host, ':'); i >= 0 {
		hostOnly = host[:i]
		portSuffix = host[i:]
	}
	// Accept valid public IPv4(:port) backend URLs (e.g. http://136.228.160.228:8100/api/...),
	// rejecting loopback, unspecified, and emulator proxy addresses (10.0.2.2).
	if ip := net.ParseIP(hostOnly); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() || hostOnly == "10.0.2.2" {
			return ""
		}
		return scheme + hostOnly + portSuffix + tail
	}
	host = hostOnly
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	// Minified bundles glue the following script bytes onto the hostname, so the last
	// label is frequently a real TLD carrying junk ("com" + "inationBeforeClo").
	// Walk the labels from the right: accept the first suffix whose final label is a
	// known TLD exactly, or begins with one (truncating the glued remainder).
	resolved := ""
	for n := len(labels); n >= 2; n-- {
		last := strings.ToLower(labels[n-1])
		if knownTLDs[last] {
			resolved = strings.Join(labels[:n], ".")
			break
		}
		best := ""
		for tld := range knownTLDs {
			if len(tld) >= 2 && strings.HasPrefix(last, tld) && len(tld) > len(best) {
				best = tld
			}
		}
		if best == "" || n-1 < 1 {
			continue
		}
		prefix := strings.Join(labels[:n-1], ".")
		if prefix != "" {
			resolved = prefix + "." + best
			break
		}
	}
	if resolved == "" {
		return ""
	}
	labels = strings.Split(resolved, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || strings.ContainsAny(l, " \"'<>(){}|\\^`") {
			return ""
		}
	}
	return scheme + strings.Join(labels, ".") + portSuffix + tail
}

// addEndpoint records one cleaned, non-vendor endpoint and the host behind it.
func (a *scanAccumulator) addEndpoint(u string) {
	if len(a.endpoints) >= maxAPIEndpoints {
		return
	}
	clean := trimGluedURLLabels(u)
	if clean == "" {
		return
	}
	host := endpointHost(clean)
	if host == "" || isVendorDocHost(host) {
		return
	}
	a.endpoints[clean] = true
	if a.hosts == nil {
		a.hosts = map[string]bool{}
	}
	a.hosts[host] = true
}

// endpointHost returns the lowercase host of an absolute URL.
func endpointHost(raw string) string {
	rest := raw
	for _, s := range []string{"https://", "http://"} {
		if strings.HasPrefix(strings.ToLower(raw), s) {
			rest = raw[len(s):]
			break
		}
	}
	if i := strings.IndexAny(rest, "/?#"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		rest = rest[i+1:]
	}
	if i := strings.IndexByte(rest, ':'); i >= 0 {
		rest = rest[:i]
	}
	return strings.ToLower(strings.TrimSpace(rest))
}

func (a *scanAccumulator) addHeader(h string) {
	h = strings.TrimSpace(h)
	if h != "" {
		a.headers[h] = true
	}
}

func (a *scanAccumulator) addSecret(kind, source, value string) {
	sum := sha256.Sum256([]byte(kind + ":" + value))
	fp := hex.EncodeToString(sum[:8])
	if _, exists := a.secrets[fp]; !exists {
		a.secrets[fp] = SecretFingerprint{
			Kind:        kind,
			Source:      source,
			Fingerprint: fp,
			Length:      len(value),
		}
	}
}

// readEntry reads one entry under both its per-entry cap and the aggregate
// per-archive budget (IN-29). The effective cap is whichever runs out first;
// a cut read is recorded in rep.TruncatedEntries with a matching warning, so
// a partial scan never masquerades as a complete one.
func (a *scanAccumulator) readEntry(zf *zip.File, label string, rep *MobileReport, capBytes int64) ([]byte, bool) {
	if a.truncatedSeen == nil {
		a.truncatedSeen = map[string]bool{}
	}
	effective := capBytes
	budgetCut := false
	if maxTotalReadBytes > 0 {
		remaining := maxTotalReadBytes - a.totalReadBytes
		if remaining <= 0 {
			if !a.budgetWarned {
				a.budgetWarned = true
				rep.Warnings = append(rep.Warnings, "archive read budget exhausted; remaining entries skipped")
			}
			return nil, false
		}
		if remaining < effective {
			effective = remaining
			budgetCut = true
		}
	}
	raw, truncated, err := readZipEntryBounded(zf, effective)
	if err != nil {
		return nil, false
	}
	a.totalReadBytes += int64(len(raw))
	if truncated {
		if !a.truncatedSeen[label] {
			a.truncatedSeen[label] = true
			rep.TruncatedEntries = append(rep.TruncatedEntries, label)
			why := "truncated"
			if budgetCut {
				why = "truncated by archive read budget"
			}
			rep.Warnings = append(rep.Warnings, "entry "+label+" "+why+" at "+fmt.Sprint(effective)+" bytes; analysis of this entry is partial")
			if budgetCut && !a.budgetWarned {
				a.budgetWarned = true
				rep.Warnings = append(rep.Warnings, "archive read budget exhausted; remaining entries skipped")
			}
		}
	}
	return raw, true
}

func (a *scanAccumulator) inspectZipEntry(zf *zip.File, label string, rep *MobileReport) {
	if zf.FileInfo().IsDir() {
		return
	}
	lower := strings.ToLower(label)
	base := strings.ToLower(filepath.Base(zf.Name))

	// Detect platform from canonical archive members.
	if base == "androidmanifest.xml" || strings.HasSuffix(lower, ".dex") {
		rep.Platform = PlatformAndroid
	}
	if strings.Contains(lower, "payload/") && strings.Contains(lower, ".app/") {
		rep.Platform = PlatformIOS
	}

	// 1. AndroidManifest.xml (text XML or binary AXML).
	if base == "androidmanifest.xml" {
		if raw, ok := a.readEntry(zf, label, rep, maxEntryReadBytes); ok {
			if bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
				parseAndroidManifestXML(raw, label, rep, a)
			} else {
				parseBinaryAXMLStrings(raw, label, rep, a)
			}
		}
		return
	}

	// 2. Android network_security_config.xml
	if strings.Contains(base, "network_security_config") && strings.HasSuffix(base, ".xml") {
		if raw, ok := a.readEntry(zf, label, rep, 2<<20); ok {
			analyzeNetworkSecurityConfig(raw, label, a)
		}
		return
	}

	// 3. iOS Info.plist / entitlements
	if base == "info.plist" && strings.Contains(lower, ".app/") {
		if raw, ok := a.readEntry(zf, label, rep, 2<<20); ok {
			parseIOSInfoPlist(raw, label, rep, a)
		}
		return
	}
	if strings.HasSuffix(base, ".entitlements") || base == "embedded.mobileprovision" {
		if raw, ok := a.readEntry(zf, label, rep, 2<<20); ok {
			analyzeIOSEntitlements(raw, label, a)
		}
		return
	}

	// 4. Embedded React Native / Capacitor / Cordova JS bundles.
	// If the bundle is compiled Hermes Bytecode (HBC), parse its string table
	// directly instead of regexing packed binary bytes or feeding bytecode to jsanalysis.
	if isEmbeddedHybridJS(lower, base) && len(rep.JSBundles) < maxExtractedJSFiles && a.jsTotalBytes < maxExtractedJSBytes {
		if raw, ok := a.readEntry(zf, label, rep, 24<<20); ok && len(raw) >= 64 {
			if IsHermesBytecode(raw) {
				if strs, ver, ok := ExtractHermesStrings(raw); ok {
					rep.FrameworkSignals = append(rep.FrameworkSignals, fmt.Sprintf("hermes_hbc_v%d (%d strings)", ver, len(strs)))
					scanTextForMobileSignals([]byte(strings.Join(strs, "\n")), label, a)
					return
				}
			}
			sum := sha256.Sum256(raw)
			rep.JSBundles = append(rep.JSBundles, ExtractedJSBundle{
				Name:   label,
				SHA256: hex.EncodeToString(sum[:]),
				Bytes:  len(raw),
				Body:   raw,
			})
			a.jsTotalBytes += len(raw)
			scanTextForMobileSignals(raw, label, a)
		}
		return
	}

	// 4b. Standard DEX members: one bounded read feeds both the class index
	// and the historical 6 MiB text scan (dex.go). Nested split APKs reach
	// this same branch via the recursion in AnalyzeArchive.
	if isDEXClassMember(base) {
		a.inspectDEXEntry(zf, label, rep)
		return
	}

	// 5. High-signal config, JSON, properties, DEX, IL, or strings files (bounded total scan budget).
	if a.totalScanned >= maxTotalScanBytes {
		return
	}
	if isHighSignalScanFile(lower, base) {
		limit := int64(4 << 20)
		if strings.HasSuffix(base, ".dex") || strings.HasSuffix(base, ".dll") || strings.HasSuffix(base, ".blob") {
			limit = 6 << 20
		}
		if raw, ok := a.readEntry(zf, label, rep, limit); ok && len(raw) > 0 {
			a.totalScanned += int64(len(raw))
			scanTextForMobileSignals(raw, label, a)
		}
	}
}

func isEmbeddedHybridJS(lower, base string) bool {
	if base == "index.android.bundle" || base == "main.jsbundle" {
		return true
	}
	if strings.HasSuffix(base, ".js") || strings.HasSuffix(base, ".mjs") {
		return strings.Contains(lower, "assets/www/") ||
			strings.Contains(lower, "assets/public/") ||
			strings.Contains(lower, "assets/flutter_assets/") ||
			strings.Contains(lower, ".app/www/") ||
			strings.Contains(lower, ".app/public/")
	}
	return false
}

func isHighSignalScanFile(lower, base string) bool {
	if strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".xml") ||
		strings.HasSuffix(base, ".properties") || strings.HasSuffix(base, ".plist") ||
		strings.HasSuffix(base, ".env") || strings.HasSuffix(base, ".config") ||
		strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".yml") ||
		strings.HasSuffix(base, ".il") || strings.HasSuffix(base, ".smali") ||
		strings.HasSuffix(base, ".java") || strings.HasSuffix(base, ".kt") {
		// Skip noisy resource drawables/layouts/values unless strings/config.
		if strings.Contains(lower, "res/drawable") || strings.Contains(lower, "res/layout") || strings.Contains(lower, "res/anim") {
			return false
		}
		return true
	}
	if base == "classes.dex" || base == "classes2.dex" || base == "assemblies.blob" ||
		strings.HasSuffix(base, ".dll") || strings.Contains(lower, "google-services.json") ||
		strings.Contains(lower, "googleservice-info.plist") {
		return true
	}
	return false
}

var (
	mobileURLPattern       = regexp.MustCompile(`https?://(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[a-zA-Z0-9._-]+\.[a-zA-Z]{2,24})(?::\d{2,5})?(?:/[A-Za-z0-9_./~:?#\[\]@!$&'*+,;=%-]{0,180})?`)
	mobileCustomHeaderRe   = regexp.MustCompile(`\b(X-(?:Mobile-[A-Za-z-]+|App-[A-Za-z-]+|API-Key|Auth-[A-Za-z-]+|Client-[A-Za-z-]+|Device-[A-Za-z-]+|Signature|Tenant-[A-Za-z-]+)|Client_Id|Client_Secret)\b`)
	mobileWeakCryptoRe     = regexp.MustCompile(`(?i)\b(?:AES/ECB|DES/ECB|Cipher\.getInstance\(["']AES["']\)|IvParameterSpec|AesManaged|MD5|SHA-1)\b`)
	mobileWebViewDangerRe  = regexp.MustCompile(`\b(?:AllowUniversalAccessFromFileURLs|setAllowUniversalAccessFromFileURLs|AllowFileAccessFromFileURLs|setAllowFileAccessFromFileURLs|addJavascriptInterface|onReceivedSslError)\b`)
	mobileTrustAllRe       = regexp.MustCompile(`\b(?:TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER|ServerCertificateCustomValidationCallback|checkServerTrusted)\b`)
	mobileBiometricNoKeyRe = regexp.MustCompile(`\bBiometricPrompt\.Authenticate\b|\bBiometricPrompt\b`)
	mobileSecretPatterns   = []struct {
		kind string
		re   *regexp.Regexp
	}{
		{"aws_access_key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
		{"google_api_key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
		{"firebase_url", regexp.MustCompile(`https://[a-zA-Z0-9-]+\.firebaseio\.com`)},
		{"stripe_live_key", regexp.MustCompile(`\b[sr]k_live_[0-9a-zA-Z]{16,}\b`)},
		{"private_key", regexp.MustCompile(`-----BEGIN [A-Z ]{0,32}PRIVATE KEY-----`)},
		{"client_secret_literal", regexp.MustCompile(`(?i)\b(?:ClientSecret|Client_Secret|MuleSoftClientSecret|RasClientSecret|TransmitToken|api[_-]?secret|signing[_-]?key)\b\s*[:=]\s*["']([^"'\s]{12,160})["']`)},
		{"hardcoded_aes_key", regexp.MustCompile(`(?i)\b(?:_?aesKey|AES_KEY|SECRET_KEY|ENCRYPTION_KEY)\b[^\n]{0,60}["']([^"'\s]{12,64})["']`)},
	}
)

func scanTextForMobileSignals(raw []byte, source string, a *scanAccumulator) {
	// Extract printable ASCII strings from binary blobs (.dex, .dll, .blob) as well as plain text.
	text := string(raw)
	for _, u := range mobileURLPattern.FindAllString(text, -1) {
		a.addEndpoint(u)
		if len(a.endpoints) >= maxAPIEndpoints {
			break
		}
	}
	for _, m := range mobileCustomHeaderRe.FindAllStringSubmatch(text, 30) {
		a.addHeader(m[1])
	}
	for _, pat := range mobileSecretPatterns {
		for _, m := range pat.re.FindAllStringSubmatch(text, 10) {
			val := m[0]
			if len(m) > 1 && m[1] != "" {
				val = m[1]
			}
			a.addSecret(pat.kind, source, val)
		}
	}
	if m := mobileWebViewDangerRe.FindString(text); m != "" {
		sev := "medium"
		if strings.Contains(m, "UniversalAccess") || strings.Contains(m, "addJavascriptInterface") || strings.Contains(m, "onReceivedSslError") {
			sev = "high"
		}
		a.addFinding(StaticFinding{
			Kind:     "webview_dangerous_api",
			Severity: sev,
			Title:    "Dangerous WebView/SSL API usage: " + m,
			Source:   source,
			Detail:   "Found " + m + " in application code; inspect whether untrusted URLs or file:// origins reach this WebView.",
			Snippet:  m,
		})
	}
	if m := mobileTrustAllRe.FindString(text); m != "" {
		a.addFinding(StaticFinding{
			Kind:     "tls_validation_weakness",
			Severity: "medium",
			Title:    "Custom TLS certificate/hostname trust override: " + m,
			Source:   source,
			Detail:   "Custom TLS trust handler (" + m + ") present; verify it does not blindly accept arbitrary certificates.",
			Snippet:  m,
		})
	}
	if m := mobileWeakCryptoRe.FindString(text); m != "" && !strings.Contains(strings.ToLower(source), "res/") {
		a.addFinding(StaticFinding{
			Kind:     "weak_crypto_indicator",
			Severity: "low",
			Title:    "Crypto primitive indicator (" + m + ") — inspect key/IV management",
			Source:   source,
			Detail:   "Detected " + m + "; check for hardcoded keys, static IVs, or ECB mode.",
			Snippet:  m,
		})
	}
	if mobileBiometricNoKeyRe.MatchString(text) && !strings.Contains(text, "CryptoObject") && !strings.Contains(text, "AndroidKeyStore") {
		a.addFinding(StaticFinding{
			Kind:     "biometric_without_keystore",
			Severity: "medium",
			Title:    "BiometricPrompt without CryptoObject / AndroidKeyStore binding",
			Source:   source,
			Detail:   "BiometricPrompt appears without CryptoObject/AndroidKeyStore references in the same module; verify whether biometric auth is purely a client-side boolean callback.",
		})
	}
}

// --- Android Manifest (Text XML + Binary AXML string-pool fallback) ---

type androidManifestXML struct {
	Package     string `xml:"package,attr"`
	VersionName string `xml:"versionName,attr"`
	UsesSDK     struct {
		MinSDK    string `xml:"minSdkVersion,attr"`
		TargetSDK string `xml:"targetSdkVersion,attr"`
	} `xml:"uses-sdk"`
	Permissions []struct {
		Name string `xml:"name,attr"`
	} `xml:"uses-permission"`
	Application struct {
		Debuggable           string                `xml:"debuggable,attr"`
		AllowBackup          string                `xml:"allowBackup,attr"`
		UsesCleartextTraffic string                `xml:"usesCleartextTraffic,attr"`
		NetworkSecurityCfg   string                `xml:"networkSecurityConfig,attr"`
		Activities           []androidComponentXML `xml:"activity"`
		ActivityAliases      []androidComponentXML `xml:"activity-alias"`
		Services             []androidComponentXML `xml:"service"`
		Receivers            []androidComponentXML `xml:"receiver"`
		Providers            []androidComponentXML `xml:"provider"`
	} `xml:"application"`
}

type androidComponentXML struct {
	Name          string `xml:"name,attr"`
	Exported      string `xml:"exported,attr"`
	Permission    string `xml:"permission,attr"`
	Authorities   string `xml:"authorities,attr"`
	IntentFilters []struct {
		AutoVerify string `xml:"autoVerify,attr"`
		Actions    []struct {
			Name string `xml:"name,attr"`
		} `xml:"action"`
		Categories []struct {
			Name string `xml:"name,attr"`
		} `xml:"category"`
		Data []struct {
			Scheme      string `xml:"scheme,attr"`
			Host        string `xml:"host,attr"`
			Path        string `xml:"path,attr"`
			PathPrefix  string `xml:"pathPrefix,attr"`
			PathPattern string `xml:"pathPattern,attr"`
		} `xml:"data"`
	} `xml:"intent-filter"`
}

func parseAndroidManifestXML(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformAndroid
	// Strip android: namespace prefix for clean Go encoding/xml attribute binding.
	clean := bytes.ReplaceAll(raw, []byte("android:"), []byte(""))
	var m androidManifestXML
	if err := xml.Unmarshal(clean, &m); err != nil {
		return
	}
	if m.Package != "" {
		rep.PackageID = m.Package
	}
	if m.VersionName != "" {
		rep.VersionName = m.VersionName
	}
	if m.UsesSDK.MinSDK != "" {
		rep.MinSDK = m.UsesSDK.MinSDK
	}
	if m.UsesSDK.TargetSDK != "" {
		rep.TargetSDK = m.UsesSDK.TargetSDK
	}
	for _, p := range m.Permissions {
		if p.Name != "" {
			a.permissions[p.Name] = true
		}
	}
	if strings.EqualFold(m.Application.Debuggable, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_debuggable", Severity: "high",
			Title: "android:debuggable=\"true\" enabled in AndroidManifest.xml", Source: source,
			Detail: "Any local user/ADB session can attach jdb/run-as and read private app storage without root.",
		})
	}
	if strings.EqualFold(m.Application.AllowBackup, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_allow_backup", Severity: "low",
			Title: "android:allowBackup=\"true\" in AndroidManifest.xml", Source: source,
			Detail: "Application data may be included in backups unless restricted by fullBackupContent / dataExtractionRules.",
		})
	}
	if strings.EqualFold(m.Application.UsesCleartextTraffic, "true") {
		a.addFinding(StaticFinding{
			Kind: "android_cleartext_traffic", Severity: "medium",
			Title: "android:usesCleartextTraffic=\"true\" enabled globally", Source: source,
			Detail: "Application permits unencrypted HTTP traffic across all domains.",
		})
	}

	// qualifyAndroidComponent turns a manifest android:name into the flattened
	// "<package>/<class>" form `am start -n` and mobile_deeplink_probe require.
	// Most manifests use relative names (".MainActivity") which are not usable
	// as a component argument until the manifest package is prepended.
	qualify := func(name string) string {
		name = strings.TrimSpace(name)
		pkg := strings.TrimSpace(m.Package)
		if name == "" || pkg == "" || strings.Contains(name, "/") {
			return name
		}
		switch {
		case strings.HasPrefix(name, "."):
			return pkg + "/" + pkg + name
		case strings.Contains(name, "."):
			return pkg + "/" + name
		default:
			return pkg + "/" + pkg + "." + name
		}
	}

	// Android 12+ (targetSdk >= 31) changed the default for activities,
	// services and receivers: a component with an intent-filter is NOT
	// exported unless android:exported="true" is explicit. Providers have
	// defaulted to private since API 17. Treat an unknown targetSdk as legacy
	// so a potential exported surface is not silently dropped.
	targetSDK, _ := strconv.Atoi(strings.TrimSpace(m.UsesSDK.TargetSDK))
	inspectComps := func(kind string, comps []androidComponentXML) {
		for _, c := range comps {
			isExported := false
			switch {
			case strings.EqualFold(c.Exported, "true"):
				isExported = true
			case strings.EqualFold(c.Exported, "false"):
				isExported = false
			case kind == "provider":
				isExported = targetSDK > 0 && targetSDK < 17
			case len(c.IntentFilters) > 0:
				isExported = targetSDK == 0 || targetSDK < 31
			}
			if !isExported {
				continue
			}
			componentName := qualify(c.Name)
			ec := ExportedComponent{
				Kind:       kind,
				Name:       componentName,
				Permission: c.Permission,
			}
			if c.Authorities != "" {
				ec.Authorities = strings.Split(c.Authorities, ";")
			}
			browsable := false
			for _, f := range c.IntentFilters {
				autoVerify := strings.EqualFold(f.AutoVerify, "true")
				for _, act := range f.Actions {
					ec.Actions = append(ec.Actions, act.Name)
				}
				for _, cat := range f.Categories {
					if strings.HasSuffix(cat.Name, "BROWSABLE") {
						browsable = true
					}
				}
				for _, d := range f.Data {
					if d.Scheme != "" {
						ec.Schemes = append(ec.Schemes, d.Scheme)
						path := d.Path
						if path == "" {
							path = d.PathPrefix
						}
						if path == "" {
							path = d.PathPattern
						}
						a.addDeepLink(DeepLink{
							Scheme:      d.Scheme,
							Host:        d.Host,
							Path:        path,
							PathPrefix:  d.PathPrefix,
							PathPattern: d.PathPattern,
							Component:   componentName,
							AutoVerify:  autoVerify,
							Source:      c.Name,
						})
					}
				}
			}
			rep.ExportedComponents = append(rep.ExportedComponents, ec)
			if c.Permission == "" && (kind == "provider" || kind == "service" || kind == "receiver") {
				a.addFinding(StaticFinding{
					Kind: "exported_component_no_permission", Severity: "medium",
					Title: fmt.Sprintf("Exported Android %s without permission: %s", kind, componentName), Source: source,
					Detail: "Any third-party app on the device can invoke or query this exported " + kind + ".",
				})
			}
			if browsable && len(ec.Schemes) > 0 {
				a.addFinding(StaticFinding{
					Kind: "browsable_deeplink", Severity: "info",
					Title: fmt.Sprintf("BROWSABLE deep link handler on %s (%s)", componentName, strings.Join(ec.Schemes, ",")), Source: source,
					Detail: "Verify intent/URI validation, OAuth token handling, and WebView URL loading for deep-link hijacking.",
				})
			}
		}
	}
	inspectComps("activity", m.Application.Activities)
	inspectComps("activity", m.Application.ActivityAliases)
	inspectComps("service", m.Application.Services)
	inspectComps("receiver", m.Application.Receivers)
	inspectComps("provider", m.Application.Providers)
}

// parseBinaryAXMLStrings extracts UTF-16LE & ASCII strings from compiled binary
// AndroidManifest.xml so even without apktool, package ID, permissions, deep-link
// schemes, and manifest flags are recovered deterministically.
func parseBinaryAXMLStrings(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformAndroid
	// Decode UTF-16LE runs (Android AXML string pool commonly uses UTF-16LE).
	var utf16Text strings.Builder
	for i := 0; i+1 < len(raw); i += 2 {
		u := uint16(raw[i]) | (uint16(raw[i+1]) << 8)
		if u >= 0x20 && u <= 0x7e {
			utf16Text.WriteRune(rune(utf16.Decode([]uint16{u})[0]))
		} else {
			utf16Text.WriteByte('\n')
		}
	}
	combined := string(raw) + "\n" + utf16Text.String()
	permRe := regexp.MustCompile(`android\.permission\.[A-Z0-9_]+`)
	for _, p := range permRe.FindAllString(combined, 60) {
		a.permissions[p] = true
	}
	if strings.Contains(combined, "usesCleartextTraffic") {
		a.addFinding(StaticFinding{
			Kind: "manifest_flag_present", Severity: "info",
			Title: "usesCleartextTraffic attribute present in binary AndroidManifest.xml", Source: source,
			Detail: "Decode with apktool to inspect exact boolean value.",
		})
	}
	if strings.Contains(combined, "BROWSABLE") {
		a.addFinding(StaticFinding{
			Kind: "browsable_deeplink_binary", Severity: "info",
			Title: "BROWSABLE deep-link intent-filter present in binary AndroidManifest.xml", Source: source,
			Detail: "Decode manifest with apktool to enumerate custom schemes and host/path restrictions.",
		})
	}
	scanTextForMobileSignals([]byte(combined), source, a)
}

func analyzeNetworkSecurityConfig(raw []byte, source string, a *scanAccumulator) {
	text := string(raw)
	if strings.Contains(text, `src="user"`) {
		a.addFinding(StaticFinding{
			Kind: "android_trusts_user_ca", Severity: "low",
			Title: "network_security_config.xml trusts user-installed CAs", Source: source,
			Detail: "User CAs are trusted (enables direct HTTPS interception via Obsidra recording proxy without patching).",
		})
	}
	if strings.Contains(text, `cleartextTrafficPermitted="true"`) {
		a.addFinding(StaticFinding{
			Kind: "android_nsc_cleartext", Severity: "medium",
			Title: "Cleartext HTTP traffic permitted in network_security_config.xml", Source: source,
			Detail: "At least one domain-config or base-config sets cleartextTrafficPermitted=\"true\".",
		})
	}
	if !strings.Contains(text, "<pin-set") {
		a.addFinding(StaticFinding{
			Kind: "android_no_nsc_pinning", Severity: "info",
			Title: "No certificate pinning (<pin-set>) in network_security_config.xml", Source: source,
			Detail: "Declarative Android network security pinning is absent (check runtime code for OkHttp CertificatePinner).",
		})
	}
}

// --- iOS Info.plist & Entitlements ---

var (
	plistKeyValRe  = regexp.MustCompile(`(?s)<key>([^<]+)</key>\s*<string>([^<]*)</string>`)
	plistURLSchRe  = regexp.MustCompile(`(?s)<key>CFBundleURLSchemes</key>\s*<array>(.*?)</array>`)
	plistStringTag = regexp.MustCompile(`<string>([^<]+)</string>`)
)

func parseIOSInfoPlist(raw []byte, source string, rep *MobileReport, a *scanAccumulator) {
	rep.Platform = PlatformIOS
	text := string(raw)
	for _, m := range plistKeyValRe.FindAllStringSubmatch(text, 80) {
		k, v := strings.TrimSpace(m[1]), strings.TrimSpace(m[2])
		switch k {
		case "CFBundleIdentifier":
			rep.PackageID = v
		case "CFBundleShortVersionString":
			rep.VersionName = v
		case "MinimumOSVersion":
			rep.MinSDK = v
		}
	}
	if strings.Contains(text, "NSAllowsArbitraryLoads") && strings.Contains(text, "<true/>") {
		a.addFinding(StaticFinding{
			Kind: "ios_ats_disabled", Severity: "medium",
			Title: "iOS App Transport Security (NSAllowsArbitraryLoads) disabled in Info.plist", Source: source,
			Detail: "Cleartext HTTP connections are permitted globally on iOS.",
		})
	}
	for _, blk := range plistURLSchRe.FindAllStringSubmatch(text, 20) {
		for _, sm := range plistStringTag.FindAllStringSubmatch(blk[1], 20) {
			scheme := strings.TrimSpace(sm[1])
			if scheme != "" {
				a.addDeepLink(DeepLink{Scheme: scheme, Source: source})
				a.addFinding(StaticFinding{
					Kind: "ios_custom_url_scheme", Severity: "info",
					Title: "iOS custom URL scheme registered: " + scheme + "://", Source: source,
					Detail: "Test custom URL scheme handling (application:openURL:) for auth/token hijacking or unvalidated navigation.",
				})
			}
		}
	}
	scanTextForMobileSignals(raw, source, a)
}

func analyzeIOSEntitlements(raw []byte, source string, a *scanAccumulator) {
	text := string(raw)
	if strings.Contains(text, "<key>get-task-allow</key>") && strings.Contains(text, "<true/>") {
		a.addFinding(StaticFinding{
			Kind: "ios_debuggable_entitlement", Severity: "high",
			Title: "iOS get-task-allow=true (debuggable entitlement)", Source: source,
			Detail: "App binary carries debuggable entitlement permitting debugger/Frida attachment without jailbreak.",
		})
	}
	applinkRe := regexp.MustCompile(`applinks:([a-zA-Z0-9._*-]+)`)
	for _, m := range applinkRe.FindAllStringSubmatch(text, 20) {
		a.addDeepLink(DeepLink{Scheme: "https", Host: m[1], Source: source + " (applinks)"})
	}
}

func scanDecodedDirectory(dir string, rep *MobileReport, a *scanAccumulator) {
	count := 0
	_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || count >= 300 {
			return nil
		}
		lower := strings.ToLower(path)
		base := strings.ToLower(d.Name())
		if base == "androidmanifest.xml" {
			// mobile_pipeline already parses the decoded manifest through
			// DecodedManifestPath; re-parsing it here duplicated every component,
			// deep link and manifest finding.
			if rep.PackageID != "" {
				return nil
			}
			if raw, rerr := os.ReadFile(path); rerr == nil && bytes.HasPrefix(bytes.TrimSpace(raw), []byte("<")) {
				parseAndroidManifestXML(raw, path, rep, a)
				count++
			}
			return nil
		}
		if strings.Contains(base, "network_security_config") && strings.HasSuffix(base, ".xml") {
			if raw, rerr := os.ReadFile(path); rerr == nil {
				analyzeNetworkSecurityConfig(raw, path, a)
				count++
			}
			return nil
		}
		if strings.HasSuffix(base, ".il") || strings.HasSuffix(base, ".json") || strings.HasSuffix(base, ".plist") {
			if info, ierr := d.Info(); ierr == nil && info.Size() > 0 && info.Size() <= 4<<20 {
				if raw, rerr := os.ReadFile(path); rerr == nil {
					scanTextForMobileSignals(raw, path, a)
					count++
				}
			}
		}
		_ = lower
		return nil
	})
}

func detectFramework(rep *MobileReport, a *scanAccumulator) {
	has := func(substr string) bool {
		for p := range a.paths {
			if strings.Contains(p, substr) {
				return true
			}
		}
		return false
	}
	var signals []string
	switch {
	case has("libflutter.so") || has("libapp.so") || has("flutter_assets"):
		rep.Framework = FrameworkFlutter
		signals = append(signals, "libflutter.so/flutter_assets")
	case has("index.android.bundle") || has("main.jsbundle") || has("libhermes.so") || has("libreactnative"):
		rep.Framework = FrameworkReactNative
		signals = append(signals, "react_native/hermes")
	case has("assemblies.blob") || has("libmonodroid.so") || has("xamarin"):
		rep.Framework = FrameworkXamarin
		signals = append(signals, "xamarin/mono assemblies.blob")
	case has("assets/public/capacitor") || has("capacitor.config.json"):
		rep.Framework = FrameworkCapacitor
		signals = append(signals, "capacitor.config.json")
	case has("assets/www/cordova.js") || has("cordova_plugins.js"):
		rep.Framework = FrameworkCordova
		signals = append(signals, "cordova.js")
	case rep.Platform == PlatformIOS:
		rep.Framework = FrameworkIOSNative
		signals = append(signals, "Payload/*.app")
	case rep.Platform == PlatformAndroid:
		rep.Framework = FrameworkAndroidNative
		signals = append(signals, "classes.dex")
	}
	rep.FrameworkSignals = signals
}

func finalizeReport(rep *MobileReport, a *scanAccumulator) {
	detectFramework(rep, a)
	for p := range a.permissions {
		rep.Permissions = append(rep.Permissions, p)
	}
	sort.Strings(rep.Permissions)
	// Exported components can be reached twice (the APK's own manifest plus the
	// apktool-decoded copy the pipeline also passes in); one row per component.
	seenComp := map[string]bool{}
	dedupedComps := rep.ExportedComponents[:0]
	for _, c := range rep.ExportedComponents {
		key := c.Kind + "|" + c.Name
		if seenComp[key] {
			continue
		}
		seenComp[key] = true
		dedupedComps = append(dedupedComps, c)
	}
	rep.ExportedComponents = dedupedComps
	for _, dl := range a.deepLinks {
		rep.DeepLinks = append(rep.DeepLinks, dl)
	}
	sort.Slice(rep.DeepLinks, func(i, j int) bool {
		a, b := rep.DeepLinks[i], rep.DeepLinks[j]
		return a.Scheme+"|"+a.Host+"|"+a.Component+"|"+a.Path < b.Scheme+"|"+b.Host+"|"+b.Component+"|"+b.Path
	})
	for _, f := range a.findings {
		rep.Findings = append(rep.Findings, f)
	}
	sort.Slice(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Kind+rep.Findings[i].Title < rep.Findings[j].Kind+rep.Findings[j].Title
	})
	for _, s := range a.secrets {
		rep.Secrets = append(rep.Secrets, s)
	}
	sort.Slice(rep.Secrets, func(i, j int) bool {
		return rep.Secrets[i].Kind+rep.Secrets[i].Fingerprint < rep.Secrets[j].Kind+rep.Secrets[j].Fingerprint
	})
	for u := range a.endpoints {
		rep.APIEndpoints = append(rep.APIEndpoints, u)
	}
	sort.Strings(rep.APIEndpoints)
	for h := range a.hosts {
		rep.CandidateHosts = append(rep.CandidateHosts, h)
	}
	sort.Strings(rep.CandidateHosts)
	for h := range a.headers {
		rep.CustomHeaders = append(rep.CustomHeaders, h)
	}
	sort.Strings(rep.CustomHeaders)
	rep.DexClasses = a.dexClasses
	sort.Strings(rep.DexClasses)
	rep.DexClassCount = a.dexClassTotal
	rep.DexClassesTruncated = a.dexTruncated
	rep.Counts = map[string]int{
		"split_apks":          len(rep.SplitAPKs),
		"permissions":         len(rep.Permissions),
		"exported_components": len(rep.ExportedComponents),
		"deep_links":          len(rep.DeepLinks),
		"findings":            len(rep.Findings),
		"secrets":             len(rep.Secrets),
		"api_endpoints":       len(rep.APIEndpoints),
		"custom_headers":      len(rep.CustomHeaders),
		"candidate_hosts":     len(rep.CandidateHosts),
		"js_bundles":          len(rep.JSBundles),
		"dex_classes":         rep.DexClassCount,
		"dex_files":           a.dexFiles,
		"truncated_entries":   len(rep.TruncatedEntries),
	}
}

func cleanZipName(name string) string {
	clean := filepath.ToSlash(filepath.Clean(strings.ReplaceAll(name, "\\", "/")))
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return ""
	}
	return clean
}

// readZipEntryBounded reads at most maxBytes and reports whether the entry
// was truncated (IN-29): it reads one byte past the cap so "exactly at the
// cap" is not confused with "cut".
func readZipEntryBounded(zf *zip.File, maxBytes int64) ([]byte, bool, error) {
	rc, err := zf.Open()
	if err != nil {
		return nil, false, err
	}
	defer rc.Close()
	raw, err := io.ReadAll(io.LimitReader(rc, maxBytes+1))
	if err != nil {
		return nil, false, err
	}
	if int64(len(raw)) > maxBytes {
		return raw[:maxBytes], true, nil
	}
	return raw, false, nil
}
