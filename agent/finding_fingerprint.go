package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"obsidra/db"
)

// findingFingerprintMatch is a deterministic duplicate hit against an already
// registered finding (#473), complementing the advisory LLM triage pass.
type findingFingerprintMatch struct {
	FindingID   int64
	NodeID      int64
	Fingerprint string
}

var (
	fpURLRe         = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>\]\)]+`)
	fpMethodPathRe  = regexp.MustCompile(`(?i)\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(/[^\s"'<>\]\)]+)`)
	fpMethodAssocRe = regexp.MustCompile(`(?i)\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(?:https?://[^\s"'<>\]\)]+|/[^\s"'<>\]\)]+)`)
	fpMethodEqRe    = regexp.MustCompile(`(?i)\bmethod\s*[=:]\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)
	fpNumericSegRe  = regexp.MustCompile(`^[0-9]+$`)
	fpBarePathRe    = regexp.MustCompile(`(?:^|[\s(\["'])(/[a-zA-Z0-9._~/%{}:-]+(?:\?[a-zA-Z0-9._~=&%-]+)?)`)
	fpParamRe       = regexp.MustCompile(`(?i)\b(?:param(?:eter)?|field|query\s+param(?:eter)?)\s*(?:=|:|\s+)\s*["'\x60]?([a-zA-Z_][a-zA-Z0-9_.-]{0,63})["'\x60]?`)
	fpNonAlnumRe    = regexp.MustCompile(`[^a-z0-9]+`)
)

// FindingFingerprint returns a deterministic SHA-256 fingerprint for a finding from
// the required axes: normalized vulnerability class, canonical asset IDs (sorted,
// deduped) or URL host, the HTTP method when the text states one, and the
// normalized (numeric-templated) endpoint path and/or parameter name of the
// LAST/proof URL in the text.
// If any axis cannot be extracted unambiguously it returns "" so callers fall through
// to LLM triage instead of risking a false collision.
func FindingFingerprint(in db.RecordFindingInput) string {
	c, ok := fingerprintComponents(in)
	if !ok {
		return ""
	}
	return fingerprintFromComponents(c)
}

// fingerprintFromComponents hashes decomposed axes (shared by the
// text-only fingerprint and the traffic-aware candidate path).
func fingerprintFromComponents(c fpComponents) string {
	if c.class == "" || c.endpoint == "" || len(c.assetKeys) == 0 {
		return ""
	}
	h := sha256.Sum256([]byte(c.class + "\x00" + c.assetKeys[0] + "\x00" + c.method + "\x00" + c.endpoint))
	return "fp:" + hex.EncodeToString(h[:16])
}

// SetTrafficURLResolver wires the traffic-ID → URL seam used to key a
// finding's endpoint by its PROOF-role traffic_ref instead of the last URL
// quoted in prose (AG-4). Nil-safe: a nil ToolSet or nil resolver simply
// leaves the heuristic in place. Server wiring:
// ts.SetTrafficURLResolver(func(id string) (string, bool) { ... traffic lookup ... })
func (t *ToolSet) SetTrafficURLResolver(fn func(id string) (string, bool)) {
	if t == nil {
		return
	}
	t.trafficURLResolver = fn
}

// proofTrafficURL returns the first resolvable URL among the refs whose
// role is proof (refs arrive in reproduction order: baseline|proof|
// verification|supporting). "" when no proof ref resolves.
func proofTrafficURL(refs []db.TrafficRef, resolve func(id string) (string, bool)) string {
	if resolve == nil {
		return ""
	}
	for _, r := range refs {
		if !strings.EqualFold(strings.TrimSpace(r.Role), "proof") {
			continue
		}
		if u, ok := resolve(strings.TrimSpace(r.TrafficID)); ok && strings.TrimSpace(u) != "" {
			return strings.TrimSpace(u)
		}
	}
	return ""
}

// mergeEndpointParams folds param names mentioned in the finding prose
// (fpParamRe) into an endpoint key derived from a resolved proof URL — the
// text heuristic merged those names too, and stored records keyed by prose
// must stay comparable.
func mergeEndpointParams(endpointKey, corpus string) string {
	pathPart, paramsPart, _ := strings.Cut(endpointKey, "|params:")
	pathSig := strings.TrimPrefix(pathPart, "path:")
	var names []string
	if paramsPart != "" {
		names = append(names, strings.Split(paramsPart, ",")...)
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(corpus, 4) {
		if len(m) == 2 {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				names = append(names, name)
			}
		}
	}
	names = dedupSortedStrings(names)
	if len(names) == 0 {
		return "path:" + pathSig
	}
	return "path:" + pathSig + "|params:" + strings.Join(names, ",")
}

// fingerprintComponentsWithRefs is fingerprintComponents plus the AG-4
// proof-role override: when the finding carries traffic_refs and a proof
// ref resolves to a URL with a usable path, the endpoint axis keys that
// URL; otherwise the last-URL heuristic stands unchanged.
func fingerprintComponentsWithRefs(in db.RecordFindingInput, refs []db.TrafficRef, resolve func(id string) (string, bool)) (fpComponents, bool) {
	orig, origOK := fingerprintComponents(in)
	proofURL := proofTrafficURL(refs, resolve)
	if proofURL == "" {
		return orig, origOK
	}
	key := canonicalFindingEndpointKey(proofURL)
	if key == "" {
		return orig, origOK
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	if origOK {
		orig.endpoint = mergeEndpointParams(key, corpus)
		return orig, true
	}
	// The prose did not decompose (for example it has no URL or bare path),
	// but the proof ref itself is authoritative. Let it supply the endpoint and
	// host asset axis, while keeping any explicitly supplied asset IDs.
	aug := in
	aug.Evidence = strings.TrimSpace(in.Evidence + "\n" + proofURL)
	c, ok := fingerprintComponents(aug)
	if !ok {
		return fpComponents{}, false
	}
	c.endpoint = mergeEndpointParams(key, corpus)
	return c, true
}

// fingerprintComponentsWithTraffic applies the ToolSet's resolver seam
// (nil ToolSet / nil resolver = heuristic only).
func (t *ToolSet) fingerprintComponentsWithTraffic(in db.RecordFindingInput, refs []db.TrafficRef) (fpComponents, bool) {
	var resolve func(id string) (string, bool)
	if t != nil {
		resolve = t.trafficURLResolver
	}
	return fingerprintComponentsWithRefs(in, refs, resolve)
}

// fpComponents is a finding's fingerprint decomposed into its axes, so
// duplicate matching can bridge the cases a single hash cannot: an
// id-keyed record vs a host-keyed one (AG-4 asset-key mismatch), and a
// method stated on one side only.
type fpComponents struct {
	class     string
	assetKeys []string // ids-key and/or host-key, whichever are derivable
	method    string   // "" when the text states no method
	endpoint  string
}

// fingerprintComponents decomposes an input; ok=false when the required
// class/endpoint axes are missing (same conditions FindingFingerprint
// returns "" for).
func fingerprintComponents(in db.RecordFindingInput) (fpComponents, bool) {
	vulnClass := normalizeFingerprintToken(in.VulnClass)
	if vulnClass == "" {
		return fpComponents{}, false
	}
	corpus := strings.Join([]string{in.Name, in.Summary, in.Evidence}, "\n")
	endpointKey := canonicalFindingEndpointKey(corpus)
	if endpointKey == "" {
		return fpComponents{}, false
	}
	var assetKeys []string
	if ids := canonicalFindingAssetKey(in.AssetIDs, ""); ids != "" {
		assetKeys = append(assetKeys, ids)
	}
	if host := canonicalFindingAssetKey(nil, corpus); host != "" {
		assetKeys = append(assetKeys, host)
	}
	if len(assetKeys) == 0 {
		return fpComponents{}, false
	}
	return fpComponents{class: vulnClass, assetKeys: assetKeys, method: fingerprintMethod(corpus), endpoint: endpointKey}, true
}

// compatible reports whether two decomposed findings are the same bug:
// class and endpoint equal, asset keys intersect (bridging id-keyed vs
// host-keyed records), and methods compatible — equal, or unstated on
// either side. Two different stated methods (GET vs POST) never match.
func (c fpComponents) compatible(o fpComponents) bool {
	if c.class == "" || c.class != o.class || c.endpoint == "" || c.endpoint != o.endpoint {
		return false
	}
	if c.method != "" && o.method != "" && c.method != o.method {
		return false
	}
	for _, a := range c.assetKeys {
		for _, b := range o.assetKeys {
			if a == b {
				return true
			}
		}
	}
	return false
}

// fingerprintMethod extracts the HTTP method the finding's proof used: the
// last explicit "METHOD url/path" association in the corpus (the proof is
// normally quoted last, after the baseline), falling back to a structured
// method= token. "" when the text states no method.
func fingerprintMethod(corpus string) string {
	if m := fpMethodAssocRe.FindAllStringSubmatch(corpus, 64); len(m) > 0 {
		return strings.ToUpper(m[len(m)-1][1])
	}
	if m := fpMethodEqRe.FindStringSubmatch(corpus); len(m) == 2 {
		return strings.ToUpper(strings.TrimSpace(m[1]))
	}
	return ""
}

func normalizeFingerprintToken(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	return strings.Trim(fpNonAlnumRe.ReplaceAllString(s, "_"), "_")
}

func canonicalFindingAssetKey(assetIDs []int64, corpus string) string {
	if len(assetIDs) > 0 {
		seen := make(map[int64]struct{}, len(assetIDs))
		ids := make([]int64, 0, len(assetIDs))
		for _, id := range assetIDs {
			if id > 0 {
				if _, ok := seen[id]; !ok {
					seen[id] = struct{}{}
					ids = append(ids, id)
				}
			}
		}
		if len(ids) > 0 {
			sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
			parts := make([]string, len(ids))
			for i, id := range ids {
				parts[i] = strconv.FormatInt(id, 10)
			}
			return "ids:" + strings.Join(parts, ",")
		}
	}
	// AG-4: key the host off the last URL to match the endpoint key's
	// proof-URL preference (the first URL is usually the baseline/control).
	host := ""
	for _, raw := range fpURLRe.FindAllString(corpus, 16) {
		raw = strings.TrimRight(raw, ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil || strings.TrimSpace(u.Host) == "" {
			continue
		}
		host = "host:" + strings.ToLower(strings.TrimSuffix(u.Host, "."))
	}
	return host
}

func canonicalFindingEndpointKey(corpus string) string {
	var pathSig string
	var paramNames []string

	// Prefer explicit URLs so scheme/host are stripped cleanly. AG-4: take
	// the LAST URL with a path — findings routinely quote the baseline /
	// control request first and the proof request last, and the proof
	// endpoint is the finding's identity. (When traffic_refs are present,
	// fingerprintComponentsWithRefs overrides this heuristic with the
	// proof-role URL resolved through the ToolSet seam.)
	urls := fpURLRe.FindAllString(corpus, 16)
	for i := len(urls) - 1; i >= 0; i-- {
		raw := strings.TrimRight(urls[i], ".,;:!?)")
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if p := normalizeEndpointPath(u.Path); p != "" {
			pathSig = p
			paramNames = append(paramNames, sortedQueryParamNames(u.RawQuery)...)
			break
		}
	}
	if pathSig == "" {
		if m := fpMethodPathRe.FindStringSubmatch(corpus); len(m) == 2 {
			pathSig, paramNames = splitPathAndQuery(m[1])
		}
	}
	if pathSig == "" {
		for _, m := range fpBarePathRe.FindAllStringSubmatch(corpus, 8) {
			if len(m) != 2 {
				continue
			}
			candidate := strings.TrimRight(m[1], ".,;:!?)")
			if len(candidate) <= 1 || strings.HasPrefix(candidate, "//") {
				continue
			}
			if pathSig, paramNames = splitPathAndQuery(candidate); pathSig != "" {
				break
			}
		}
	}
	for _, m := range fpParamRe.FindAllStringSubmatch(corpus, 4) {
		if len(m) == 2 {
			if name := strings.ToLower(strings.TrimSpace(m[1])); name != "" {
				paramNames = append(paramNames, name)
			}
		}
	}
	paramNames = dedupSortedStrings(paramNames)
	if pathSig == "" && len(paramNames) == 0 {
		return ""
	}
	if len(paramNames) == 0 {
		return "path:" + pathSig
	}
	return "path:" + pathSig + "|params:" + strings.Join(paramNames, ",")
}

func splitPathAndQuery(raw string) (string, []string) {
	raw = strings.TrimRight(strings.TrimSpace(raw), ".,;:!?)")
	pathPart, queryPart, _ := strings.Cut(raw, "?")
	return normalizeEndpointPath(pathPart), sortedQueryParamNames(queryPart)
}

func normalizeEndpointPath(p string) string {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" || p == "/" {
		return ""
	}
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if p = strings.TrimRight(p, "/"); p == "" {
		return ""
	}
	// AG-4: template pure-numeric segments ({id}) so the same endpoint
	// under different object ids is one finding. Version segments like
	// "v1" are not pure numeric and survive.
	segs := strings.Split(p, "/")
	for i, seg := range segs {
		if fpNumericSegRe.MatchString(seg) {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

func sortedQueryParamNames(rawQuery string) []string {
	if strings.TrimSpace(rawQuery) == "" {
		return nil
	}
	var names []string
	for _, pair := range strings.Split(rawQuery, "&") {
		if pair == "" {
			continue
		}
		k, _, _ := strings.Cut(pair, "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			names = append(names, k)
		}
	}
	return dedupSortedStrings(names)
}

func dedupSortedStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// isDismissedFindingStatus reports whether a stored finding must NOT block
// a later filing via fingerprint dedup. AG-4: beyond the dismissed states,
// quarantined and needs-evidence findings are not deliverable canonicals —
// letting one suppress a re-filing loses the real bug behind it. Live
// states (pending/in-progress/confirmed/...) still block.
func isDismissedFindingStatus(status string) bool {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "false_positive", "ignored", "duplicate", "quarantined", "needs_evidence":
		return true
	default:
		return false
	}
}

// findingPayloadForFingerprint decodes the fields a recorded finding node carries
// (written by ReportFinding: vulnclass, name, summary, evidence.poc, severity).
// A payload that also carries structured traffic_refs (browser-imported
// findings do) returns them so the stored side can take the same
// proof-role override as the candidate.
func findingPayloadForFingerprint(payload json.RawMessage) (db.RecordFindingInput, string, bool) {
	in, status, _, ok := findingPayloadAndRefs(payload)
	return in, status, ok
}

func findingPayloadAndRefs(payload json.RawMessage) (db.RecordFindingInput, string, []db.TrafficRef, bool) {
	var p struct {
		VulnClass   string          `json:"vulnclass"`
		Name        string          `json:"name"`
		Summary     string          `json:"summary"`
		Severity    string          `json:"severity"`
		Status      string          `json:"status"`
		TrafficRefs []db.TrafficRef `json:"traffic_refs"`
		Evidence    struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	if json.Unmarshal(payload, &p) != nil {
		return db.RecordFindingInput{}, "", nil, false
	}
	return db.RecordFindingInput{
		VulnClass: p.VulnClass, Name: p.Name, Summary: p.Summary, Evidence: p.Evidence.PoC,
	}, p.Status, p.TrafficRefs, true
}

// fingerprintDuplicate compares a candidate finding against every active finding of
// this task (and its directly linked tasks) by exact deterministic fingerprint, so a
// reworded re-verification of the same class on the same endpoint is not registered
// twice even when no LLM triage client is configured.
func (t *ToolSet) fingerprintDuplicate(in db.RecordFindingInput) (findingFingerprintMatch, bool) {
	return t.fingerprintDuplicateWithRefs(in, nil)
}

// fingerprintDuplicateWithRefs is fingerprintDuplicate with the candidate's
// traffic_refs (report path): a resolvable proof-role ref keys the
// candidate endpoint (and any stored payload carrying structured refs).
func (t *ToolSet) fingerprintDuplicateWithRefs(in db.RecordFindingInput, refs []db.TrafficRef) (findingFingerprintMatch, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, false
	}
	candComp, ok := t.fingerprintComponentsWithTraffic(in, refs)
	if !ok {
		return findingFingerprintMatch{}, false
	}
	nodes, err := t.allFindingNodes()
	if err != nil || len(nodes) == 0 {
		return findingFingerprintMatch{}, false
	}
	_ = t.ts.PopulateFindingTrafficIDs(nodes)
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || n.ID == 0 {
			continue
		}
		cand, status, storedRefs, ok := findingPayloadAndRefs(n.Payload)
		if !ok {
			continue
		}
		// The node payload never carried triage status; the authoritative
		// status lives on the findings row. Without this lookup a dismissed
		// false_positive/quarantined/needs_evidence finding kept suppressing
		// fresh re-filings forever. Browser-imported nodes without a backing
		// findings row still fall back to a payload status when present.
		if n.FindingID > 0 {
			dbStatus, found, serr := t.ts.FindingStatusForNode(n.ID)
			if serr != nil {
				// Unknown status is not evidence of a duplicate; fail open for
				// dedup only (the finding write path still has its own gates).
				continue
			}
			if found {
				status = dbStatus
			}
		}
		if isDismissedFindingStatus(status) {
			continue
		}
		cand.AssetIDs = n.Anchors
		// AG-4: component compatibility bridges id-keyed vs host-keyed
		// records and stated-vs-unstated methods, while two stated
		// different methods never match.
		if storedComp, sok := fingerprintComponentsWithRefs(cand, storedRefs, t.trafficURLResolver); sok && candComp.compatible(storedComp) {
			return findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: fingerprintFromComponents(candComp)}, true
		}
	}
	return findingFingerprintMatch{}, false
}

// fingerprintDismissedMatchWithRefs finds a previously dismissed/quarantined
// finding with the same fingerprint. report_finding uses it to return the
// dismissal reason and require new_information before re-filing the same claim.
func (t *ToolSet) fingerprintDismissedMatchWithRefs(in db.RecordFindingInput, refs []db.TrafficRef) (findingFingerprintMatch, string, string, bool) {
	if t.ts == nil {
		return findingFingerprintMatch{}, "", "", false
	}
	candComp, ok := t.fingerprintComponentsWithTraffic(in, refs)
	if !ok {
		return findingFingerprintMatch{}, "", "", false
	}
	nodes, err := t.allFindingNodes()
	if err != nil || len(nodes) == 0 {
		return findingFingerprintMatch{}, "", "", false
	}
	_ = t.ts.PopulateFindingTrafficIDs(nodes)
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		if n == nil || n.ID == 0 {
			continue
		}
		cand, status, storedRefs, ok := findingPayloadAndRefs(n.Payload)
		if !ok {
			continue
		}
		if n.FindingID > 0 {
			dbStatus, found, serr := t.ts.FindingStatusForNode(n.ID)
			if serr != nil {
				continue
			}
			if found {
				status = dbStatus
			}
		}
		if !isDismissedFindingStatus(status) {
			continue
		}
		cand.AssetIDs = n.Anchors
		if storedComp, sok := fingerprintComponentsWithRefs(cand, storedRefs, t.trafficURLResolver); sok && candComp.compatible(storedComp) {
			reason := ""
			var prior *db.DBFinding
			if t.ts.DB() != nil && n.FindingID > 0 {
				if f, ferr := t.ts.DB().GetFinding(n.FindingID); ferr == nil && f != nil {
					prior = f
					reason = f.AcceptanceReason
				}
			}
			// needs_evidence/quarantined are also written by the recorder's own
			// capture-off / class-acceptance downgrades (TriageActor empty), not
			// only by a reviewer. When the re-report now carries captured proof
			// (bound refs) or capture is enabled so its evidence can be recorded,
			// let it through to normal validation instead of treating the
			// auto-downgrade as a reviewer dismissal. A reviewer-set state has a
			// non-empty TriageActor and keeps the gate.
			if prior != nil && (status == db.FindingNeedsEvidence || status == db.FindingQuarantined) &&
				strings.TrimSpace(prior.TriageActor) == "" && (len(refs) > 0 || t.captureEnabled()) {
				continue
			}
			return findingFingerprintMatch{FindingID: n.FindingID, NodeID: n.ID, Fingerprint: fingerprintFromComponents(candComp)}, status, reason, true
		}
	}
	return findingFingerprintMatch{}, "", "", false
}

// allFindingNodes pages through this exploration and its direct sources so a
// task with more than one page of findings still runs duplicate/dismissal
// matching over the complete set.
func (t *ToolSet) allFindingNodes() ([]*db.Node, error) {
	if t == nil || t.ts == nil {
		return nil, nil
	}
	var out []*db.Node
	var before int64
	for {
		page, more, _, err := t.ts.ListByKindPageWithSources(db.KindFinding, before, 500, "")
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if !more || len(page) == 0 {
			break
		}
		before = page[len(page)-1].ID
	}
	return out, nil
}
