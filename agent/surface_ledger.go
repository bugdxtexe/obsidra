package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// Surface and STRIDE-threat ledgers live as fact nodes (like threat_model and
// assumption rows) so they survive compaction, are visible to node_detail, and
// can be linked to model rows and findings without a schema migration.
const (
	FactSubtypeSurfaceEntry = "surface_entry"
	FactSubtypeThreat       = "threat"
)

// SurfaceParam is one parameter or input attached to a surface entry.
type SurfaceParam struct {
	Name     string `json:"name"`
	Location string `json:"location,omitempty"` // query|body|path|header|cookie|form|json_path|other
	Notes    string `json:"notes,omitempty"`
}

// SurfaceEntry is one addressable attack-surface entry: an HTTP route/endpoint
// or a code entry point (file + symbol), with auth, params, links and coverage.
type SurfaceEntry struct {
	Key            string         `json:"key"`
	Kind           string         `json:"kind"` // http|code|other
	Method         string         `json:"method,omitempty"`
	Path           string         `json:"path,omitempty"`
	URL            string         `json:"url,omitempty"`
	File           string         `json:"file,omitempty"`
	Symbol         string         `json:"symbol,omitempty"`
	Params         []SurfaceParam `json:"params,omitempty"`
	Auth           string         `json:"auth,omitempty"` // required|optional|unknown
	Tags           []string       `json:"tags,omitempty"`
	Notes          string         `json:"notes,omitempty"`
	Elements       []string       `json:"elements,omitempty"` // threat_model row keys
	Threats        []string       `json:"threats,omitempty"`  // threat row keys
	Findings       []int64        `json:"findings,omitempty"` // linked finding ids
	CoverageStatus string         `json:"coverage_status"`    // untested|in_progress|tested
	CoverageNote   string         `json:"coverage_note,omitempty"`
	Source         string         `json:"source,omitempty"`
	Session        string         `json:"session,omitempty"`
	UpdatedAt      string         `json:"updated_at,omitempty"`
}

// ThreatEntry is one lightweight STRIDE threat row linked to the model,
// surface entries and findings.
type ThreatEntry struct {
	Key         string           `json:"key"`
	Title       string           `json:"title"`
	Stride      []string         `json:"stride"`      // spoofing|tampering|repudiation|information_disclosure|denial_of_service|elevation_of_privilege
	TargetKind  string           `json:"target_kind"` // element|flow|model
	Target      string           `json:"target,omitempty"`
	Likelihood  string           `json:"likelihood,omitempty"` // low|medium|high
	Impact      string           `json:"impact,omitempty"`     // low|medium|high
	Status      string           `json:"status"`               // identified|needs_test|tested|mitigated
	Mitigations []string         `json:"mitigations,omitempty"`
	Details     string           `json:"details,omitempty"`
	SurfaceRefs []string         `json:"surface_refs,omitempty"`
	Findings    []int64          `json:"findings,omitempty"`
	StatusNote  string           `json:"status_note,omitempty"`
	History     []map[string]any `json:"history,omitempty"`
	UpdatedAt   string           `json:"updated_at,omitempty"`
}

func normalizeSurfaceKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == ':', r == '.', r == '/':
			b.WriteRune(r)
		case r == ' ' || r == '\t' || r == '\n':
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func normalizeSurfaceKind(kind, method, path, url, file, symbol string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "http", "endpoint", "route", "web":
		return "http"
	case "code", "source", "file":
		return "code"
	case "other":
		return "other"
	}
	if method != "" || path != "" || url != "" {
		return "http"
	}
	if file != "" || symbol != "" {
		return "code"
	}
	return "other"
}

func normalizeSurfaceAuth(auth string) string {
	switch strings.ToLower(strings.TrimSpace(auth)) {
	case "", "unknown":
		return "unknown"
	case "required", "authenticated", "auth":
		return "required"
	case "optional", "none", "unauthenticated", "public":
		return "optional"
	}
	return strings.ToLower(strings.TrimSpace(auth))
}

func normalizeCoverageStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "untested", "not_tested":
		return "untested"
	case "in_progress", "in-progress", "testing":
		return "in_progress"
	case "tested", "done":
		return "tested"
	}
	return strings.ToLower(strings.TrimSpace(status))
}

func parseCoverageStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "untested", "not_tested":
		return "untested", true
	case "in_progress", "in-progress", "testing":
		return "in_progress", true
	case "tested", "done":
		return "tested", true
	}
	return "", false
}

func normalizeSurfaceParamLocation(loc string) string {
	switch strings.ToLower(strings.TrimSpace(loc)) {
	case "query", "body", "path", "header", "cookie", "form", "json_path", "other":
		return strings.ToLower(strings.TrimSpace(loc))
	case "":
		return "query"
	}
	return strings.ToLower(strings.TrimSpace(loc))
}

func normalizeSurfaceEntry(e SurfaceEntry) SurfaceEntry {
	e.Key = normalizeSurfaceKey(e.Key)
	e.Kind = normalizeSurfaceKind(e.Kind, e.Method, e.Path, e.URL, e.File, e.Symbol)
	e.Method = strings.ToUpper(strings.TrimSpace(e.Method))
	e.Path = strings.TrimSpace(e.Path)
	e.URL = strings.TrimSpace(e.URL)
	e.File = strings.TrimSpace(e.File)
	e.Symbol = strings.TrimSpace(e.Symbol)
	e.Auth = normalizeSurfaceAuth(e.Auth)
	e.CoverageStatus = normalizeCoverageStatus(e.CoverageStatus)
	e.CoverageNote = strings.TrimSpace(e.CoverageNote)
	e.Notes = strings.TrimSpace(e.Notes)
	e.Source = strings.TrimSpace(e.Source)
	e.Session = strings.TrimSpace(e.Session)
	for i := range e.Params {
		e.Params[i].Name = strings.TrimSpace(e.Params[i].Name)
		e.Params[i].Location = normalizeSurfaceParamLocation(e.Params[i].Location)
		e.Params[i].Notes = strings.TrimSpace(e.Params[i].Notes)
	}
	e.Tags = uniqueTrimmed(e.Tags)
	e.Elements = uniqueLowerTrimmed(e.Elements)
	e.Threats = uniqueLowerTrimmed(e.Threats)
	e.Findings = uniqueInt64(e.Findings)
	if e.Kind == "http" && e.Method == "" && e.URL != "" {
		e.Method = "GET"
	}
	return e
}

func uniqueTrimmed(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniqueLowerTrimmed(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func uniqueInt64(in []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(in))
	for _, n := range in {
		if n > 0 && !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

func (e SurfaceEntry) Validate() error {
	if e.Key == "" {
		return fmt.Errorf("key is required: a stable id for this surface entry (e.g. \"http:POST:/api/login\")")
	}
	switch e.Kind {
	case "http":
		if (e.Method == "" || e.Path == "") && e.URL == "" {
			return fmt.Errorf("http surface entry needs method+path or url")
		}
	case "code":
		if e.File == "" && e.Symbol == "" {
			return fmt.Errorf("code surface entry needs file or symbol")
		}
	case "other":
		if e.Notes == "" && e.URL == "" && e.Path == "" && e.File == "" && e.Symbol == "" {
			return fmt.Errorf("other surface entry needs notes or an identity field")
		}
	default:
		return fmt.Errorf("kind must be http, code or other")
	}
	switch e.Auth {
	case "required", "optional", "unknown":
	default:
		return fmt.Errorf("auth must be required, optional or unknown")
	}
	switch e.CoverageStatus {
	case "untested":
	case "in_progress", "tested":
		if e.CoverageNote == "" {
			return fmt.Errorf("coverage_status %q requires a non-empty coverage_note saying what was tried", e.CoverageStatus)
		}
	default:
		return fmt.Errorf("coverage_status must be untested, in_progress or tested")
	}
	for _, p := range e.Params {
		if p.Name == "" {
			return fmt.Errorf("surface params need a non-empty name")
		}
		switch p.Location {
		case "query", "body", "path", "header", "cookie", "form", "json_path", "other":
		default:
			return fmt.Errorf("param %q location must be query, body, path, header, cookie, form, json_path or other", p.Name)
		}
	}
	return nil
}

func (e SurfaceEntry) Compact() string {
	ident := e.URL
	if ident == "" && e.Method != "" && e.Path != "" {
		ident = e.Method + " " + e.Path
	}
	if ident == "" && e.File != "" {
		ident = e.File
	}
	if ident == "" {
		ident = e.Symbol
	}
	return fmt.Sprintf("%s [%s, auth=%s, coverage=%s] %s", e.Key, e.Kind, e.Auth, e.CoverageStatus, clipCoverageRunes(ident, 160))
}

func normalizeThreatStatus(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "", "identified":
		return "identified"
	case "needs_test", "needs-test", "untested":
		return "needs_test"
	case "tested":
		return "tested"
	case "mitigated":
		return "mitigated"
	}
	return strings.ToLower(strings.TrimSpace(status))
}

func parseThreatStatus(raw string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "identified":
		return "identified", true
	case "needs_test", "needs-test", "untested":
		return "needs_test", true
	case "tested":
		return "tested", true
	case "mitigated":
		return "mitigated", true
	}
	return "", false
}

func rawFieldNonEmpty(raw map[string]json.RawMessage, name string) bool {
	b, ok := raw[name]
	if !ok || len(b) == 0 || strings.TrimSpace(string(b)) == "null" {
		return false
	}
	var s string
	return json.Unmarshal(b, &s) == nil && strings.TrimSpace(s) != ""
}

func normalizeStride(in []string) ([]string, error) {
	allowed := map[string]bool{
		"spoofing": true, "tampering": true, "repudiation": true,
		"information_disclosure": true, "denial_of_service": true, "elevation_of_privilege": true,
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.ReplaceAll(s, "-", "_")
		s = strings.ReplaceAll(s, " ", "_")
		switch s {
		case "info_disclosure", "information-disclosure":
			s = "information_disclosure"
		case "dos", "denial-of-service":
			s = "denial_of_service"
		case "eop", "elevation-of-privilege", "privilege_escalation":
			s = "elevation_of_privilege"
		}
		if !allowed[s] {
			return nil, fmt.Errorf("invalid STRIDE category %q", s)
		}
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("at least one STRIDE category is required")
	}
	return out, nil
}

func (e ThreatEntry) Compact() string {
	target := e.Target
	if target == "" {
		target = e.TargetKind
	}
	return fmt.Sprintf("%s [%s, %s, %s/%s]: %s", e.Key, e.Status, strings.Join(e.Stride, ","), e.Likelihood, e.Impact, clipCoverageRunes(e.Title, 150))
}

func normalizeThreatEntry(e ThreatEntry) ThreatEntry {
	e.Key = normalizeSurfaceKey(e.Key)
	e.Title = strings.TrimSpace(e.Title)
	e.TargetKind = strings.ToLower(strings.TrimSpace(e.TargetKind))
	if e.TargetKind == "" {
		e.TargetKind = "model"
	}
	e.Target = strings.ToLower(strings.TrimSpace(e.Target))
	e.Likelihood = strings.ToLower(strings.TrimSpace(e.Likelihood))
	e.Impact = strings.ToLower(strings.TrimSpace(e.Impact))
	e.Status = normalizeThreatStatus(e.Status)
	e.Details = strings.TrimSpace(e.Details)
	e.StatusNote = strings.TrimSpace(e.StatusNote)
	e.Mitigations = uniqueTrimmed(e.Mitigations)
	e.SurfaceRefs = uniqueLowerTrimmed(e.SurfaceRefs)
	e.Findings = uniqueInt64(e.Findings)
	if e.Stride != nil {
		if norm, err := normalizeStride(e.Stride); err == nil {
			e.Stride = norm
		}
	}
	return e
}

func (e ThreatEntry) Validate() error {
	if e.Key == "" {
		return fmt.Errorf("key is required: a stable id for this threat (e.g. \"threat:session-fixation\")")
	}
	if e.Title == "" {
		return fmt.Errorf("title is required: a short attack scenario")
	}
	if _, err := normalizeStride(e.Stride); err != nil {
		return err
	}
	switch e.TargetKind {
	case "model":
	case "element", "flow":
		if e.Target == "" {
			return fmt.Errorf("target is required when target_kind is %s", e.TargetKind)
		}
	default:
		return fmt.Errorf("target_kind must be element, flow or model")
	}
	for _, lvl := range []struct{ name, value string }{{"likelihood", e.Likelihood}, {"impact", e.Impact}} {
		if lvl.value == "" {
			continue
		}
		switch lvl.value {
		case "low", "medium", "high":
		default:
			return fmt.Errorf("%s must be low, medium or high", lvl.name)
		}
	}
	switch e.Status {
	case "identified", "needs_test", "tested", "mitigated":
	default:
		return fmt.Errorf("status must be identified, needs_test, tested or mitigated")
	}
	return nil
}

func parseSurfaceNode(n *db.Node) (SurfaceEntry, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return SurfaceEntry{}, false
	}
	var p struct {
		Subtype string `json:"subtype"`
		SurfaceEntry
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeSurfaceEntry {
		return SurfaceEntry{}, false
	}
	e := normalizeSurfaceEntry(p.SurfaceEntry)
	if e.Key == "" {
		return SurfaceEntry{}, false
	}
	return e, true
}

func parseThreatNode(n *db.Node) (ThreatEntry, bool) {
	if n == nil || n.Kind != db.KindFact || len(n.Payload) == 0 {
		return ThreatEntry{}, false
	}
	var p struct {
		Subtype string `json:"subtype"`
		ThreatEntry
	}
	if json.Unmarshal(n.Payload, &p) != nil || p.Subtype != FactSubtypeThreat {
		return ThreatEntry{}, false
	}
	e := normalizeThreatEntry(p.ThreatEntry)
	if e.Key == "" {
		return ThreatEntry{}, false
	}
	return e, true
}

type surfaceRow struct {
	SurfaceEntry
	NodeID int64 `json:"node_id"`
}

type threatRow struct {
	ThreatEntry
	NodeID int64 `json:"node_id"`
}

func (t *ToolSet) surfaceRows(limit int) []surfaceRow {
	if t == nil || t.ts == nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]surfaceRow, 0, 12)
	nodes := t.allNodesOfKind(db.KindFact)
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		e, ok := parseSurfaceNode(n)
		if !ok || seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		out = append(out, surfaceRow{SurfaceEntry: e, NodeID: n.ID})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (t *ToolSet) threatRows(limit int) []threatRow {
	if t == nil || t.ts == nil {
		return nil
	}
	seen := map[string]bool{}
	out := make([]threatRow, 0, 12)
	nodes := t.allNodesOfKind(db.KindFact)
	sort.SliceStable(nodes, func(i, j int) bool { return nodes[i].ID > nodes[j].ID })
	for _, n := range nodes {
		e, ok := parseThreatNode(n)
		if !ok || seen[e.Key] {
			continue
		}
		seen[e.Key] = true
		out = append(out, threatRow{ThreatEntry: e, NodeID: n.ID})
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func (t *ToolSet) surfaceCounts() map[string]int {
	out := map[string]int{"total": 0, "untested": 0, "in_progress": 0, "tested": 0, "linked_findings": 0}
	for _, r := range t.surfaceRows(0) {
		out["total"]++
		out[r.CoverageStatus]++
		out["linked_findings"] += len(r.Findings)
	}
	return out
}

func (t *ToolSet) threatCounts() map[string]int {
	out := map[string]int{"total": 0, "identified": 0, "needs_test": 0, "tested": 0, "mitigated": 0}
	for _, r := range t.threatRows(0) {
		out["total"]++
		out[r.Status]++
	}
	return out
}

func (t *ToolSet) surfaceByKey(key string) (SurfaceEntry, bool) {
	key = normalizeSurfaceKey(key)
	for _, r := range t.surfaceRows(0) {
		if r.Key == key {
			return r.SurfaceEntry, true
		}
	}
	return SurfaceEntry{}, false
}

func (t *ToolSet) threatByKey(key string) (ThreatEntry, bool) {
	key = normalizeSurfaceKey(key)
	for _, r := range t.threatRows(0) {
		if r.Key == key {
			return r.ThreatEntry, true
		}
	}
	return ThreatEntry{}, false
}

func (t *ToolSet) validateSurfaceEntryRefs(e SurfaceEntry) error {
	modelKeys := map[string]bool{}
	for _, r := range t.threatModelRows(0) {
		modelKeys[r.Key] = true
	}
	for _, key := range e.Elements {
		if !modelKeys[key] {
			return fmt.Errorf("surface element %q does not exist in threat_model; create it with record_threat_model first", key)
		}
	}
	threatKeys := map[string]bool{}
	for _, r := range t.threatRows(0) {
		threatKeys[r.Key] = true
	}
	for _, key := range e.Threats {
		if !threatKeys[key] {
			return fmt.Errorf("surface threat %q does not exist; create it with upsert_threat first", key)
		}
	}
	if err := t.validateFindingLinks(e.Findings); err != nil {
		return err
	}
	return nil
}

func (t *ToolSet) validateFindingLinks(ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	if t == nil || t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
		return fmt.Errorf("finding links need a task-bound database context")
	}
	for _, id := range ids {
		f, err := t.ts.DB().GetFinding(id)
		if err != nil || f == nil {
			return fmt.Errorf("finding %d not found", id)
		}
		if f.TaskID == nil || *f.TaskID != t.taskID {
			return fmt.Errorf("finding %d does not belong to this task", id)
		}
	}
	return nil
}

func (t *ToolSet) validateThreatRefs(e ThreatEntry) error {
	modelRows := t.threatModelRows(0)
	if e.TargetKind == "element" || e.TargetKind == "flow" {
		found := false
		for _, r := range modelRows {
			if r.Key != e.Target {
				continue
			}
			if e.TargetKind == "flow" && r.Section != "flow" {
				return fmt.Errorf("target %q is not a flow row in threat_model", e.Target)
			}
			found = true
			break
		}
		if !found {
			return fmt.Errorf("threat target %q does not exist in threat_model", e.Target)
		}
	}
	for _, key := range e.SurfaceRefs {
		if _, ok := t.surfaceByKey(key); !ok {
			return fmt.Errorf("surface_ref %q does not exist; create it with upsert_surface_entry first", key)
		}
	}
	return t.validateFindingLinks(e.Findings)
}

func (t *ToolSet) upsertSurfaceEntryTool() actool.CoreTool {
	return t.writeExpTool("upsert_surface_entry",
		"Create or update an attack-surface entry and link it to threat-model rows, threats and findings. "+
			"HTTP entries carry method+path (or url) and params with locations; code entries carry file/symbol. "+
			"auth defaults to unknown unless you observed it. coverage_status starts untested; in_progress/tested REQUIRE a coverage_note saying what you tried. "+
			"Links: elements = threat_model keys, threats = upsert_threat keys, findings = this task's finding ids. Omitted fields keep their current value.",
		obj(map[string]any{
			"key":             str("stable id, e.g. \"http:POST:/api/login\" or \"code:src/auth.ts:login\""),
			"kind":            map[string]any{"type": "string", "enum": []string{"http", "code", "other"}},
			"method":          str("HTTP method for kind=http"),
			"path":            str("HTTP path for kind=http"),
			"url":             str("full URL or URL template"),
			"file":            str("source file for kind=code"),
			"symbol":          str("function/class/symbol for kind=code"),
			"params":          map[string]any{"type": "array", "items": obj(map[string]any{"name": str("parameter name"), "location": map[string]any{"type": "string", "enum": []string{"query", "body", "path", "header", "cookie", "form", "json_path", "other"}}, "notes": str("optional")}, "name")},
			"auth":            map[string]any{"type": "string", "enum": []string{"required", "optional", "unknown"}},
			"tags":            map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"notes":           str("verified facts about this entry (not guesses)"),
			"elements":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "threat_model keys that expose this entry"},
			"threats":         map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "threat keys linked to this entry"},
			"findings":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "finding ids linked to this entry"},
			"coverage_status": map[string]any{"type": "string", "enum": []string{"untested", "in_progress", "tested"}},
			"coverage_note":   str("required for in_progress/tested: what you did/tried"),
			"source":          str("optional provenance (import|manual|session)"),
		}, "key"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("upsert_surface_entry needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("surface_ledger", t.taskID)
			defer unlock()
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf("upsert_surface_entry: invalid JSON: " + err.Error()), nil
			}
			key := ""
			if b, ok := raw["key"]; ok {
				_ = json.Unmarshal(b, &key)
			}
			key = normalizeSurfaceKey(key)
			if key == "" {
				return actool.Errorf("key is required"), nil
			}
			e, exists := t.surfaceByKey(key)
			if !exists {
				e = SurfaceEntry{Key: key, Auth: "unknown", CoverageStatus: "untested"}
			}
			apply := func(name string, dst any) error {
				b, ok := raw[name]
				if !ok || len(b) == 0 || string(b) == "null" {
					return nil
				}
				if err := json.Unmarshal(b, dst); err != nil {
					return fmt.Errorf("%s: %v", name, err)
				}
				return nil
			}
			for name, dst := range map[string]any{
				"kind": &e.Kind, "method": &e.Method, "path": &e.Path, "url": &e.URL,
				"file": &e.File, "symbol": &e.Symbol, "params": &e.Params, "auth": &e.Auth,
				"tags": &e.Tags, "notes": &e.Notes, "elements": &e.Elements, "threats": &e.Threats,
				"findings": &e.Findings, "coverage_status": &e.CoverageStatus, "coverage_note": &e.CoverageNote,
				"source": &e.Source,
			} {
				if err := apply(name, dst); err != nil {
					return actool.Errorf("upsert_surface_entry: " + err.Error()), nil
				}
			}
			if b, ok := raw["coverage_status"]; ok && len(b) > 0 && strings.TrimSpace(string(b)) != "null" {
				var rawStatus string
				if err := json.Unmarshal(b, &rawStatus); err != nil {
					return actool.Errorf("upsert_surface_entry: coverage_status: " + err.Error()), nil
				}
				status, valid := parseCoverageStatus(rawStatus)
				if !valid {
					return actool.Errorf("coverage_status must be untested, in_progress or tested"), nil
				}
				e.CoverageStatus = status
				if (status == "in_progress" || status == "tested") && !rawFieldNonEmpty(raw, "coverage_note") {
					return actool.Errorf(fmt.Sprintf("coverage_status %q requires a non-empty coverage_note saying what was tried", status)), nil
				}
			}
			e.Session = t.worker
			if e.Source == "" {
				e.Source = "session"
			}
			e = normalizeSurfaceEntry(e)
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.validateSurfaceEntryRefs(e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			payload := map[string]any{
				"subtype": FactSubtypeSurfaceEntry, "key": e.Key, "kind": e.Kind,
				"method": e.Method, "path": e.Path, "url": e.URL, "file": e.File, "symbol": e.Symbol,
				"params": e.Params, "auth": e.Auth, "tags": e.Tags, "notes": e.Notes,
				"elements": e.Elements, "threats": e.Threats, "findings": e.Findings,
				"coverage_status": e.CoverageStatus, "coverage_note": e.CoverageNote,
				"source": e.Source, "session": e.Session, "updated_at": e.UpdatedAt,
				"summary": e.Compact(), "confidence": "observed",
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"node_id": id, "entry": e, "created": !exists, "counts": t.surfaceCounts()})
		})
}

func (t *ToolSet) listSurfaceTool() actool.CoreTool {
	return t.readExpTool("list_surface",
		"List the task's attack-surface entries with auth, params, links (threat_model elements, threats, findings) and coverage status/note. Filter by coverage_status, key prefix or linked finding. Call before upsert_surface_entry to extend instead of duplicating.",
		obj(map[string]any{
			"coverage_status": map[string]any{"type": "string", "enum": []string{"untested", "in_progress", "tested"}},
			"prefix":          str("optional key prefix filter"),
			"finding_id":      idp("optional: only entries linked to this finding"),
			"limit":           intp("maximum entries (default 30, max 100)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status    string          `json:"coverage_status"`
				Prefix    string          `json:"prefix"`
				FindingID json.RawMessage `json:"finding_id"`
				Limit     int             `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("list_surface: invalid JSON: " + err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("list_surface needs a task-bound exploration store and task id"), nil
			}
			findingID := int64(0)
			if len(a.FindingID) > 0 && strings.TrimSpace(string(a.FindingID)) != "null" {
				findingID = pid(a.FindingID)
				if findingID <= 0 {
					return actool.Errorf("finding_id must be a positive integer or numeric string"), nil
				}
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 30
			}
			if limit > 100 {
				limit = 100
			}
			want := ""
			if strings.TrimSpace(a.Status) != "" {
				want = normalizeCoverageStatus(a.Status)
				if want != "untested" && want != "in_progress" && want != "tested" {
					return actool.Errorf("coverage_status must be untested, in_progress or tested"), nil
				}
			}
			prefix := normalizeSurfaceKey(a.Prefix)
			out := make([]surfaceRow, 0, limit)
			total := 0
			for _, r := range t.surfaceRows(0) {
				if want != "" && r.CoverageStatus != want {
					continue
				}
				if prefix != "" && !strings.HasPrefix(r.Key, prefix) {
					continue
				}
				if findingID > 0 {
					linked := false
					for _, id := range r.Findings {
						if id == findingID {
							linked = true
							break
						}
					}
					if !linked {
						continue
					}
				}
				total++
				if len(out) < limit {
					out = append(out, r)
				}
			}
			return jsonResult(map[string]any{"entries": out, "total": total, "counts": t.surfaceCounts(), "threat_counts": t.threatCounts()})
		})
}

func (t *ToolSet) getSurfaceEntryTool() actool.CoreTool {
	return t.readExpTool("get_surface_entry",
		"Read one attack-surface entry by key, including linked threat details, finding summaries, params, auth, notes and coverage note.",
		obj(map[string]any{"key": str("surface entry key")}, "key"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Key string `json:"key"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("get_surface_entry needs a task-bound exploration store and task id"), nil
			}
			e, ok := t.surfaceByKey(a.Key)
			if !ok {
				return actool.Errorf(fmt.Sprintf("surface entry %q not found", a.Key)), nil
			}
			out := map[string]any{"entry": e}
			threats := make([]ThreatEntry, 0, len(e.Threats))
			for _, key := range e.Threats {
				if th, ok := t.threatByKey(key); ok {
					threats = append(threats, th)
				}
			}
			out["linked_threats"] = threats
			if len(e.Findings) > 0 && t.ts.DB() != nil {
				findings := make([]map[string]any, 0, len(e.Findings))
				for _, id := range e.Findings {
					if f, err := t.ts.DB().GetFinding(id); err == nil && f != nil {
						findings = append(findings, map[string]any{"id": f.ID, "name": f.Name, "vulnclass": f.VulnClass, "severity": f.Severity, "status": f.Status})
					}
				}
				out["linked_findings"] = findings
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) setCoverageTool() actool.CoreTool {
	return t.writeExpTool("set_coverage",
		"Set one surface entry's coverage status (untested|in_progress|tested) with a REQUIRED note saying what you did or tried (for in_progress/tested). Coverage notes tell other agents what is already done; never mark a class tested without the note.",
		obj(map[string]any{
			"key":    str("surface entry key"),
			"status": map[string]any{"type": "string", "enum": []string{"untested", "in_progress", "tested"}},
			"note":   str("what you did or tried; required for in_progress and tested"),
		}, "key", "status"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Key    string `json:"key"`
				Status string `json:"status"`
				Note   string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("set_coverage: invalid JSON: " + err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("set_coverage needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("surface_ledger", t.taskID)
			defer unlock()
			status, valid := parseCoverageStatus(a.Status)
			if !valid {
				return actool.Errorf("status must be untested, in_progress or tested"), nil
			}
			note := strings.TrimSpace(a.Note)
			if (status == "in_progress" || status == "tested") && note == "" {
				return actool.Errorf(fmt.Sprintf("coverage_status %q requires a non-empty coverage_note (note) saying what you did or tried", status)), nil
			}
			e, ok := t.surfaceByKey(a.Key)
			if !ok {
				return actool.Errorf(fmt.Sprintf("surface entry %q not found; create it with upsert_surface_entry first", a.Key)), nil
			}
			e.CoverageStatus = status
			e.CoverageNote = note
			e = normalizeSurfaceEntry(e)
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			payload := map[string]any{
				"subtype": FactSubtypeSurfaceEntry, "key": e.Key, "kind": e.Kind,
				"method": e.Method, "path": e.Path, "url": e.URL, "file": e.File, "symbol": e.Symbol,
				"params": e.Params, "auth": e.Auth, "tags": e.Tags, "notes": e.Notes,
				"elements": e.Elements, "threats": e.Threats, "findings": e.Findings,
				"coverage_status": e.CoverageStatus, "coverage_note": e.CoverageNote,
				"source": e.Source, "session": t.worker, "updated_at": e.UpdatedAt,
				"summary": e.Compact(), "confidence": "observed",
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"node_id": id, "entry": e, "counts": t.surfaceCounts()})
		})
}

func (t *ToolSet) linkSurfaceEntryTool() actool.CoreTool {
	return t.writeExpTool("link_surface_entry",
		"Link an existing surface entry to threat-model elements, threats and/or this task's findings (adds links; does not replace existing ones). Use upsert_surface_entry to set coverage or edit the entry itself.",
		obj(map[string]any{
			"key":      str("surface entry key"),
			"elements": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"threats":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"findings": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
		}, "key"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Key      string   `json:"key"`
				Elements []string `json:"elements"`
				Threats  []string `json:"threats"`
				Findings []int64  `json:"findings"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("link_surface_entry: invalid JSON: " + err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("link_surface_entry needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("surface_ledger", t.taskID)
			defer unlock()
			e, ok := t.surfaceByKey(a.Key)
			if !ok {
				return actool.Errorf(fmt.Sprintf("surface entry %q not found; create it with upsert_surface_entry first", a.Key)), nil
			}
			e.Elements = append(e.Elements, a.Elements...)
			e.Threats = append(e.Threats, a.Threats...)
			e.Findings = append(e.Findings, a.Findings...)
			e = normalizeSurfaceEntry(e)
			if err := t.validateSurfaceEntryRefs(e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			payload := map[string]any{
				"subtype": FactSubtypeSurfaceEntry, "key": e.Key, "kind": e.Kind,
				"method": e.Method, "path": e.Path, "url": e.URL, "file": e.File, "symbol": e.Symbol,
				"params": e.Params, "auth": e.Auth, "tags": e.Tags, "notes": e.Notes,
				"elements": e.Elements, "threats": e.Threats, "findings": e.Findings,
				"coverage_status": e.CoverageStatus, "coverage_note": e.CoverageNote,
				"source": e.Source, "session": t.worker, "updated_at": e.UpdatedAt,
				"summary": e.Compact(), "confidence": "observed",
			}
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"node_id": id, "entry": e})
		})
}

func (t *ToolSet) upsertThreatTool() actool.CoreTool {
	return t.writeExpTool("upsert_threat",
		"Create or update a lightweight STRIDE threat linked to a threat_model element/flow, surface entries and findings. "+
			"status starts identified; use needs_test for threats that should be tested, tested after someone tried, mitigated only with evidence a control works. "+
			"surface_refs and findings must exist. Omitted fields keep their current value.",
		obj(map[string]any{
			"key":          str("stable id, e.g. \"threat:session-fixation\""),
			"title":        str("short attack scenario"),
			"stride":       map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"spoofing", "tampering", "repudiation", "information_disclosure", "denial_of_service", "elevation_of_privilege"}}},
			"target_kind":  map[string]any{"type": "string", "enum": []string{"element", "flow", "model"}},
			"target":       str("threat_model key (required unless target_kind=model)"),
			"likelihood":   map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
			"impact":       map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}},
			"status":       map[string]any{"type": "string", "enum": []string{"identified", "needs_test", "tested", "mitigated"}},
			"mitigations":  map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"details":      str("preconditions, attack steps, what to test (Markdown)"),
			"surface_refs": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "surface entry keys"},
			"findings":     map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"status_note":  str("what you did/found when changing status"),
		}, "key"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("upsert_threat needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("surface_ledger", t.taskID)
			defer unlock()
			var raw map[string]json.RawMessage
			if err := json.Unmarshal(in, &raw); err != nil {
				return actool.Errorf("upsert_threat: invalid JSON: " + err.Error()), nil
			}
			key := ""
			if b, ok := raw["key"]; ok {
				_ = json.Unmarshal(b, &key)
			}
			key = normalizeSurfaceKey(key)
			if key == "" {
				return actool.Errorf("key is required"), nil
			}
			e, exists := t.threatByKey(key)
			if !exists {
				e = ThreatEntry{Key: key, TargetKind: "model", Status: "identified"}
			}
			oldStatus := e.Status
			apply := func(name string, dst any) error {
				b, ok := raw[name]
				if !ok || len(b) == 0 || string(b) == "null" {
					return nil
				}
				if err := json.Unmarshal(b, dst); err != nil {
					return fmt.Errorf("%s: %v", name, err)
				}
				return nil
			}
			for name, dst := range map[string]any{
				"title": &e.Title, "stride": &e.Stride, "target_kind": &e.TargetKind, "target": &e.Target,
				"likelihood": &e.Likelihood, "impact": &e.Impact, "status": &e.Status, "mitigations": &e.Mitigations,
				"details": &e.Details, "surface_refs": &e.SurfaceRefs, "findings": &e.Findings, "status_note": &e.StatusNote,
			} {
				if err := apply(name, dst); err != nil {
					return actool.Errorf("upsert_threat: " + err.Error()), nil
				}
			}
			if b, ok := raw["status"]; ok && len(b) > 0 && strings.TrimSpace(string(b)) != "null" {
				var rawStatus string
				if err := json.Unmarshal(b, &rawStatus); err != nil {
					return actool.Errorf("upsert_threat: status: " + err.Error()), nil
				}
				status, valid := parseThreatStatus(rawStatus)
				if !valid {
					return actool.Errorf("status must be identified, needs_test, tested or mitigated"), nil
				}
				e.Status = status
			}
			e = normalizeThreatEntry(e)
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err := t.validateThreatRefs(e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			statusChanged := exists && e.Status != oldStatus
			if (statusChanged || (!exists && e.Status != "identified")) && !rawFieldNonEmpty(raw, "status_note") {
				return actool.Errorf("changing threat status requires a non-empty status_note saying what you did or found; use set_threat_status or pass status_note"), nil
			}
			now := time.Now().UTC().Format(time.RFC3339)
			if !exists || statusChanged {
				e.History = append(e.History, map[string]any{"status": e.Status, "note": e.StatusNote, "at": now, "actor": t.worker})
				if len(e.History) > 20 {
					e.History = e.History[len(e.History)-20:]
				}
			}
			e.UpdatedAt = now
			payload := threatPayload(e, t.worker)
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"node_id": id, "threat": e, "created": !exists, "counts": t.threatCounts()})
		})
}

func threatPayload(e ThreatEntry, worker string) map[string]any {
	payload := map[string]any{
		"subtype": FactSubtypeThreat, "key": e.Key, "title": e.Title, "stride": e.Stride,
		"target_kind": e.TargetKind, "target": e.Target, "likelihood": e.Likelihood, "impact": e.Impact,
		"status": e.Status, "mitigations": e.Mitigations, "details": e.Details,
		"surface_refs": e.SurfaceRefs, "findings": e.Findings, "status_note": e.StatusNote,
		"history": e.History, "updated_at": e.UpdatedAt, "summary": e.Compact(), "confidence": "inferred",
	}
	return payload
}

func (t *ToolSet) listThreatsTool() actool.CoreTool {
	return t.readExpTool("list_threats",
		"List the task's lightweight STRIDE threats with target, likelihood/impact, status, linked surface entries/findings and status history. Filter by status, target or surface key.",
		obj(map[string]any{
			"status":  map[string]any{"type": "string", "enum": []string{"identified", "needs_test", "tested", "mitigated"}},
			"target":  str("optional threat_model target key"),
			"surface": str("optional surface entry key"),
			"limit":   intp("maximum entries (default 30, max 100)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Status  string `json:"status"`
				Target  string `json:"target"`
				Surface string `json:"surface"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("list_threats needs a task-bound exploration store and task id"), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 30
			}
			if limit > 100 {
				limit = 100
			}
			wantStatus := ""
			if strings.TrimSpace(a.Status) != "" {
				wantStatus = normalizeThreatStatus(a.Status)
				if wantStatus != "identified" && wantStatus != "needs_test" && wantStatus != "tested" && wantStatus != "mitigated" {
					return actool.Errorf("status must be identified, needs_test, tested or mitigated"), nil
				}
			}
			wantTarget := strings.ToLower(strings.TrimSpace(a.Target))
			wantSurface := normalizeSurfaceKey(a.Surface)
			out := make([]threatRow, 0, limit)
			total := 0
			for _, r := range t.threatRows(0) {
				if wantStatus != "" && r.Status != wantStatus {
					continue
				}
				if wantTarget != "" && r.Target != wantTarget {
					continue
				}
				if wantSurface != "" {
					linked := false
					for _, s := range r.SurfaceRefs {
						if s == wantSurface {
							linked = true
							break
						}
					}
					if !linked {
						continue
					}
				}
				total++
				if len(out) < limit {
					out = append(out, r)
				}
			}
			return jsonResult(map[string]any{"threats": out, "total": total, "counts": t.threatCounts(), "surface_counts": t.surfaceCounts()})
		})
}

func (t *ToolSet) setThreatStatusTool() actool.CoreTool {
	return t.writeExpTool("set_threat_status",
		"Change a threat's status (identified|needs_test|tested|mitigated) with a required note saying what you did or found. mitigated requires evidence that a control works. Records status history.",
		obj(map[string]any{
			"key":    str("threat key"),
			"status": map[string]any{"type": "string", "enum": []string{"identified", "needs_test", "tested", "mitigated"}},
			"note":   str("what you did or found (required)"),
		}, "key", "status", "note"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Key    string `json:"key"`
				Status string `json:"status"`
				Note   string `json:"note"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("set_threat_status: invalid JSON: " + err.Error()), nil
			}
			if t.ts == nil || t.ts.DB() == nil || t.taskID <= 0 {
				return actool.Errorf("set_threat_status needs a task-bound exploration store and task id"), nil
			}
			unlock := lockTaskMutation("surface_ledger", t.taskID)
			defer unlock()
			if strings.TrimSpace(a.Note) == "" {
				return actool.Errorf("note is required: say what you did or found"), nil
			}
			status, valid := parseThreatStatus(a.Status)
			if !valid {
				return actool.Errorf("status must be identified, needs_test, tested or mitigated"), nil
			}
			e, ok := t.threatByKey(a.Key)
			if !ok {
				return actool.Errorf(fmt.Sprintf("threat %q not found; create it with upsert_threat first", a.Key)), nil
			}
			e.Status = status
			e.StatusNote = strings.TrimSpace(a.Note)
			e = normalizeThreatEntry(e)
			if err := e.Validate(); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			now := time.Now().UTC().Format(time.RFC3339)
			e.History = append(e.History, map[string]any{"status": e.Status, "note": e.StatusNote, "at": now, "actor": t.worker})
			if len(e.History) > 20 {
				e.History = e.History[len(e.History)-20:]
			}
			e.UpdatedAt = now
			payload := threatPayload(e, t.worker)
			id, err := t.ts.AddNode(db.KindFact, payload, 7, "confirmed", t.worker, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"node_id": id, "threat": e, "counts": t.threatCounts()})
		})
}
