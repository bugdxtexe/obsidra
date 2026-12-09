package server

import (
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
)

// snapshotFromProgram turns a program and its scope rows into the company snapshot
// types. Every row is kept, including ineligible ones: the snapshot is a record, and
// eligibility stays on the row so the UI and task creation can filter honestly.
func snapshotFromProgram(p *db.BountyProgram, rows []db.ProgramScopeRow, companyID int64) (db.CompanyProgram, []db.CompanyProgramScopeRow) {
	snap := db.CompanyProgram{
		CompanyID:  companyID,
		ProgramID:  p.ID,
		Platform:   p.Platform,
		Handle:     p.Handle,
		Name:       p.Name,
		URL:        programPublicURL(p.Platform, p.Handle),
		Policy:     p.Policy,
		PolicyHash: hashText(p.Policy),
		ScopeTotal: len(rows),
	}
	scope := make([]db.CompanyProgramScopeRow, 0, len(rows))
	for _, row := range rows {
		scope = append(scope, db.CompanyProgramScopeRow{
			AssetType:             row.AssetType,
			Identifier:            row.Identifier,
			EligibleForBounty:     row.EligibleForBounty,
			EligibleForSubmission: row.EligibleForSubmission,
			MaxSeverity:           row.MaxSeverity,
			Instruction:           row.Instruction,
		})
	}
	snap.ScopeHash = companyScopeHash(scope)
	return snap, scope
}

// companyScopeHash is a stable digest of the snapshot scope, stored on the snapshot for
// display and future change checks; the refresh diff compares rows directly.
func companyScopeHash(scope []db.CompanyProgramScopeRow) string {
	lines := make([]string, 0, len(scope))
	for _, row := range scope {
		lines = append(lines, fmt.Sprintf("%s\x1f%s\x1f%t\x1f%t\x1f%s\x1f%s",
			row.AssetType, row.Identifier, row.EligibleForBounty, row.EligibleForSubmission,
			row.MaxSeverity, row.Instruction))
	}
	sort.Strings(lines)
	return hashText(strings.Join(lines, "\n"))
}

// snapshotProgramCompany writes the company's program snapshot after a link.
func (s *Server) snapshotProgramCompany(program *db.BountyProgram, companyID int64, scopeRows []db.ProgramScopeRow) (int, string, error) {
	snap, scope := snapshotFromProgram(program, scopeRows, companyID)
	stored, err := s.programsDB().UpsertCompanyProgramSnapshot(snap, scope)
	if err != nil {
		return 0, "", err
	}
	return stored.ScopeTotal, stored.PolicyHash, nil
}

// refreshCompanySnapshotsForProgram keeps every linked company snapshot current after a
// program's scope was read (a poll round or a single-program refresh). Snapshots are
// written at link time; without this they kept the old scope — often zero rows — and the
// New-task dialog showed "0 scope" for a program that already had assets.
func (s *Server) refreshCompanySnapshotsForProgram(programID int64) {
	pg := s.programsDB()
	if pg == nil || programID <= 0 {
		return
	}
	program, err := pg.GetBountyProgram(programID)
	if err != nil || program == nil {
		return
	}
	rows, err := pg.Query(`SELECT company_id FROM company_programs WHERE program_id=$1`, programID)
	if err != nil {
		log.Printf("[programs] linked companies for program %d: %v", programID, err)
		return
	}
	var companyIDs []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			log.Printf("[programs] linked companies for program %d: %v", programID, err)
			return
		}
		companyIDs = append(companyIDs, id)
	}
	rows.Close()
	if len(companyIDs) == 0 {
		return
	}
	scopeRows, err := pg.ListProgramScope(programID, false)
	if err != nil {
		log.Printf("[programs] scope for program %d: %v", programID, err)
		return
	}
	now := time.Now()
	for _, companyID := range companyIDs {
		snap, scope := snapshotFromProgram(program, scopeRows, companyID)
		snap.RefreshedAt = &now
		if _, err := pg.UpsertCompanyProgramSnapshot(snap, scope); err != nil {
			log.Printf("[programs] refreshing linked company snapshot %d for %s/%s: %v", companyID, program.Platform, program.Handle, err)
		}
	}
}

// refreshProgramCompanySnapshot re-reads a linked program and replaces the company's
// snapshot, reporting exactly what changed. It never touches a task or the company's
// flattened scope rules.
func (s *Server) refreshProgramCompanySnapshot(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	program, err := pg.GetBountyProgram(id)
	if err != nil {
		if err == db.ErrBountyProgramNotFound {
			writeErr(w, 404, "program not found")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	if program.CompanyID == nil {
		writeErr(w, 400, "program is not linked to a company")
		return
	}
	companyID := *program.CompanyID
	scopeRows, err := pg.ListProgramScope(id, false)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	oldKeys := map[string]db.CompanyProgramScopeRow{}
	if old, err := pg.GetCompanyProgram(companyID, id); err != nil {
		writeErr(w, 500, err.Error())
		return
	} else if old != nil {
		oldRows, err := pg.ListCompanyProgramScope(old.ID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for _, row := range oldRows {
			oldKeys[companyScopeKey(row.AssetType, row.Identifier)] = row
		}
	}

	snap, scope := snapshotFromProgram(program, scopeRows, companyID)
	now := time.Now()
	snap.RefreshedAt = &now
	added, removed, eligibilityChanged := 0, 0, 0
	newKeys := make(map[string]bool, len(scope))
	for _, row := range scope {
		key := companyScopeKey(row.AssetType, row.Identifier)
		newKeys[key] = true
		prev, existed := oldKeys[key]
		if !existed {
			added++
			continue
		}
		if prev.EligibleForSubmission != row.EligibleForSubmission {
			eligibilityChanged++
		}
	}
	for key := range oldKeys {
		if !newKeys[key] {
			removed++
		}
	}
	stored, err := pg.UpsertCompanyProgramSnapshot(snap, scope)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"refreshed":           true,
		"added":               added,
		"removed":             removed,
		"eligibility_changed": eligibilityChanged,
		"scope_total":         stored.ScopeTotal,
	})
}

func companyScopeKey(assetType, identifier string) string {
	return assetType + "\x1f" + identifier
}

// composeFillParts splits a program snapshot into the three things the task dialog can
// paste into a description: facts, the policy text, and the in-scope host list. Only
// submission-eligible rows are offered as fill lines; the policy and facts are always
// separate so the operator can tick them independently.
func composeFillParts(p *db.CompanyProgram, scope []db.CompanyProgramScopeRow, limit int) (facts, policy string, lines []string, truncated bool) {
	if limit <= 0 {
		limit = 500
	}
	bountyEligible, submissionEligible := 0, 0
	for _, row := range scope {
		if row.EligibleForBounty {
			bountyEligible++
		}
		if row.EligibleForSubmission {
			submissionEligible++
		}
	}
	facts = fmt.Sprintf("Program: %s (%s) — %s\nURL: %s\nScope: %d assets, %d bounty-eligible, %d submission-eligible",
		p.Name, p.Platform, p.Handle, p.URL, p.ScopeTotal, bountyEligible, submissionEligible)
	policy = p.Policy
	for _, row := range scope {
		if !row.EligibleForSubmission {
			continue
		}
		if len(lines) >= limit {
			truncated = true
			break
		}
		lines = append(lines, scopeFillLine(row.AssetType, row.Identifier))
	}
	return facts, policy, lines, truncated
}

// companyProgramSummary is the list shape for the New-task dialog: facts and counts,
// never the full policy body.
type companyProgramSummary struct {
	CompanyID      int64      `json:"company_id"`
	ProgramID      int64      `json:"program_id"`
	Platform       string     `json:"platform"`
	Handle         string     `json:"handle"`
	Name           string     `json:"name"`
	URL            string     `json:"url"`
	ScopeTotal     int        `json:"scope_total"`
	BountyEligible int        `json:"bounty_eligible"`
	PolicyHash     string     `json:"policy_hash"`
	LinkedAt       time.Time  `json:"linked_at"`
	RefreshedAt    *time.Time `json:"refreshed_at,omitempty"`
}

// listCompanyPrograms lists the program snapshots a company carries.
func (s *Server) listCompanyPrograms(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	cs := s.companyStore()
	if pg == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	if company, err := cs.GetCompany(id); err != nil || company == nil {
		writeErr(w, 404, "company not found")
		return
	}
	programs, err := pg.ListCompanyPrograms(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]companyProgramSummary, 0, len(programs))
	for _, p := range programs {
		bounty := 0
		if rows, err := pg.ListCompanyProgramScope(p.ID); err == nil {
			for _, row := range rows {
				if row.EligibleForBounty {
					bounty++
				}
			}
		}
		out = append(out, companyProgramSummary{
			CompanyID: p.CompanyID, ProgramID: p.ProgramID, Platform: p.Platform, Handle: p.Handle, Name: p.Name, URL: p.URL,
			ScopeTotal: p.ScopeTotal, BountyEligible: bounty, PolicyHash: p.PolicyHash,
			LinkedAt: p.LinkedAt, RefreshedAt: p.RefreshedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"programs": out})
}

// getCompanyProgramDetail returns one snapshot with its facts, policy and a capped
// scope list, for the New-task dialog.
func (s *Server) getCompanyProgramDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.programsDB()
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	companyID, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid company id")
		return
	}
	programID, err := strconv.ParseInt(r.PathValue("programId"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid program id")
		return
	}
	snap, err := pg.GetCompanyProgram(companyID, programID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if snap == nil {
		writeErr(w, 404, "no snapshot for that program under this company")
		return
	}
	rows, err := pg.ListCompanyProgramScope(snap.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	const limit = 500
	shown := rows
	truncated := false
	if len(shown) > limit {
		shown = shown[:limit]
		truncated = true
	}
	facts, policy, fillLines, fillTruncated := composeFillParts(snap, rows, limit)
	eligibleTotal := 0
	for _, row := range rows {
		if row.EligibleForSubmission {
			eligibleTotal++
		}
	}
	writeJSON(w, 200, map[string]any{
		"program":         snap,
		"facts":           facts,
		"policy":          policy,
		"scope_total":     snap.ScopeTotal,
		"scope_lines":     shown,
		"scope_truncated": truncated,
		"scope_limit":     limit,
		"fill_lines":      fillLines,
		"eligible_total":  eligibleTotal,
		"fill_truncated":  fillTruncated,
	})
}

// scopeFillLine renders one program-scope asset as a line of the task description.
// Classification is type-first for the unambiguous sets, shape-based for the
// rest — program data uses coarse types ("website", "api") for BOTH real
// hosts (e.g. "*.myfitnesspal.com", "https://api…/v1/…", which must stay
// bare) and named properties ("Blog"), so type alone mislabels real hosts
// as artifacts. A URL or wildcard IS the host, so it renders bare. Store /
// package / downloadable types are ARTIFACT identifiers even when they look
// like hosts or URLs (the Android package "ai.x.grok.bot" reads like a host,
// and a planner given it bare derived grok.bot / www.grok.bot / api.grok.bot,
// all out of scope, burning an intent on hosts the egress gate then
// (correctly) refused). Naming the type prevents that.
func scopeFillLine(assetType, identifier string) string {
	typ := strings.ToUpper(strings.TrimSpace(assetType))
	switch typ {
	case "URL", "WILDCARD", "DOMAIN", "HOST":
		return identifier
	case "ANDROID", "IOS", "APPLE_STORE_APP_ID", "GOOGLE_PLAY_APP_ID",
		"TESTFLIGHT", "DOWNLOADABLE_EXECUTABLES", "OTHER":
		return scopeArtifactLine(assetType, identifier)
	case "":
		// Unknown type: identifier shape decides (below).
	default:
		// Ambiguous types (website, api, …): shape decides.
	}
	if scopeIdentifierLooksLikeHost(identifier) {
		return identifier
	}
	return scopeArtifactLine(assetType, identifier)
}

func scopeArtifactLine(assetType, identifier string) string {
	return fmt.Sprintf("%s [%s — artifact identifier, NOT a hostname: do not derive hosts from it]", identifier, assetType)
}

// scopeIdentifierLooksLikeHost reports whether an identifier is shaped like
// a URL, a (possibly wildcard) hostname, or an IP literal. Package IDs such
// as "ai.x.grok.bot" also match the hostname shape — that ambiguity is
// exactly why store/package types never reach this fallback.
func scopeIdentifierLooksLikeHost(identifier string) bool {
	s := strings.TrimSpace(identifier)
	if s == "" || strings.ContainsAny(s, " \t\n") {
		return false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
		return true
	}
	host := strings.TrimPrefix(s, "*.")
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return false
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	tld := labels[len(labels)-1]
	return len(tld) >= 2
}
