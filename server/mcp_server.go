package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"obsidra/db"
	"obsidra/mcpserver"
)

// Inbound MCP endpoint (POST /mcp) and its token management API. The endpoint
// authenticates with its own bearer tokens, never the admin JWT, so it is exempt
// from requireAuth and must do its own check.

const (
	mcpTokenPrefix          = "obs_mcp_"
	mcpTokenScopeRead       = "read"
	mcpTokenScopeTaskCtrl   = "task_control"
	mcpTokenScopeTaskCreate = "task_create"
	// mcpTokenScopeEvidenceRead gates screenshot_evidence on the MCP endpoint
	// (IN-7): rendering a finding/traffic pair can carry credential material,
	// so it is a separately mintable scope and is NOT implied by read. The
	// token persists scopes as strings, so this value must match
	// mcpserver.ScopeEvidenceRead.
	mcpTokenScopeEvidenceRead = "evidence_read"
)

// mcpSupportedScopes is the closed set a token may carry.
var mcpSupportedScopes = map[string]bool{
	mcpTokenScopeRead:         true,
	mcpTokenScopeTaskCtrl:     true,
	mcpTokenScopeTaskCreate:   true,
	mcpTokenScopeEvidenceRead: true,
}

func hashMCPToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func newMCPToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return mcpTokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// serveMCP is the MCP transport endpoint.
func (s *Server) serveMCP(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	auth := func(req *http.Request) (map[mcpserver.Scope]bool, error) {
		tok, err := s.authenticateMCPToken(pg, req)
		if err != nil {
			return nil, err
		}
		scopes := make(map[mcpserver.Scope]bool, len(tok.Scopes))
		for _, sc := range tok.Scopes {
			scopes[mcpserver.Scope(sc)] = true
		}
		return scopes, nil
	}
	mcpserver.New(&mcpBackend{s: s}, auth, "obsidra", BuildVersion).ServeHTTP(w, r)
}

// authenticateMCPToken validates the bearer token on an MCP request.
func (s *Server) authenticateMCPToken(pg *db.DB, r *http.Request) (*db.MCPToken, error) {
	header := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(header, "Bearer ") {
		return nil, errors.New("missing bearer token")
	}
	token := strings.TrimSpace(strings.TrimPrefix(header, "Bearer "))
	if !strings.HasPrefix(token, mcpTokenPrefix) {
		return nil, errors.New("not an MCP token")
	}
	tok, err := pg.LookupMCPToken(hashMCPToken(token))
	if err != nil {
		return nil, err
	}
	if tok == nil {
		return nil, errors.New("unknown or revoked token")
	}
	// Best effort: bookkeeping must not fail an authenticated request.
	_ = pg.TouchMCPToken(tok.ID)
	return tok, nil
}

// POST /api/mcp-server/tokens creates a token and returns its plaintext once.
func (s *Server) mcpCreateToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var in struct {
		Name   string   `json:"name"`
		Scopes []string `json:"scopes"`
	}
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, "invalid JSON body")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" {
		writeErr(w, 400, "name is required")
		return
	}
	scopes := in.Scopes
	if len(scopes) == 0 {
		scopes = []string{mcpTokenScopeRead}
	}
	for _, sc := range scopes {
		if !mcpSupportedScopes[sc] {
			writeErr(w, 400, "unknown scope: "+sc+" (supported: read, task_control, task_create, evidence_read)")
			return
		}
	}
	token, err := newMCPToken()
	if err != nil {
		writeErr(w, 500, "cannot generate a token")
		return
	}
	tok, err := pg.CreateMCPToken(in.Name, hashMCPToken(token), scopes)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": tok.ID, "name": tok.Name, "scopes": tok.Scopes, "created_at": tok.CreatedAt,
		"token": token,
	})
}

// GET /api/mcp-server/tokens lists tokens without their hashes.
func (s *Server) mcpListTokens(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	tokens, err := pg.ListMCPTokens()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tokens == nil {
		tokens = []*db.MCPToken{}
	}
	writeJSON(w, 200, map[string]any{"tokens": tokens})
}

// DELETE /api/mcp-server/tokens/{id} revokes a token.
func (s *Server) mcpRevokeToken(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "invalid token id")
		return
	}
	revoked, err := pg.RevokeMCPToken(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !revoked {
		writeErr(w, 404, "token not found or already revoked")
		return
	}
	writeJSON(w, 200, map[string]any{"revoked": true, "id": id})
}

// mcpBackend implements mcpserver.Backend against the PostgreSQL store. It is
// read only by construction: no tool in the current tool set mutates state.
//
// IN-7: the caller's scopes arrive on ctx (mcpserver.ScopesFrom). The tool
// layer already gates screenshot_evidence on the evidence_read scope and
// defaults Redact=true; RenderEvidenceScreenshot (evidence_screenshot.go)
// can additionally require mcpserver.ScopeEvidenceRead from ctx as
// defence-in-depth — that file is outside this pass's ownership.
type mcpBackend struct{ s *Server }

func (b *mcpBackend) ListTasks(context.Context) ([]mcpserver.TaskSummary, error) {
	tasks, err := b.s.m.pg.ListTasks()
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.TaskSummary, 0, len(tasks))
	for _, t := range tasks {
		out = append(out, mcpserver.TaskSummary{
			ID: strconv.FormatInt(t.ID, 10), Name: t.Name, Description: t.Description,
			Status: t.Status, CreatedAt: t.CreatedAt,
		})
	}
	return out, nil
}

func (b *mcpBackend) GetTask(_ context.Context, id string) (mcpserver.TaskDetail, error) {
	n, err := strconv.ParseInt(strings.TrimSpace(id), 10, 64)
	if err != nil || n <= 0 {
		return mcpserver.TaskDetail{}, errors.New("invalid task id")
	}
	t, err := b.s.m.pg.GetTask(n)
	if err != nil {
		return mcpserver.TaskDetail{}, err
	}
	if t == nil {
		return mcpserver.TaskDetail{}, errors.New("task not found")
	}
	_, total, err := b.s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: strconv.FormatInt(n, 10)}, 1, 1)
	if err != nil {
		return mcpserver.TaskDetail{}, err
	}
	return mcpserver.TaskDetail{
		TaskSummary: mcpserver.TaskSummary{
			ID: strconv.FormatInt(t.ID, 10), Name: t.Name, Description: t.Description,
			Status: t.Status, CreatedAt: t.CreatedAt,
		},
		// t is a freshly loaded db.Task row (not the live server.Task), so the
		// direct field read is race-free here; SV-5's snapshot accessor only
		// applies to the in-memory lifecycle type.
		Goal: t.Goal, CategoryName: t.CategoryName, CompletedAt: t.CompletedAt,
		FindingsCount: total,
	}, nil
}

func (b *mcpBackend) ListTaskFindings(_ context.Context, taskID string, limit int) ([]mcpserver.FindingSummary, error) {
	if _, err := strconv.ParseInt(strings.TrimSpace(taskID), 10, 64); err != nil {
		return nil, errors.New("invalid task id")
	}
	findings, _, err := b.s.m.pg.ListFindingsPage(db.FindingFilter{TaskID: taskID, Sort: "time"}, 1, limit)
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.FindingSummary, 0, len(findings))
	for _, f := range findings {
		summary := f.Name
		if summary == "" {
			summary = f.VulnClass
		}
		out = append(out, mcpserver.FindingSummary{
			ID: f.ID, Summary: summary, Severity: f.Severity, State: f.Status, CreatedAt: f.CreatedAt,
		})
	}
	return out, nil
}

func (b *mcpBackend) ListCompanies(context.Context) ([]mcpserver.CompanySummary, error) {
	companies, err := b.s.m.pg.Companies().ListCompanies()
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.CompanySummary, 0, len(companies))
	for _, c := range companies {
		out = append(out, mcpserver.CompanySummary{ID: c.ID, Name: c.Name})
	}
	return out, nil
}

func (b *mcpBackend) ListTaskCategories(context.Context) ([]mcpserver.CategorySummary, error) {
	categories, err := b.s.m.pg.ListTaskCategories()
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.CategorySummary, 0, len(categories))
	for _, c := range categories {
		out = append(out, mcpserver.CategorySummary{ID: c.ID, Name: c.Name})
	}
	return out, nil
}

// controlTask pauses or resumes a task that is live in this process. A task row
// that exists only in the database cannot be controlled here, and saying so is
// better than silently writing a paused flag nobody is running.
func (b *mcpBackend) controlTask(id, action string) (mcpserver.TaskControl, error) {
	t, ok := b.s.m.Task(strings.TrimSpace(id))
	if !ok || t == nil {
		return mcpserver.TaskControl{}, errors.New("task is not running in this process; only a live task can be paused or resumed")
	}
	res, err := b.s.applyTaskControl(t, action)
	if err != nil {
		return mcpserver.TaskControl{}, err
	}
	return mcpserver.TaskControl{ID: res.ID, Paused: res.Paused, Status: res.Status}, nil
}

func (b *mcpBackend) PauseTask(_ context.Context, id string) (mcpserver.TaskControl, error) {
	return b.controlTask(id, "pause")
}

func (b *mcpBackend) ResumeTask(_ context.Context, id string) (mcpserver.TaskControl, error) {
	return b.controlTask(id, "resume")
}

func (b *mcpBackend) AddTaskHint(_ context.Context, id, text string) (mcpserver.HintResult, error) {
	if strings.TrimSpace(text) == "" {
		return mcpserver.HintResult{}, errors.New("hint text is required")
	}
	t, ok := b.s.m.Task(strings.TrimSpace(id))
	if !ok || t == nil {
		return mcpserver.HintResult{}, errors.New("task is not running in this process; hints are read by a live planner")
	}
	t.NotifyHint([]string{text})
	return mcpserver.HintResult{ID: t.ID, Added: true}, nil
}

// SpawnTask creates and starts a task on behalf of an external agent. The same
// creation and launch path as the HTTP and in-agent spawn tools is used, so an
// MCP-spawned task behaves like any other; only the option surface is narrower.
func (b *mcpBackend) SpawnTask(_ context.Context, req mcpserver.SpawnRequest) (mcpserver.SpawnResult, error) {
	description := strings.TrimSpace(req.Description)
	goal := strings.TrimSpace(req.Goal)
	if description == "" || goal == "" {
		return mcpserver.SpawnResult{}, errors.New("description and goal are required")
	}
	opts := db.TaskCreateOptions{Name: strings.TrimSpace(req.Name)}
	if req.CategoryID > 0 {
		categoryID := req.CategoryID
		opts.CategoryID = &categoryID
	}
	t, err := b.s.m.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return mcpserver.SpawnResult{}, err
	}
	b.s.launchTask(t, description+" "+goal, false)
	return mcpserver.SpawnResult{ID: t.ID, Name: t.Name, Status: t.lifecycleSnapshot().Status}, nil
}

func (b *mcpBackend) ListLLMProfiles(context.Context) ([]mcpserver.ProfileSummary, error) {
	profiles, err := b.s.m.pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	out := make([]mcpserver.ProfileSummary, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, mcpserver.ProfileSummary{
			ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model, IsDefault: p.IsDefault,
		})
	}
	return out, nil
}
