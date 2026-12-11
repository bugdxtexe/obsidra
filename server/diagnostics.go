package server

import (
	"net/http"
	"os"
	"strconv"

	"obsidra/config"
	"obsidra/db"
)

// diagItem is one read-only health check. ok=true means the feature is fully
// available; level "warn" means degraded with a reason the operator can act on,
// "error" means broken. Nothing here changes state.
type diagItem struct {
	ID    string `json:"id"`
	OK    bool   `json:"ok"`
	Level string `json:"level"` // ok | warn | error
	Msg   string `json:"msg"`
}

func diagOK(id, msg string) diagItem    { return diagItem{ID: id, OK: true, Level: "ok", Msg: msg} }
func diagWarn(id, msg string) diagItem  { return diagItem{ID: id, OK: false, Level: "warn", Msg: msg} }
func diagError(id, msg string) diagItem { return diagItem{ID: id, OK: false, Level: "error", Msg: msg} }

// GET /api/diagnostics answers "which features are degraded, and why" in one
// read-only call, instead of making an operator infer it from logs.
func (s *Server) diagnostics(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	items := []diagItem{
		s.diagDatabase(pg),
		s.diagLLMProfiles(pg),
		s.diagSkills(),
		s.diagWorkspace(),
		s.diagTrafficCapture(pg),
		s.diagAuditChain(pg),
		s.diagSecretEncryption(pg),
	}
	writeJSON(w, 200, map[string]any{"items": items})
}

func (s *Server) diagDatabase(pg *db.DB) diagItem {
	if err := pg.Ping(); err != nil {
		return diagError("database", "PostgreSQL is not reachable: "+err.Error())
	}
	return diagOK("database", "PostgreSQL is reachable")
}

func (s *Server) diagLLMProfiles(pg *db.DB) diagItem {
	var withKey, withDefault int
	err := pg.QueryRow(`SELECT count(*), count(*) FILTER (WHERE is_default)
		FROM llm_profiles WHERE COALESCE(api_key,'') <> ''`).Scan(&withKey, &withDefault)
	if err != nil {
		return diagWarn("llm_profiles", "LLM profiles could not be read: "+err.Error())
	}
	switch {
	case withKey == 0:
		return diagWarn("llm_profiles", "no LLM profile has an API key; tasks cannot start")
	case withDefault == 0:
		return diagWarn("llm_profiles", "profiles with a key exist but none is the default")
	default:
		return diagOK("llm_profiles", "profiles with a key are configured and one is the default")
	}
}

func (s *Server) diagSkills() diagItem {
	if s.skillDir == "" {
		return diagWarn("skills", "no skill directory is configured")
	}
	info, err := os.Stat(s.skillDir)
	if err != nil || !info.IsDir() {
		return diagWarn("skills", "skill directory is not readable: "+s.skillDir)
	}
	return diagOK("skills", "skill directory is present")
}

func (s *Server) diagWorkspace() diagItem {
	dir := ""
	if s.m != nil {
		dir = s.m.dir
	}
	if dir == "" {
		return diagWarn("workspace", "no shared work directory is configured")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return diagWarn("workspace", "work directory is not readable: "+dir)
	}
	return diagOK("workspace", "shared work directory is present")
}

func (s *Server) diagTrafficCapture(pg *db.DB) diagItem {
	if pg.GetBool("traffic_capture", false) {
		return diagOK("traffic_capture", "traffic capture is on")
	}
	return diagWarn("traffic_capture", "traffic capture is off; tool calls are not recorded")
}

func (s *Server) diagSecretEncryption(pg *db.DB) diagItem {
	plain, err := pg.PlaintextSecretCount()
	if err != nil {
		return diagWarn("secret_encryption", "stored secrets could not be counted: "+err.Error())
	}
	if pg.HasMasterKey() && plain == 0 {
		return diagOK("secret_encryption", "stored secrets are encrypted at rest")
	}
	if pg.HasMasterKey() {
		return diagWarn("secret_encryption", strconv.Itoa(plain)+" stored secret(s) are still in plaintext despite a master key being configured (reseal pending or uncovered storage)")
	}
	if plain > 0 {
		return diagWarn("secret_encryption", strconv.Itoa(plain)+" stored secret(s) are in plaintext; set "+config.MasterKeyFileEnv+" to encrypt them at rest")
	}
	return diagWarn("secret_encryption", config.MasterKeyFileEnv+" is not set; secrets will be stored in plaintext")
}

func (s *Server) diagAuditChain(pg *db.DB) diagItem {
	res, err := pg.VerifyAuditChain()
	if err != nil {
		return diagWarn("audit_chain", "audit chain could not be verified: "+err.Error())
	}
	if !res.OK {
		return diagError("audit_chain", "audit chain is broken at link "+strconv.FormatInt(res.BrokenID, 10))
	}
	return diagOK("audit_chain", "audit chain verified")
}
