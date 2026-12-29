package server

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"obsidra/db"
)

var smsPhoneE164Re = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)

func (s *Server) registerSMS(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/sms/settings", s.smsSettingsGet)
	mux.HandleFunc("PUT /api/sms/settings", s.smsSettingsPut)
	mux.HandleFunc("GET /api/sms/accounts", s.smsAccountsGet)
	mux.HandleFunc("POST /api/sms/accounts", s.smsAccountSave)
	mux.HandleFunc("DELETE /api/sms/accounts/{id}", s.smsAccountDelete)
	mux.HandleFunc("POST /api/sms/accounts/{id}/sync", s.smsAccountSync)
	mux.HandleFunc("GET /api/sms/accounts/{id}/messages", s.smsAccountMessages)
	mux.HandleFunc("POST /api/sms/accounts/{id}/release", s.smsAccountRelease)
}

func (s *Server) smsSettingsPayload(w http.ResponseWriter) {
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	raw, ok, err := pg.GetSetting(settingPhotonAPIKey)
	if err != nil {
		writeErr(w, 500, "could not read photon key setting: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"provider":    "photon",
		"api_key_set": ok && strings.TrimSpace(raw) != "",
		"api_version": photonAPIVersion,
		"read_only":   true,
		"note":        "Only GET listMessages is used; Obsidra cannot send SMS through this integration.",
	})
}

func (s *Server) smsSettingsGet(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	s.smsSettingsPayload(w)
}

func (s *Server) smsSettingsPut(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		APIKey *string `json:"api_key"`
	}
	if err := decode(r, &body); err != nil {
		writeDecodeError(w, err, "")
		return
	}
	if body.APIKey == nil {
		writeErr(w, 400, "api_key is required (send an empty string to clear)")
		return
	}
	key := strings.TrimSpace(*body.APIKey)
	if key != "" {
		if msg := validatePhotonAPIKey(key); msg != "" {
			writeErr(w, 400, msg)
			return
		}
	}
	if err := pg.SetSetting(settingPhotonAPIKey, key); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.smsSettingsPayload(w)
}

func (s *Server) smsAccountsGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	accounts, err := pg.ListSMSAccounts(r.Context())
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if accounts == nil {
		accounts = []*db.SMSAccount{}
	}
	writeJSON(w, 200, map[string]any{"accounts": accounts})
}

func (s *Server) smsAccountSave(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		ID         int64  `json:"id"`
		Label      string `json:"label"`
		PhoneE164  string `json:"phone_e164"`
		ProjectID  string `json:"project_id"`
		ResourceID string `json:"resource_id"`
		Enabled    *bool  `json:"enabled"`
	}
	if err := decode(r, &body); err != nil {
		writeDecodeError(w, err, "")
		return
	}
	label := strings.TrimSpace(body.Label)
	if label == "" || utf8.RuneCountInString(label) > 120 || strings.ContainsAny(label, "\r\n\x00") {
		writeErr(w, 400, "label is required (one line, max 120 characters)")
		return
	}
	if msg := validatePhotonProjectID(body.ProjectID); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	if msg := validatePhotonResourceID(body.ResourceID); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	phone := strings.TrimSpace(body.PhoneE164)
	if phone != "" && !smsPhoneE164Re.MatchString(phone) {
		writeErr(w, 400, "phone_e164 must be E.164 format, e.g. +16063660099")
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	} else {
		if body.ID > 0 {
			if existing, _ := pg.GetSMSAccount(r.Context(), body.ID); existing != nil {
				enabled = existing.Enabled
			}
		}
	}
	acct := &db.SMSAccount{
		ID: body.ID, Provider: "photon", Label: label, PhoneE164: phone,
		ProjectID: strings.TrimSpace(body.ProjectID), ResourceID: strings.TrimSpace(body.ResourceID), Enabled: enabled,
	}
	if err := pg.SaveSMSAccount(r.Context(), acct); err != nil {
		if errors.Is(err, db.ErrSMSAccountNotFound) {
			writeErr(w, 404, "sms account not found")
		} else if errors.Is(err, db.ErrSMSAccountConflict) {
			writeErr(w, 409, err.Error())
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	saved, err := pg.GetSMSAccount(r.Context(), acct.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"account": saved})
}

func (s *Server) smsAccountDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid sms account id")
		return
	}
	if err := pg.DeleteSMSAccount(r.Context(), id); err != nil {
		if errors.Is(err, db.ErrSMSAccountNotFound) {
			writeErr(w, 404, "sms account not found")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) smsAccountSync(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid sms account id")
		return
	}
	acct, err := pg.GetSMSAccount(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrSMSAccountNotFound) {
			writeErr(w, 404, "sms account not found")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if err := s.syncPhotonAccount(ctx, acct); err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	fresh, err := pg.GetSMSAccount(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	msgs, err := pg.ListSMSMessages(r.Context(), id, db.SMSMessageFilter{}, 20)
	if err != nil {
		writeErr(w, 500, "reading cached SMS messages: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"account": fresh, "messages": msgs, "read_only": true})
}

func (s *Server) smsAccountMessages(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid sms account id")
		return
	}
	acct, err := pg.GetSMSAccount(r.Context(), id)
	if err != nil {
		if errors.Is(err, db.ErrSMSAccountNotFound) {
			writeErr(w, 404, "sms account not found")
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 20
	}
	if limit > 50 {
		limit = 50
	}
	filter := db.SMSMessageFilter{
		SenderContains: strings.TrimSpace(r.URL.Query().Get("sender_contains")),
		BodyContains:   strings.TrimSpace(r.URL.Query().Get("body_contains")),
	}
	msgs, err := pg.ListSMSMessages(r.Context(), id, filter, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if msgs == nil {
		msgs = []db.SMSMessage{}
	}
	writeJSON(w, 200, map[string]any{"account": acct, "messages": msgs})
}

func (s *Server) smsAccountRelease(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "invalid sms account id")
		return
	}
	n, err := pg.ReleaseSMSBindingOnAccount(r.Context(), id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"released": n})
}
