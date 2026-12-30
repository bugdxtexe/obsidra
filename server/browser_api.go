package server

import (
	"context"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"

	"obsidra/browserapi"
	"obsidra/db"
)

func (s *Server) browserAPIService() (*browserapi.Service, error) {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil, errors.New("browser api storage is unavailable")
	}
	s.browserAPIMu.Lock()
	defer s.browserAPIMu.Unlock()
	if s.browserAPI != nil {
		return s.browserAPI, nil
	}
	cfg, err := browserapi.ConfigFromEnv(s.m.dir)
	if err != nil {
		return nil, err
	}
	svc, err := browserapi.New(s.m.PG(), s.jwtKey, s.m.dir, cfg)
	if err != nil {
		return nil, err
	}
	s.browserAPI = svc
	return svc, nil
}

// StartBrowserAPI initializes the Browser API service, recovers stale
// sessions and starts its expiry reaper. cmd/obsidra calls this when the
// dedicated gateway listener is enabled.
func (s *Server) StartBrowserAPI(ctx context.Context) error {
	svc, err := s.browserAPIService()
	if err != nil {
		return err
	}
	svc.Start(ctx)
	return nil
}

// BrowserAPIHandler returns the dedicated CDP gateway handler.
func (s *Server) BrowserAPIHandler() (http.Handler, error) {
	svc, err := s.browserAPIService()
	if err != nil {
		return nil, err
	}
	return svc.Handler(), nil
}

// ShutdownBrowserAPI closes live sessions and removes their worker containers.
func (s *Server) ShutdownBrowserAPI(ctx context.Context) {
	s.browserAPIMu.Lock()
	svc := s.browserAPI
	s.browserAPIMu.Unlock()
	if svc != nil {
		svc.Close(ctx)
	}
}

func browserAPIWriteError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, browserapi.ErrInvalidArgument), errors.Is(err, db.ErrBrowserAPIInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrBrowserAPINotFound):
		writeErr(w, http.StatusNotFound, "browser API resource not found")
	case errors.Is(err, browserapi.ErrProfileLocked), errors.Is(err, db.ErrBrowserAPIProfileLocked):
		writeErr(w, http.StatusConflict, "profile_locked")
	case errors.Is(err, db.ErrBrowserAPIConflict):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		log.Printf("[browser-api] control-plane error: %v", err)
		writeErr(w, http.StatusInternalServerError, "browser API request failed")
	}
}

func decodeBrowserAPIBody(r *http.Request, out any) error {
	if r.Body == nil {
		return errors.New("request body is required")
	}
	return decodeLimit(r, out, 1<<20)
}

func browserAPIQueryID(r *http.Request, name string) int64 {
	raw := strings.TrimSpace(r.URL.Query().Get(name))
	if raw == "" {
		return 0
	}
	n, _ := strconv.ParseInt(raw, 10, 64)
	return n
}

func (s *Server) browserAPIStatus(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, svc.Status(r.Context()))
}

type browserAPIAccountRequest struct {
	ID                 int64             `json:"id"`
	Name               *string           `json:"name"`
	ProxyMode          *string           `json:"proxy_mode"`
	CustomProxy        *browserapi.Proxy `json:"custom_proxy"`
	RegeneratePassword bool              `json:"regenerate_password"`
}

func (s *Server) browserAPICreateAccount(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	var req struct {
		Name        string            `json:"name"`
		ProxyMode   string            `json:"proxy_mode"`
		CustomProxy *browserapi.Proxy `json:"custom_proxy"`
	}
	if err := decodeBrowserAPIBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser account request")
		return
	}
	var proxy browserapi.Proxy
	if req.CustomProxy != nil {
		proxy = *req.CustomProxy
	}
	account, err := svc.CreateAccount(r.Context(), req.Name, req.ProxyMode, proxy)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"status": "OK", "account": account})
}

func (s *Server) browserAPIListAccounts(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	accounts, err := svc.ListAccounts(r.Context())
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK", "accounts": accounts})
}

func (s *Server) browserAPIUpdateAccount(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	var req browserAPIAccountRequest
	if err := decodeBrowserAPIBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser account request")
		return
	}
	if req.ID <= 0 {
		writeErr(w, http.StatusBadRequest, "id is required")
		return
	}
	account, err := svc.UpdateAccount(r.Context(), req.ID, req.Name, req.ProxyMode, req.CustomProxy, req.RegeneratePassword)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK", "account": account})
}

func (s *Server) browserAPIDeleteAccount(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	id := browserAPIQueryID(r, "id")
	if id <= 0 && r.Body != nil {
		var req struct {
			ID int64 `json:"id"`
		}
		_ = decodeBrowserAPIBody(r, &req)
		id = req.ID
	}
	if id <= 0 {
		writeErr(w, http.StatusBadRequest, "id is required")
		return
	}
	if err := svc.DeleteAccount(r.Context(), id); err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK"})
}

type browserAPIProfileRequest struct {
	AccountID       int64             `json:"account_id"`
	ID              int64             `json:"id"`
	ProfileID       string            `json:"profile_id"`
	Name            string            `json:"name"`
	ProxyMode       string            `json:"proxy_mode"`
	CustomProxy     *browserapi.Proxy `json:"custom_proxy"`
	Country         string            `json:"country"`
	Timezone        string            `json:"timezone"`
	Geolocation     string            `json:"geolocation"`
	FingerprintSeed *int64            `json:"fingerprint_seed"`
	Platform        string            `json:"platform"`
}

func (s *Server) browserAPICreateProfile(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	var req browserAPIProfileRequest
	if err := decodeBrowserAPIBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser profile request")
		return
	}
	if req.AccountID <= 0 {
		writeErr(w, http.StatusBadRequest, "account_id is required")
		return
	}
	profile, err := svc.CreateProfile(r.Context(), req.AccountID, req.ProfileID, req.Name, req.ProxyMode,
		req.CustomProxy, req.Country, req.Timezone, req.Geolocation, req.FingerprintSeed, req.Platform)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"status": "OK", "profile": profile})
}

func (s *Server) browserAPIListProfiles(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	accountID := browserAPIQueryID(r, "account_id")
	if accountID <= 0 {
		writeErr(w, http.StatusBadRequest, "account_id is required")
		return
	}
	profiles, err := svc.ListProfiles(r.Context(), accountID)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK", "profiles": profiles})
}

func (s *Server) browserAPIUpdateProfile(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	var req struct {
		AccountID       int64             `json:"account_id"`
		ID              int64             `json:"id"`
		ProfileID       string            `json:"profile_id"`
		Name            *string           `json:"name"`
		ProxyMode       *string           `json:"proxy_mode"`
		CustomProxy     *browserapi.Proxy `json:"custom_proxy"`
		Country         *string           `json:"country"`
		Timezone        *string           `json:"timezone"`
		Geolocation     *string           `json:"geolocation"`
		Platform        *string           `json:"platform"`
		FingerprintSeed *int64            `json:"fingerprint_seed"`
	}
	if err := decodeBrowserAPIBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser profile request")
		return
	}
	if req.AccountID <= 0 {
		writeErr(w, http.StatusBadRequest, "account_id is required")
		return
	}
	rowID := req.ID
	if rowID <= 0 && strings.TrimSpace(req.ProfileID) != "" {
		p, gerr := svc.Store().GetBrowserAPIProfileByProfileID(r.Context(), req.AccountID, req.ProfileID)
		if gerr != nil {
			browserAPIWriteError(w, gerr)
			return
		}
		rowID = p.ID
	}
	if rowID <= 0 {
		writeErr(w, http.StatusBadRequest, "id or profile_id is required")
		return
	}
	profile, err := svc.UpdateProfile(r.Context(), req.AccountID, rowID, req.Name, req.ProxyMode, req.CustomProxy,
		req.Country, req.Timezone, req.Geolocation, req.Platform, req.FingerprintSeed, req.FingerprintSeed != nil)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK", "profile": profile})
}

func (s *Server) browserAPIDeleteProfile(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	accountID := browserAPIQueryID(r, "account_id")
	rowID := browserAPIQueryID(r, "id")
	profileID := strings.TrimSpace(r.URL.Query().Get("profile_id"))
	if accountID <= 0 && r.Body != nil {
		var req struct {
			AccountID int64  `json:"account_id"`
			ID        int64  `json:"id"`
			ProfileID string `json:"profile_id"`
		}
		_ = decodeBrowserAPIBody(r, &req)
		accountID, rowID, profileID = req.AccountID, req.ID, strings.TrimSpace(req.ProfileID)
	}
	if accountID <= 0 || (rowID <= 0 && profileID == "") {
		writeErr(w, http.StatusBadRequest, "account_id and id or profile_id are required")
		return
	}
	if rowID <= 0 {
		p, gerr := svc.Store().GetBrowserAPIProfileByProfileID(r.Context(), accountID, profileID)
		if gerr != nil {
			browserAPIWriteError(w, gerr)
			return
		}
		rowID = p.ID
	}
	if err := svc.DeleteProfile(r.Context(), accountID, rowID); err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK"})
}

func (s *Server) browserAPIConnection(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	var req struct {
		AccountID   int64             `json:"account_id"`
		ProfileID   string            `json:"profile_id"`
		CustomProxy *browserapi.Proxy `json:"custom_proxy"`
	}
	if err := decodeBrowserAPIBody(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid browser connection request")
		return
	}
	if req.AccountID <= 0 {
		writeErr(w, http.StatusBadRequest, "account_id is required")
		return
	}
	conn, err := svc.Connection(r.Context(), req.AccountID, req.ProfileID, req.CustomProxy)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, conn)
}

func (s *Server) browserAPIListSessions(w http.ResponseWriter, r *http.Request) {
	svc, err := s.browserAPIService()
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	sessions, err := svc.Sessions(r.Context(), limit)
	if err != nil {
		browserAPIWriteError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "OK", "sessions": sessions})
}
