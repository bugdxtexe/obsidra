package server

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"obsidra/db"
)

const (
	settingPhotonAPIKey = "photon_api_key"
	photonAPIVersion    = "2026-07-01"
	photonMaxResponse   = 8 << 20
	smsSyncMaxPages     = 200
)

// photonAPIBase is fixed to Photon's official API origin. Tests replace it
// with a loopback fixture; no user/agent input can change it.
var photonAPIBase = "https://api.photon.codes"

var (
	photonProjectIDRe  = regexp.MustCompile(`^pho_prj_[0-7][0-9a-hjkmnp-tv-z]{25}$`)
	photonResourceIDRe = regexp.MustCompile(`^pho_res_[0-7][0-9a-hjkmnp-tv-z]{25}$`)
	photonKeyTokenRE   = regexp.MustCompile(`pho_(?:ask|sk)_[A-Za-z0-9_-]{8,}`)
)

func validatePhotonProjectID(raw string) string {
	raw = strings.TrimSpace(raw)
	if !photonProjectIDRe.MatchString(raw) {
		return "project_id must be a Photon project id (pho_prj_...)"
	}
	return ""
}

func validatePhotonResourceID(raw string) string {
	raw = strings.TrimSpace(raw)
	if !photonResourceIDRe.MatchString(raw) {
		return "resource_id must be a Photon resource id (pho_res_...)"
	}
	return ""
}

func validatePhotonAPIKey(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "api_key must not be empty when changing it"
	}
	if len(raw) < 20 || len(raw) > 512 {
		return "api_key is not a valid Photon key"
	}
	if !strings.HasPrefix(raw, "pho_ask_") && !strings.HasPrefix(raw, "pho_sk_") {
		return "api_key must be a Photon Account Service Key (pho_ask_...) or Project API key (pho_sk_...)"
	}
	return ""
}

type photonUserSnapshot struct {
	Handle  string         `json:"handle"`
	ID      string         `json:"id"`
	Details map[string]any `json:"details"`
}

type photonMessage struct {
	ID         string            `json:"id"`
	Platform   string            `json:"platform"`
	ProjectID  string            `json:"projectId"`
	Status     string            `json:"status"`
	CreatedAt  string            `json:"createdAt"`
	UpdatedAt  string            `json:"updatedAt"`
	Timestamps map[string]string `json:"timestamps"`
	Content    struct {
		Type   string `json:"type"`
		Text   string `json:"text"`
		Format string `json:"format"`
	} `json:"content"`
	SentBy      photonUserSnapshot `json:"sentBy"`
	ReceivedBy  photonUserSnapshot `json:"receivedBy"`
	AddressedTo photonUserSnapshot `json:"addressedTo"`
	Space       struct {
		ID string `json:"id"`
	} `json:"space"`
}

type photonMessagePage struct {
	Items         []photonMessage `json:"items"`
	NextPageToken string          `json:"nextPageToken"`
}

// photonListMessages is the only Photon operation this integration performs:
// GET received SMS messages for one owned resource. There is no send path.
func (s *Server) photonListMessages(ctx context.Context, apiKey, projectID, resourceID string, createdSince time.Time) (*photonMessagePage, error) {
	return s.photonListMessagesPage(ctx, apiKey, projectID, resourceID, createdSince, "")
}

func (s *Server) photonListMessagesPage(ctx context.Context, apiKey, projectID, resourceID string, createdSince time.Time, pageToken string) (*photonMessagePage, error) {
	if msg := validatePhotonProjectID(projectID); msg != "" {
		return nil, errors.New(msg)
	}
	if msg := validatePhotonResourceID(resourceID); msg != "" {
		return nil, errors.New(msg)
	}
	apiKey = strings.TrimSpace(apiKey)
	if apiKey == "" {
		return nil, errors.New("photon_api_key is not configured; save the Photon Account or Project API key in Settings > SMS")
	}
	base := strings.TrimRight(strings.TrimSpace(photonAPIBase), "/")
	if base != "https://api.photon.codes" && !strings.HasPrefix(base, "http://127.0.0.1") && !strings.HasPrefix(base, "http://localhost") {
		return nil, errors.New("photon API origin is not allowlisted")
	}
	u, err := url.Parse(base + "/v1/projects/" + url.PathEscape(projectID) + "/messages")
	if err != nil {
		return nil, fmt.Errorf("photon url: %w", err)
	}
	q := u.Query()
	q.Set("platform", "sms")
	q.Set("direction", "received")
	q.Set("resourceId", resourceID)
	q.Set("order", "desc")
	q.Set("includeDeleted", "false")
	q.Set("pageSize", "200")
	if !createdSince.IsZero() {
		q.Set("createdSince", createdSince.UTC().Format(time.RFC3339))
	}
	if pageToken != "" {
		q.Set("pageToken", pageToken)
	}
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Photon-Version", photonAPIVersion)
	req.Header.Set("Accept", "application/json")
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	client := &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("photon API unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, photonMaxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("photon response read: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("photon API HTTP %d: %s", resp.StatusCode, photonErrorSummary(raw, apiKey))
	}
	if len(raw) > photonMaxResponse {
		return nil, errors.New("photon response exceeded the size cap")
	}
	var page photonMessagePage
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, fmt.Errorf("photon API returned unreadable message JSON: %w", err)
	}
	return &page, nil
}

// photonErrorSummary extracts a bounded, credential-free error description from
// a Photon error body (normal API errors are JSON; fall back to a short text).
func photonErrorSummary(raw []byte, apiKey string) string {
	safe := func(s string) string {
		if apiKey != "" {
			s = strings.ReplaceAll(s, apiKey, "<redacted photon key>")
		}
		s = photonKeyTokenRE.ReplaceAllString(s, "<redacted photon key>")
		return clipPhotonText(s, 300)
	}
	var obj map[string]any
	if json.Unmarshal(raw, &obj) == nil {
		if e, ok := obj["error"].(string); ok && strings.TrimSpace(e) != "" {
			return safe(e)
		}
		if m, ok := obj["message"].(string); ok && strings.TrimSpace(m) != "" {
			return safe(m)
		}
		if e, ok := obj["error"].(map[string]any); ok {
			if m, ok := e["message"].(string); ok && strings.TrimSpace(m) != "" {
				return safe(m)
			}
			if c, ok := e["code"].(string); ok && strings.TrimSpace(c) != "" {
				return safe(c)
			}
		}
		if msg := photonProblemSummary(obj); msg != "" {
			return safe(msg)
		}
	}
	s := strings.Join(strings.Fields(string(raw)), " ")
	if s == "" {
		return "(empty error body)"
	}
	return safe(s)
}

// photonProblemSummary reads Photon's RFC 9457 problem fields (code/title/detail).
// It intentionally ignores extension properties so arbitrary provider data is not
// reflected back into UI/log/error strings.
func photonProblemSummary(obj map[string]any) string {
	code, _ := obj["code"].(string)
	title, _ := obj["title"].(string)
	detail, _ := obj["detail"].(string)
	code, title, detail = strings.TrimSpace(code), strings.TrimSpace(title), strings.TrimSpace(detail)
	label := title
	if code != "" && title != "" && !strings.EqualFold(code, title) {
		label = code + " (" + title + ")"
	} else if code != "" && title == "" {
		label = code
	}
	switch {
	case label != "" && detail != "":
		return label + ": " + detail
	case label != "":
		return label
	default:
		return detail
	}
}

func clipPhotonText(s string, max int) string {
	s = strings.TrimSpace(s)
	if len([]rune(s)) > max {
		s = string([]rune(s)[:max]) + "…"
	}
	return s
}

func parsePhotonTimestamp(raw string) *time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, raw); err == nil {
			v := t.UTC()
			return &v
		}
	}
	return nil
}

// photonMessageToDB converts an inbound SMS message into a cache row. The
// direction is fixed to received because the API query filters direction=received.
func photonMessageToDB(m photonMessage) db.SMSMessage {
	body := ""
	if strings.EqualFold(strings.TrimSpace(m.Content.Type), "text") {
		body = m.Content.Text
	}
	sender := strings.TrimSpace(m.SentBy.Handle)
	recipient := strings.TrimSpace(m.ReceivedBy.Handle)
	if recipient == "" {
		recipient = strings.TrimSpace(m.AddressedTo.Handle)
	}
	created := parsePhotonTimestamp(m.CreatedAt)
	received := parsePhotonTimestamp(m.Timestamps["receivedAt"])
	if received == nil {
		received = created
	}
	return db.SMSMessage{
		ProviderMsgID:     strings.TrimSpace(m.ID),
		Platform:          "sms",
		Direction:         "received",
		Sender:            sender,
		Recipient:         recipient,
		Body:              body,
		ContentType:       strings.TrimSpace(m.Content.Type),
		Status:            strings.TrimSpace(m.Status),
		ThreadID:          strings.TrimSpace(m.Space.ID),
		ProviderCreatedAt: created,
		ReceivedAt:        received,
	}
}

// syncPhotonAccount refreshes one account's inbound messages from Photon's
// GET listMessages API. Failures are recorded on the account and keep the last
// good cache. No outbound/mutating Photon API is called.
func (s *Server) syncPhotonAccount(ctx context.Context, acct *db.SMSAccount) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("sms storage unavailable")
	}
	if acct == nil || acct.ID <= 0 {
		return db.ErrSMSAccountNotFound
	}
	apiKey, ok, err := s.m.pg.GetSetting(settingPhotonAPIKey)
	if err != nil {
		_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), "could not read photon_api_key: "+err.Error())
		return fmt.Errorf("read photon api key: %w", err)
	}
	if !ok || strings.TrimSpace(apiKey) == "" {
		msg := "photon_api_key is not configured; save the Photon Account or Project API key in Settings > SMS"
		_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), msg)
		return errors.New(msg)
	}
	var since time.Time
	if acct.LastSyncAt != nil {
		since = acct.LastSyncAt.Add(-5 * time.Minute) // overlap for eventually consistent messages
	}
	var msgs []db.SMSMessage
	pageToken := ""
	seenTokens := map[string]bool{}
	truncated := false
	for pageNo := 0; pageNo < smsSyncMaxPages; pageNo++ {
		page, lerr := s.photonListMessagesPage(ctx, apiKey, acct.ProjectID, acct.ResourceID, since, pageToken)
		if lerr != nil {
			_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), lerr.Error())
			return lerr
		}
		for _, item := range page.Items {
			if item.Platform != "" && !strings.EqualFold(item.Platform, "sms") {
				continue
			}
			if strings.TrimSpace(item.ID) == "" {
				continue
			}
			msgs = append(msgs, photonMessageToDB(item))
		}
		if page.NextPageToken == "" {
			break
		}
		if seenTokens[page.NextPageToken] {
			msg := "photon API repeated a pagination token"
			_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), msg)
			return errors.New(msg)
		}
		if pageNo == smsSyncMaxPages-1 {
			truncated = true
			break
		}
		seenTokens[page.NextPageToken] = true
		pageToken = page.NextPageToken
	}
	if truncated {
		msg := fmt.Sprintf("photon message backlog exceeds %d messages; sync stopped before reaching older messages", smsSyncMaxPages*200)
		_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), msg)
		return errors.New(msg)
	}
	if _, err := s.m.pg.UpsertSMSMessages(ctx, acct.ID, msgs); err != nil {
		_ = s.m.pg.UpdateSMSSyncState(ctx, acct.ID, time.Now(), "cache write failed: "+err.Error())
		return fmt.Errorf("cache photon messages: %w", err)
	}
	now := time.Now().UTC()
	if err := s.m.pg.UpdateSMSSyncState(ctx, acct.ID, now, ""); err != nil {
		return fmt.Errorf("record photon sync: %w", err)
	}
	acct.LastSyncAt = &now
	acct.LastSyncError = ""
	return nil
}
