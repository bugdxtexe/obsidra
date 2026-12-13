package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"obsidra-sdk/llm"

	"obsidra/agent"
	"obsidra/db"
	"obsidra/llmpool"
	"obsidra/llmrec"
)

// visionProfileSetting stores the id of the LLM profile dedicated to reading
// images. It is a setting rather than an env var so an operator can point the
// lane at a cheap vision model without restarting the server, and so the same
// profile list (keys, proxy, base URL) is reused instead of duplicated.
const visionProfileSetting = "vision_profile_id"

// visionAutoApproveSetting turns off the per-call approval prompt. It defaults to off (the
// prompt stays on) because an image leaves the machine for a third-party provider; an
// operator who has decided that unattended tasks may send screenshots can opt in, and the
// decision is then visible here instead of being buried in a prompt they keep accepting.
const visionAutoApproveSetting = "vision_auto_approve"

// visionUsageLane labels the llm_usage rows of this lane, so its spend can be
// separated from planner/worker/mainagent calls on the config page.
const visionUsageLane = "vision"

// visionProfileID returns the bound vision profile id; 0 means unbound (or
// unreadable, which the read-only settings view treats the same way).
func (s *Server) visionProfileID() int64 {
	id, _ := s.boundVisionProfileID()
	return id
}

// boundVisionProfileID is the write-path reader: it distinguishes "nothing is
// bound" from a failed settings read so an analysis can report the real cause
// instead of telling the operator to configure a profile that is configured.
func (s *Server) boundVisionProfileID() (int64, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0, errors.New("vision: no database is configured")
	}
	raw, _, err := s.m.pg.GetSetting(visionProfileSetting)
	if err != nil {
		return 0, fmt.Errorf("vision: read setting: %w", err)
	}
	id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil || id <= 0 {
		return 0, nil
	}
	return id, nil
}

// visionAutoApprove reports whether image analyses may run without a per-call prompt.
// An unreadable setting keeps the prompt on: failing closed is the only safe default for
// something that sends data out.
func (s *Server) visionAutoApprove() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	raw, ok, err := s.m.pg.GetSetting(visionAutoApproveSetting)
	if err != nil || !ok {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(raw), "true")
}

// getVision reports the bound vision profile and the approval mode for the settings page.
func (s *Server) getVision(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"profile_id":   s.visionProfileID(),
		"auto_approve": s.visionAutoApprove(),
	})
}

// putVision binds, rebinds, or clears (profile_id 0) the vision profile. The id
// is validated on write rather than on first use: an unusable binding only
// surfaces later, inside a task that is not looking at the settings page.
func (s *Server) putVision(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ProfileID int64 `json:"profile_id"`
		// nil keeps the stored approval mode, so an older client that only knows
		// profile_id cannot silently turn the prompt off or on.
		AutoApprove *bool `json:"auto_approve"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.ProfileID < 0 {
		writeErr(w, http.StatusBadRequest, "profile_id must be 0 (unbind) or an existing profile id")
		return
	}
	if req.ProfileID > 0 {
		if err := s.validateVisionProfile(req.ProfileID); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	if err := s.m.pg.SetSetting(visionProfileSetting, strconv.FormatInt(req.ProfileID, 10)); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if req.AutoApprove != nil {
		value := "false"
		if *req.AutoApprove {
			value = "true"
		}
		if err := s.m.pg.SetSetting(visionAutoApproveSetting, value); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	s.getVision(w, r)
}

// validateVisionProfile checks that the setting can actually drive the lane: the
// profile exists, speaks a wire format with image support, and holds a usable
// key.
func (s *Server) validateVisionProfile(id int64) error {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		return fmt.Errorf("read profile %d: %w", id, err)
	}
	if p == nil {
		return fmt.Errorf("vision profile %d does not exist", id)
	}
	if !visionFormatCapable(p.Format) {
		return fmt.Errorf("vision profile %d uses unsupported format %q (use anthropic, openai or openai-responses)", id, p.Format)
	}
	if _, ok := s.loadProfileConfig(id); !ok {
		return fmt.Errorf("vision profile %q has no API key", p.Name)
	}
	return nil
}

// visionFormatCapable reports whether the profile's format can carry image
// content through this lane. The database already constrains the stored value,
// but the setting must not depend on that invariant holding.
func visionFormatCapable(format string) bool {
	switch llm.Format(strings.ToLower(strings.TrimSpace(format))) {
	case llm.FormatAnthropic, llm.FormatOpenAI, llm.FormatOpenAIResponses:
		return true
	}
	return false
}

// visionProvider builds the one-shot provider for one stored profile. The key
// is read here through the existing server-side profile helper and handed to
// llmpool as configuration; llmpool never reads keys or the environment. The
// call deliberately bypasses the text pool and the LLM recorder: image bytes
// must not enter the main model history or the recorded transcripts.
func (s *Server) visionProvider(id int64) (llmpool.VisionProvider, string, string, error) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		return nil, "", "", fmt.Errorf("read vision profile %d: %w", id, err)
	}
	if p == nil {
		return nil, "", "", fmt.Errorf("vision profile %d does not exist", id)
	}
	cfg, ok := s.loadProfileConfig(id)
	if !ok {
		return nil, "", "", fmt.Errorf("vision profile %q has no API key", p.Name)
	}
	prov, err := llmpool.NewVisionProvider(llmpool.VisionConfig{
		Format:           cfg.Format,
		BaseURL:          cfg.BaseURL,
		APIKey:           cfg.APIKey,
		Model:            cfg.Model,
		Proxy:            cfg.Proxy,
		MaxTokens:        cfg.MaxTokens,
		MaxTokensField:   cfg.MaxTokensField,
		SessionHeaderKey: cfg.SessionHeaderKey,
		Options:          cfg.Options,
	})
	if err != nil {
		return nil, "", "", err
	}
	return prov, cfg.Model, p.Name, nil
}

// analyzeImage is the server-side vision lane: it confines imagePath to runDir,
// applies the image boundary and the configured profile, makes exactly one
// call, meters the usage as the vision lane, and returns only the text summary.
// Image bytes and credentials are never logged.
func (s *Server) analyzeImage(ctx context.Context, runDir, imagePath, question string, extraRoots ...string) (string, error) {
	runDir = strings.TrimSpace(runDir)
	if runDir == "" {
		return "", errors.New("vision: the task run directory is required")
	}
	profileID, err := s.boundVisionProfileID()
	if err != nil {
		return "", err
	}
	if profileID <= 0 {
		return "", errors.New("vision: no vision profile is bound (set vision_profile_id first)")
	}
	raw, err := readVisionImage(runDir, imagePath, extraRoots...)
	if err != nil {
		return "", err
	}
	img, err := llmpool.PrepareImage(raw)
	if err != nil {
		return "", err
	}
	prov, model, profileName, err := s.visionProvider(profileID)
	if err != nil {
		return "", err
	}
	started := time.Now()
	result, callErr := llmpool.AnalyzeImage(ctx, prov, img, question)
	status := "ok"
	if callErr != nil {
		status = "error"
	}
	s.meterVisionUsage(ctx, model, profileName, result, time.Since(started), status)
	if callErr != nil {
		return "", callErr
	}
	return result.Text, nil
}

// analyzeImageForAgent is the vision closure wired into domain ToolSets built by
// assembly.go (including custom agents like mobile_pentest running in platform
// conversations). It resolves the caller's confined root from SessionID (conversation
// session working dir) or TaskID/IntentID (worker run dir), plus the task evidence
// and mobile artifact directories.
func (s *Server) analyzeImageForAgent(ctx context.Context, imagePath, question string) (string, error) {
	if s == nil || s.m == nil {
		return "", errors.New("vision: server storage is unavailable")
	}
	info := agent.RunInfoFrom(ctx)
	var runDir string
	var extraRoots []string
	if sid := strings.TrimSpace(info.SessionID); sid != "" {
		runDir = filepath.Join(s.m.dir, "sessions", sid)
	}
	if info.TaskID > 0 {
		taskRunDir := agent.EnsureRunDir(s.m.dir, info.TaskID, info.IntentID)
		if runDir == "" {
			runDir = taskRunDir
		} else {
			extraRoots = append(extraRoots, taskRunDir)
		}
		extraRoots = append(extraRoots, filepath.Join(s.m.dir, "data", "protected", "tasks", strconv.FormatInt(info.TaskID, 10)))
	}
	if runDir == "" {
		return "", errors.New("vision: analyze_image needs an active session or task run")
	}
	extraRoots = append(extraRoots, filepath.Join(s.m.dir, "mobile"))
	return s.analyzeImage(ctx, runDir, imagePath, question, extraRoots...)
}

// readVisionImage reads one image confined to the task run directory or one of the
// extra roots the caller passes (currently the task's protected evidence tree, where
// browser_session screenshots land). os.Root is used per root because it confines
// both ".." traversal and a symlink planted inside a root: a lexical prefix check
// alone would follow such a link to any file the server process can read.
func readVisionImage(runDir, imagePath string, extraRoots ...string) ([]byte, error) {
	rel := strings.TrimSpace(imagePath)
	if rel == "" {
		return nil, errors.New("vision: image_path is required")
	}
	if filepath.IsAbs(rel) {
		roots := append([]string{runDir}, extraRoots...)
		for _, root := range roots {
			root = strings.TrimSpace(root)
			if root == "" {
				continue
			}
			candidate, err := filepath.Rel(root, rel)
			if err != nil || !filepath.IsLocal(candidate) {
				continue
			}
			return readVisionImageIn(root, candidate)
		}
		return nil, errors.New("vision: image must be inside this run directory or this task's evidence directory")
	}
	if !filepath.IsLocal(rel) {
		return nil, errors.New("vision: image must be inside this run directory")
	}
	return readVisionImageIn(runDir, rel)
}

// readVisionImageIn opens one relative path under root with os.Root confinement and
// reads it bounded to the vision input cap.
func readVisionImageIn(rootDir, rel string) ([]byte, error) {
	root, err := os.OpenRoot(rootDir)
	if err != nil {
		return nil, fmt.Errorf("vision: open image root: %w", err)
	}
	defer root.Close()
	f, err := root.Open(rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("vision: image not found at %s: %s", rootDir, rel)
		}
		return nil, fmt.Errorf("vision: image cannot be opened (it must be inside this run directory or the task evidence directory): %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("vision: read image: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("vision: image must be a regular file")
	}
	// One byte past the cap: the boundary rejects it with the exact 5 MiB
	// message, and an unbounded file never reaches memory.
	raw, err := io.ReadAll(io.LimitReader(f, llmpool.VisionMaxInputBytes+1))
	if err != nil {
		return nil, fmt.Errorf("vision: read image: %w", err)
	}
	return raw, nil
}

// meterVisionUsage appends the always-on llm_usage ledger row for the one-shot
// call. Best effort, like every other metering write: a lost row must not turn
// a successful analysis into a failure. No prompt or image content is stored.
func (s *Server) meterVisionUsage(ctx context.Context, model, profileName string, result llmpool.VisionResult, latency time.Duration, status string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	ri := agent.RunInfoFrom(ctx)
	taskID := ""
	if ri.TaskID > 0 {
		taskID = strconv.FormatInt(ri.TaskID, 10)
	}
	err := s.m.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: ri.ExplorationID,
		Worker:        visionUsageLane,
		Model:         model,
		ProfileName:   profileName,
		LatencyMs:     int(latency.Milliseconds()),
		InputTokens:   result.InputTokens,
		OutputTokens:  result.OutputTokens,
		Status:        status,
		// The vision lane does not go through the text recorder, so the cost is derived here.
		// It has no provider-reported figure; a known rate makes it an estimate and an unknown
		// model stays unknown rather than free.
		CostUSD:    visionCost(model, result),
		CostSource: visionCostSource(model, result),
	})
	if err != nil {
		log.Printf("[vision] meter usage: %v", err)
	}
}

// visionCost prices one vision call from the shared rate table, and visionCostSource reports how.
// Split rather than returned together so the ledger row keeps both values consistent.
func visionCost(model string, result llmpool.VisionResult) *float64 {
	cost, _ := llmrec.Cost(model, llm.Usage{InputTokens: result.InputTokens, OutputTokens: result.OutputTokens})
	return cost
}

func visionCostSource(model string, result llmpool.VisionResult) string {
	_, source := llmrec.Cost(model, llm.Usage{InputTokens: result.InputTokens, OutputTokens: result.OutputTokens})
	return source
}
