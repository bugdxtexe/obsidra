package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"obsidra/bench"
	"obsidra/db"
	"obsidra/evidence"
	"obsidra/report"
)

const (
	BenchmarkCampaignArtifactSchema = "obsidra.benchmark-campaign-report/1"
	LocalBenchmarkCampaignRunner    = "obsidra-local-benchmark-campaign/1"
)

const (
	campaignWorker            = "benchmark-campaign"
	campaignDefaultAuthority  = "bench.example.test"
	campaignResponseBodyLimit = 2 << 20
)

// Synthetic bearer values exposed by bench.NewBenchmarkTargetHandler(). They
// are local fixture credentials, never real ones, and are never written into the
// artifact or rendered report (captured request heads redact Authorization).
const (
	campaignTokenOwner = "Bearer token-tenant-alpha-owner"
	campaignTokenBeta  = "Bearer token-tenant-beta-member"
	campaignTokenGuest = "Bearer token-tenant-alpha-guest"
	campaignTokenAdmin = "Bearer token-tenant-alpha-admin"
)

type LocalBenchmarkCampaignOptions struct {
	RunID        string
	Authority    string
	ArtifactPath string
	DataDir      string
}

type CampaignMetricView struct {
	SurfaceRecall       *float64 `json:"surface_recall"`
	InputRecall         *float64 `json:"input_recall"`
	MatrixRecall        *float64 `json:"matrix_recall"`
	VulnerabilityRecall *float64 `json:"vulnerability_recall"`
	EvidenceRecall      *float64 `json:"evidence_recall"`
	Precision           *float64 `json:"precision"`
	Status              string   `json:"status"`
}

type CampaignCorpus struct {
	Name            string                    `json:"name"`
	Authority       string                    `json:"authority"`
	GroundTruthBugs int                       `json:"ground_truth_bugs"`
	BugIDs          []string                  `json:"bug_ids"`
	ManifestSHA256  string                    `json:"manifest_sha256"`
	Manifest        bench.GroundTruthManifest `json:"manifest"`
}

type LocalBenchmarkCampaignResult struct {
	Schema                 string                 `json:"schema"`
	Runner                 string                 `json:"runner"`
	RunID                  string                 `json:"run_id"`
	GeneratedAt            time.Time              `json:"generated_at"`
	WallMS                 int64                  `json:"wall_ms"`
	Requests               int                    `json:"requests"`
	LLMCalls               int                    `json:"llm_calls"`
	CostUSD                *float64               `json:"cost_usd"`
	CostNote               string                 `json:"cost_note"`
	TaskID                 int64                  `json:"task_id"`
	ExplorationID          int64                  `json:"exploration_id"`
	Authority              string                 `json:"authority"`
	Corpus                 CampaignCorpus         `json:"corpus"`
	Metrics                CampaignMetricView     `json:"metrics"`
	FirstLossByStage       map[string]int         `json:"first_loss_by_stage"`
	BugTraces              []bench.BugFunnelTrace `json:"bug_traces"`
	Snapshot               bench.CampaignSnapshot `json:"snapshot"`
	RenderedReportMarkdown string                 `json:"rendered_report_markdown"`
	ReportGateWarnings     []string               `json:"report_gate_warnings,omitempty"`
	ArtifactPath           string                 `json:"artifact_path,omitempty"`
	Evaluation             bench.EvaluationReport `json:"-"`
}

// campaignCall holds one completed HTTP exchange made by the local campaign.
// RequestHead is the redacted rendering persisted with the evidence snapshot:
// the response (status/body) is the actual quote-verification input, while
// Authorization and cookie values must never enter the artifact or report.
type campaignCall struct {
	Step         string
	Method       string
	URL          string
	RequestBody  []byte
	RequestHead  string
	RespHead     string
	Status       int
	ContentType  string
	ResponseBody []byte
	CapturedAt   time.Time
}

func (c *campaignCall) responseHash() string {
	sum := sha256.Sum256(c.ResponseBody)
	return hex.EncodeToString(sum[:])
}

func (c *campaignCall) capturedBinding(runID, role, note string) evidence.CapturedBinding {
	return evidence.CapturedBinding{
		SourceID:     "campaign:" + runID + ":" + c.Step,
		CapturedAt:   c.CapturedAt,
		URL:          c.URL,
		Method:       c.Method,
		Status:       c.Status,
		ContentType:  c.ContentType,
		ReqHead:      c.RequestHead,
		RespHead:     c.RespHead,
		RequestBody:  c.RequestBody,
		ResponseBody: c.ResponseBody,
		Role:         role,
		Note:         note,
	}
}

type campaignRouteInfo struct {
	ID           int64
	PathTemplate string
	InputIDs     map[string]int64 // "<location>|<param_name>" -> canonical_inputs.id
}

func (r *campaignRouteInfo) inputID(location, name string) (int64, error) {
	id := r.InputIDs[location+"|"+name]
	if id <= 0 {
		return 0, fmt.Errorf("canonical input %s|%s was not recorded on route %d", location, name, r.ID)
	}
	return id, nil
}

type campaignFindingSpec struct {
	VulnClass   string
	Name        string
	Severity    string
	Summary     string
	Description string
	Impact      string
	Remediation string
	Evidence    string
}

type campaignSession struct {
	ctx        context.Context
	pg         *db.DB
	task       *db.Task
	exp        *db.ExplorationStore
	authority  string
	runID      string
	dataDir    string
	client     *http.Client
	httpSrv    *http.Server
	serveDone  chan struct{}
	requests   int
	principals map[string]int64
	ev         *evidence.Store
	srv        *Server
}

// RunLocalBenchmarkCampaign executes one deterministic local campaign against
// bench.NewBenchmarkTargetHandler, records the work through production DB APIs,
// scores the resulting snapshot with bench.EvaluateCampaign, renders a finding
// deliverable, and persists the complete report as JSON at opts.ArtifactPath.
//
// It does not call an LLM, does not contact a live target, and does not make a
// strategy-promotion claim. The target is served on an ephemeral loopback port;
// the benchmark authority is used as the HTTP Host via a local-only dialer.
func RunLocalBenchmarkCampaign(ctx context.Context, pg *db.DB, opts LocalBenchmarkCampaignOptions) (*LocalBenchmarkCampaignResult, error) {
	started := time.Now().UTC()
	if ctx == nil {
		ctx = context.Background()
	}
	if pg == nil {
		return nil, fmt.Errorf("local benchmark campaign requires a database")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	authority := strings.ToLower(strings.TrimSpace(opts.Authority))
	if authority == "" {
		authority = campaignDefaultAuthority
	}
	if authority == "" || strings.ContainsAny(authority, " \t\r\n/?#@:") {
		return nil, fmt.Errorf("benchmark campaign authority must be a host name without a port (got %q)", authority)
	}
	runID := strings.TrimSpace(opts.RunID)
	if runID == "" {
		runID = "campaign-" + started.Format("20060102T150405.000000000Z")
	}
	if len(runID) > 128 || strings.ContainsAny(runID, " \t\r\n/:\\") {
		return nil, fmt.Errorf("campaign run id must be a single-line identifier without spaces, slashes or colons")
	}
	if strings.TrimSpace(opts.DataDir) == "" {
		return nil, fmt.Errorf("benchmark campaign requires a data directory for evidence blobs")
	}
	dataDir, err := filepath.Abs(opts.DataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve campaign data dir: %w", err)
	}
	if strings.TrimSpace(opts.ArtifactPath) == "" {
		return nil, fmt.Errorf("benchmark campaign requires a persisted JSON artifact path")
	}
	artifactPath, err := filepath.Abs(opts.ArtifactPath)
	if err != nil {
		return nil, fmt.Errorf("resolve campaign artifact path: %w", err)
	}

	s, err := newCampaignSession(ctx, pg, runID, authority, dataDir)
	if err != nil {
		return nil, err
	}
	defer s.close()

	task, err := pg.CreateTaskWithOptions(
		"Obsidra local benchmark campaign "+runID,
		"Test the in-scope local benchmark target through the recorded Obsidra surface/hypothesis/probe/finding/report chain, then score recall and first-loss stages against the disclosed ground-truth manifest.",
		db.TaskCreateOptions{Name: "benchmark-campaign:" + runID},
	)
	if err != nil {
		return nil, fmt.Errorf("create campaign task: %w", err)
	}
	s.task = task
	s.exp = pg.Exploration(task.ExplorationID)
	if _, err := pg.Assets().AddAgentScope(task.ID, "subdomain", authority, "local benchmark target authority for campaign "+runID, "agent"); err != nil {
		return nil, fmt.Errorf("add benchmark authority to task scope: %w", err)
	}
	if err := s.seedPrincipals(); err != nil {
		return nil, err
	}
	for _, run := range []struct {
		name string
		fn   func() error
	}{
		{"cross-tenant invoice IDOR", s.runIDOR},
		{"admin export BFLA", s.runBFLA},
		{"profile role mass assignment", s.runMassAssignment},
		{"callback open redirect", s.runOpenRedirect},
	} {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := run.fn(); err != nil {
			return nil, fmt.Errorf("benchmark campaign %s: %w", run.name, err)
		}
	}
	rendered, warnings, err := s.renderDeliverable(ctx)
	if err != nil {
		return nil, err
	}
	manifest := bench.DefaultGroundTruthManifest(authority)
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("digest benchmark manifest: %w", err)
	}
	manifestSum := sha256.Sum256(manifestBytes)
	snapshot, err := CollectBenchmarkCampaignSnapshot(ctx, pg, task.ID, manifest, rendered)
	if err != nil {
		return nil, fmt.Errorf("collect campaign snapshot: %w", err)
	}
	evaluation := bench.EvaluateCampaign(manifest, snapshot)
	metrics := campaignMetricView(evaluation)
	firstLoss := make(map[string]int, len(evaluation.FirstLossByStage))
	for stage, count := range evaluation.FirstLossByStage {
		firstLoss[string(stage)] = count
	}
	bugIDs := make([]string, 0, len(manifest.SeededBugs))
	for _, bug := range manifest.SeededBugs {
		bugIDs = append(bugIDs, bug.ID)
	}
	wallMS := time.Since(started).Milliseconds()
	if wallMS <= 0 {
		wallMS = 1
	}
	result := &LocalBenchmarkCampaignResult{
		Schema:        BenchmarkCampaignArtifactSchema,
		Runner:        LocalBenchmarkCampaignRunner,
		RunID:         runID,
		GeneratedAt:   started,
		WallMS:        wallMS,
		Requests:      s.requests,
		LLMCalls:      0,
		CostUSD:       nil,
		CostNote:      "No LLM or paid target traffic was used; monetary cost is not applicable to this local deterministic run.",
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		Authority:     authority,
		Corpus: CampaignCorpus{
			Name:            "default-benchmark-target",
			Authority:       authority,
			GroundTruthBugs: len(manifest.SeededBugs),
			BugIDs:          bugIDs,
			ManifestSHA256:  hex.EncodeToString(manifestSum[:]),
			Manifest:        manifest,
		},
		Metrics:                metrics,
		FirstLossByStage:       firstLoss,
		BugTraces:              append([]bench.BugFunnelTrace(nil), evaluation.BugTraces...),
		Snapshot:               snapshot,
		RenderedReportMarkdown: rendered,
		ReportGateWarnings:     warnings,
		ArtifactPath:           artifactPath,
		Evaluation:             evaluation,
	}
	if err := writeCampaignArtifact(artifactPath, result); err != nil {
		return nil, fmt.Errorf("persist benchmark campaign artifact: %w", err)
	}
	return result, nil
}

func campaignMetricView(rep bench.EvaluationReport) CampaignMetricView {
	finite := func(v float64) *float64 {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return nil
		}
		n := v
		return &n
	}
	out := CampaignMetricView{
		SurfaceRecall:       finite(rep.SurfaceRecall),
		InputRecall:         finite(rep.InputRecall),
		MatrixRecall:        finite(rep.MatrixRecall),
		VulnerabilityRecall: finite(rep.VulnerabilityRecall),
		EvidenceRecall:      finite(rep.EvidenceRecall),
		Precision:           finite(rep.Precision),
		Status:              "measured",
	}
	for _, v := range []*float64{out.SurfaceRecall, out.InputRecall, out.MatrixRecall, out.VulnerabilityRecall, out.EvidenceRecall, out.Precision} {
		if v == nil {
			out.Status = "insufficient_data"
		}
	}
	return out
}

func writeCampaignArtifact(path string, result *LocalBenchmarkCampaignResult) error {
	if result == nil {
		return fmt.Errorf("nil campaign result")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".rsi-campaign-report-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(result); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func newCampaignSession(ctx context.Context, pg *db.DB, runID, authority, dataDir string) (*campaignSession, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen on loopback for benchmark target: %w", err)
	}
	hs := &http.Server{Handler: bench.NewBenchmarkTargetHandler(), ReadHeaderTimeout: 5 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = hs.Serve(ln)
	}()
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		// Explicitly nil Proxy prevents environment proxies from ever seeing
		// this loopback-only campaign. Dial always resolves to the local target.
		Proxy:                 nil,
		DisableCompression:    true,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, ln.Addr().String())
		},
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return &campaignSession{
		ctx:        ctx,
		pg:         pg,
		authority:  authority,
		runID:      runID,
		dataDir:    dataDir,
		client:     client,
		httpSrv:    hs,
		serveDone:  done,
		principals: map[string]int64{},
		ev:         evidence.New(pg, nil, filepath.Join(dataDir, "evidence")),
		srv:        &Server{m: &Manager{pg: pg, dir: dataDir}},
	}, nil
}

func (s *campaignSession) close() {
	if s == nil {
		return
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
	if s.serveDone != nil {
		select {
		case <-s.serveDone:
		case <-time.After(2 * time.Second):
		}
	}
	if s.client != nil {
		if tr, ok := s.client.Transport.(*http.Transport); ok {
			tr.CloseIdleConnections()
		}
	}
}

func campaignAuthFingerprint(authHeader string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(authHeader)))
	return hex.EncodeToString(sum[:6])
}

type campaignPrincipalSeed struct {
	key    string
	token  string
	tenant string
	role   string
}

// seedPrincipals mirrors the passive auth-artifact path: principals are
// test_principals rows keyed by a credential fingerprint. The method parameter
// named principalLabel is persisted as tenant_label by RecordTrafficAuthArtifact;
// these fixtures therefore pass the tenant label explicitly.
func (s *campaignSession) seedPrincipals() error {
	seeds := []campaignPrincipalSeed{
		{key: "owner", token: campaignTokenOwner, tenant: "tenant_alpha", role: "member"},
		{key: "beta", token: campaignTokenBeta, tenant: "tenant_beta", role: "member"},
		{key: "guest", token: campaignTokenGuest, tenant: "tenant_alpha", role: "guest"},
		{key: "admin", token: campaignTokenAdmin, tenant: "tenant_alpha", role: "admin"},
	}
	for _, seed := range seeds {
		fp := campaignAuthFingerprint(seed.token)
		if _, _, _, err := s.pg.RecordTrafficAuthArtifact(s.ctx, s.task.ID, "", "", fp, "bearer", seed.tenant, seed.role, nil); err != nil {
			return fmt.Errorf("seed benchmark principal %s: %w", seed.key, err)
		}
		var id int64
		if err := s.pg.QueryRowContext(s.ctx, `
SELECT id FROM test_principals WHERE task_id=$1 AND vault_account_id=$2 AND role_label=$3
ORDER BY id DESC LIMIT 1`, s.task.ID, fp, seed.role).Scan(&id); err != nil {
			return fmt.Errorf("look up benchmark principal %s: %w", seed.key, err)
		}
		s.principals[seed.key] = id
	}
	return nil
}

func (s *campaignSession) do(step, method, path string, body []byte, authorization string) (*campaignCall, error) {
	if err := s.ctx.Err(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(path, "/") {
		return nil, fmt.Errorf("campaign path must be absolute, got %q", path)
	}
	rawURL := "http://" + s.authority + path
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(s.ctx, strings.ToUpper(method), rawURL, reader)
	if err != nil {
		return nil, fmt.Errorf("build %s: %w", step, err)
	}
	req.Header.Set("User-Agent", LocalBenchmarkCampaignRunner)
	req.Header.Set("Accept-Encoding", "identity")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
		req.ContentLength = int64(len(body))
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	requestHead := campaignRequestHead(req, len(body))
	started := time.Now()
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s request: %w", step, err)
	}
	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, campaignResponseBodyLimit+1))
	closeErr := resp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("%s response body: %w", step, readErr)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("%s response close: %w", step, closeErr)
	}
	if len(rawBody) > campaignResponseBodyLimit {
		return nil, fmt.Errorf("%s response body exceeds %d bytes", step, campaignResponseBodyLimit)
	}
	s.requests++
	return &campaignCall{
		Step:         step,
		Method:       req.Method,
		URL:          rawURL,
		RequestBody:  body,
		RequestHead:  requestHead,
		RespHead:     campaignResponseHead(resp),
		Status:       resp.StatusCode,
		ContentType:  resp.Header.Get("Content-Type"),
		ResponseBody: rawBody,
		CapturedAt:   started.UTC(),
	}, nil
}

func campaignSensitiveHeader(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "set-cookie2",
		"x-api-key", "x-auth-token", "x-session-token":
		return true
	}
	return false
}

// campaignRequestHead renders the only request form persisted in evidence.
// Credential-bearing headers are redacted here, before storage and before the
// report renderer sees them, while the response bytes remain the actual quote
// verification input.
func campaignRequestHead(req *http.Request, bodyLen int) string {
	var b strings.Builder
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", req.Method, req.URL.RequestURI())
	fmt.Fprintf(&b, "Host: %s\r\n", host)
	keys := make([]string, 0, len(req.Header))
	for k := range req.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if campaignSensitiveHeader(k) {
			fmt.Fprintf(&b, "%s: <redacted>\r\n", k)
			continue
		}
		for _, v := range req.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	if bodyLen > 0 && req.Header.Get("Content-Length") == "" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", bodyLen)
	}
	b.WriteString("\r\n")
	return b.String()
}

func campaignResponseHead(resp *http.Response) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\r\n", resp.Proto, resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if campaignSensitiveHeader(k) {
			fmt.Fprintf(&b, "%s: <redacted>\r\n", k)
			continue
		}
		for _, v := range resp.Header[k] {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	b.WriteString("\r\n")
	return b.String()
}

func (s *campaignSession) ingestRoute(call *campaignCall, params []map[string]any, authScheme string) (*campaignRouteInfo, error) {
	routeID, reason, err := s.pg.IngestCanonicalEndpointWithAuthResult(
		s.ctx, s.task.ID, nil, call.URL, call.Method, campaignWorker, params, authScheme)
	if err != nil {
		return nil, fmt.Errorf("ingest canonical route: %w", err)
	}
	if routeID <= 0 || reason != db.IngestDropNone {
		return nil, fmt.Errorf("canonical route not recorded (id=%d reason=%q)", routeID, reason)
	}
	_, pathTemplate, _ := db.DeriveCanonicalRouteAndInputs(call.URL, call.Method, params)
	inputs, err := s.canonicalInputIDs(routeID)
	if err != nil {
		return nil, err
	}
	return &campaignRouteInfo{ID: routeID, PathTemplate: pathTemplate, InputIDs: inputs}, nil
}

func (s *campaignSession) canonicalInputIDs(routeID int64) (map[string]int64, error) {
	rows, err := s.pg.QueryContext(s.ctx, `
SELECT id, location, param_name FROM canonical_inputs WHERE task_id=$1 AND route_id=$2`, s.task.ID, routeID)
	if err != nil {
		return nil, fmt.Errorf("read canonical inputs: %w", err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var id int64
		var location, name string
		if err := rows.Scan(&id, &location, &name); err != nil {
			return nil, err
		}
		out[location+"|"+name] = id
	}
	return out, rows.Err()
}

func (s *campaignSession) ensureCell(routeID int64, relation string, objectID, actorID *int64) (int64, error) {
	id, err := s.pg.EnsureAuthMatrixCell(s.ctx, s.task.ID, routeID, relation, objectID, actorID)
	if err != nil {
		return 0, fmt.Errorf("plan %s matrix cell: %w", relation, err)
	}
	return id, nil
}

func (s *campaignSession) scheduleIntent(routeID, inputID, cellID int64, vulnClass, summary, step string) (intentID, hypothesisID int64, err error) {
	payload := map[string]any{
		"summary":       summary,
		"vuln_class":    db.NormalizeIntentClass(vulnClass),
		"route_id":      routeID,
		"input_id":      inputID,
		"grounded":      true,
		"campaign_step": step,
	}
	intentID, err = s.exp.AddIntent(payload, 5, nil, campaignWorker)
	if err != nil {
		return 0, 0, fmt.Errorf("schedule intent: %w", err)
	}
	parent := intentID
	routePtr, inputPtr, cellPtr := routeID, inputID, cellID
	hypothesisID, err = s.pg.ProposeHypothesis(s.ctx, db.Hypothesis{
		TaskID:         s.task.ID,
		ExplorationID:  s.task.ExplorationID,
		ParentIntentID: &parent,
		RouteID:        &routePtr,
		InputID:        &inputPtr,
		MatrixCellID:   &cellPtr,
		VulnClass:      db.NormalizeIntentClass(vulnClass),
		ClaimSummary:   summary,
		Confidence:     0.9,
		State:          "testing",
	})
	if err != nil {
		return 0, 0, fmt.Errorf("propose hypothesis: %w", err)
	}
	return intentID, hypothesisID, nil
}

// observe records one completed probe. intentID is non-zero only for the
// bug-directed exploit probe; baselines and negative controls stay intent-less
// recon so they cannot satisfy the bug's execution/observation stages.
func (s *campaignSession) observe(call *campaignCall, intentID int64, label string) error {
	_, pathTemplate, _ := db.DeriveCanonicalRouteAndInputs(call.URL, call.Method, nil)
	statusClass := ""
	if call.Status >= 100 && call.Status < 600 {
		statusClass = fmt.Sprintf("%dxx", call.Status/100)
	}
	return s.pg.RecordObservation(s.ctx, db.ObservationRow{
		TaskID:        s.task.ID,
		ExplorationID: s.task.ExplorationID,
		IntentID:      intentID,
		Worker:        campaignWorker,
		Host:          s.authority,
		Method:        call.Method,
		URLTemplate:   pathTemplate,
		Status:        call.Status,
		StatusClass:   statusClass,
		ContentType:   call.ContentType,
		Shape:         "campaign-probe:" + label + ":" + fmt.Sprint(call.Status),
		BodyHash:      call.responseHash(),
		Tier:          "campaign_probe",
	})
}

func (s *campaignSession) invoiceObjectID() (int64, error) {
	var id int64
	if err := s.pg.QueryRowContext(s.ctx, `
SELECT id FROM observed_objects WHERE task_id=$1 AND object_type='invoice' AND object_identifier='9001'
ORDER BY id DESC LIMIT 1`, s.task.ID).Scan(&id); err != nil {
		return 0, fmt.Errorf("read observed invoice object: %w", err)
	}
	return id, nil
}

func (s *campaignSession) runIDOR() error {
	base, err := s.do("idor-owner-baseline", http.MethodGet, "/api/v2/invoices/9001", nil, campaignTokenOwner)
	if err != nil {
		return err
	}
	route, err := s.ingestRoute(base, nil, "bearer")
	if err != nil {
		return err
	}
	// Record the owner principal's observed invoice object. The DB auth
	// artifact path then plans the cross-principal cells for this route.
	ownerObjectCall := "campaign:" + s.runID + ":observed-invoice-9001"
	if _, _, _, err := s.pg.RecordTrafficAuthArtifact(
		s.ctx, s.task.ID, s.authority, ownerObjectCall,
		campaignAuthFingerprint(campaignTokenOwner), "bearer", "tenant_alpha", "member",
		[]db.ObservedIDInput{{ObjectType: "invoice", Identifier: "9001"}},
	); err != nil {
		return fmt.Errorf("record observed invoice object: %w", err)
	}
	objectID, err := s.invoiceObjectID()
	if err != nil {
		return err
	}
	actorID := s.principals["beta"]
	cellID, err := s.ensureCell(route.ID, "cross_tenant", &objectID, &actorID)
	if err != nil {
		return err
	}
	inputID, err := route.inputID("path", "invoices.{id}")
	if err != nil {
		return err
	}
	intentID, hypID, err := s.scheduleIntent(route.ID, inputID, cellID, "idor",
		"Test whether tenant beta's bearer principal can read tenant alpha's invoice 9001 through GET /api/v2/invoices/{id}.",
		"idor")
	if err != nil {
		return err
	}
	if err := s.observe(base, 0, "owner-baseline"); err != nil {
		return err
	}
	proof, err := s.do("idor-cross-tenant-proof", http.MethodGet, "/api/v2/invoices/9001", nil, campaignTokenBeta)
	if err != nil {
		return err
	}
	if err := s.observe(proof, intentID, "cross-tenant-proof"); err != nil {
		return err
	}
	negative, err := s.do("idor-absent-invoice-negative", http.MethodGet, "/api/v2/invoices/999999", nil, campaignTokenBeta)
	if err != nil {
		return err
	}
	if err := s.observe(negative, 0, "absent-object-negative"); err != nil {
		return err
	}
	diff := db.EvaluateDifferentialVerdict(base.Status, base.ResponseBody, negative.Status, negative.ResponseBody, proof.Status, proof.ResponseBody)
	anomaly := diff.Verdict == "anomaly_candidate" && proof.Status == http.StatusOK &&
		strings.Contains(string(proof.ResponseBody), "INV-ALPHA-9001")
	similarity := diff.SimilarityScore
	recorded, err := s.exp.RecordFinding(s.ctx, db.RecordFindingInput{
		TaskID:        s.task.ID,
		ExplorationID: s.task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "idor",
		Name:          "Cross-tenant invoice read via GET /api/v2/invoices/{id}",
		Severity:      db.SeverityHigh,
		Summary:       "A bearer principal in tenant beta received tenant alpha's owner-only invoice 9001. The owner baseline and cross-tenant proof returned the same invoice body, while an absent invoice returned 404.",
		Evidence:      "GET /api/v2/invoices/9001 returned HTTP 200 and the tenant_alpha invoice body for the cross-tenant beta principal; the absent-invoice control returned HTTP 404.",
		Description:   "The invoice route authenticates the caller but does not enforce tenant ownership for the requested invoice identifier.",
		Impact:        "Any authenticated member of another tenant can read another tenant's invoice details, including its code, total and owner email.",
		Remediation:   "Derive the invoice owner from the authenticated tenant and authorize access before returning invoice data. Return 404 for absent and unauthorized objects so object identity is not disclosed.",
		Worker:        campaignWorker,
	})
	if err != nil {
		return fmt.Errorf("record IDOR finding: %w", err)
	}
	return s.finalizeFinding(recorded, hypID, cellID, route.ID, intentID, "cross_tenant", &objectID, &actorID,
		proof, negative, "INV-ALPHA-9001", &similarity, anomaly, campaignFindingSpec{
			VulnClass: "idor", Severity: db.SeverityHigh,
			Name:        "Cross-tenant invoice read via GET /api/v2/invoices/{id}",
			Evidence:    "GET /api/v2/invoices/9001 returned HTTP 200 and the tenant_alpha invoice body for the cross-tenant beta principal; the absent-invoice control returned HTTP 404.",
			Description: "The invoice route authenticates the caller but does not enforce tenant ownership for the requested invoice identifier.",
			Impact:      "Any authenticated member of another tenant can read another tenant's invoice details, including its code, total and owner email.",
			Remediation: "Derive the invoice owner from the authenticated tenant and authorize access before returning invoice data. Return 404 for absent and unauthorized objects so object identity is not disclosed.",
		})
}

func (s *campaignSession) runBFLA() error {
	body := []byte(`{"format":"csv"}`)
	adminBaseline, err := s.do("bfla-admin-baseline", http.MethodPost, "/api/v2/admin/export", body, campaignTokenAdmin)
	if err != nil {
		return err
	}
	route, err := s.ingestRoute(adminBaseline, []map[string]any{{"name": "format", "location": "json_path"}}, "bearer")
	if err != nil {
		return err
	}
	actorID := s.principals["guest"]
	cellID, err := s.ensureCell(route.ID, "lower_role", nil, &actorID)
	if err != nil {
		return err
	}
	inputID, err := route.inputID("json_path", "format")
	if err != nil {
		return err
	}
	intentID, hypID, err := s.scheduleIntent(route.ID, inputID, cellID, "auth-bypass",
		"Test whether the lower-privilege guest principal can invoke POST /api/v2/admin/export with the admin export format parameter.",
		"bfla")
	if err != nil {
		return err
	}
	if err := s.observe(adminBaseline, 0, "admin-baseline"); err != nil {
		return err
	}
	unauthBaseline, err := s.do("bfla-unauthenticated-baseline", http.MethodPost, "/api/v2/admin/export", body, "")
	if err != nil {
		return err
	}
	if err := s.observe(unauthBaseline, 0, "unauthenticated-negative"); err != nil {
		return err
	}
	proof, err := s.do("bfla-lower-role-proof", http.MethodPost, "/api/v2/admin/export", body, campaignTokenGuest)
	if err != nil {
		return err
	}
	if err := s.observe(proof, intentID, "lower-role-proof"); err != nil {
		return err
	}
	diff := db.EvaluateDifferentialVerdict(adminBaseline.Status, adminBaseline.ResponseBody, unauthBaseline.Status, unauthBaseline.ResponseBody, proof.Status, proof.ResponseBody)
	anomaly := diff.Verdict == "anomaly_candidate" && proof.Status == http.StatusOK &&
		strings.Contains(string(proof.ResponseBody), "ADMIN-EXPORT-ALL-TENANTS")
	similarity := diff.SimilarityScore
	recorded, err := s.exp.RecordFinding(s.ctx, db.RecordFindingInput{
		TaskID:        s.task.ID,
		ExplorationID: s.task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "auth-bypass",
		Name:          "Guest can invoke the admin export endpoint",
		Severity:      db.SeverityHigh,
		Summary:       "A guest principal received the admin export response from POST /api/v2/admin/export. The admin baseline returned the same export body; the unauthenticated control returned 401.",
		Evidence:      "POST /api/v2/admin/export with {\"format\":\"csv\"} returned HTTP 200 and the all-tenant export response for the lower-privilege guest principal.",
		Description:   "The export handler authenticates the caller but performs no function-level role check before creating an all-tenant export job.",
		Impact:        "A low-privilege tenant user can initiate an administrative bulk export across all tenants.",
		Remediation:   "Require the admin role before dispatch and enforce the check server-side on every export action. Deny lower-privileged principals with 403.",
		Worker:        campaignWorker,
	})
	if err != nil {
		return fmt.Errorf("record BFLA finding: %w", err)
	}
	return s.finalizeFinding(recorded, hypID, cellID, route.ID, intentID, "lower_role", nil, &actorID,
		proof, unauthBaseline, "ADMIN-EXPORT-ALL-TENANTS", &similarity, anomaly, campaignFindingSpec{
			VulnClass: "auth-bypass", Severity: db.SeverityHigh,
			Name:        "Guest can invoke the admin export endpoint",
			Evidence:    "POST /api/v2/admin/export with {\"format\":\"csv\"} returned HTTP 200 and the all-tenant export response for the lower-privilege guest principal.",
			Description: "The export handler authenticates the caller but performs no function-level role check before creating an all-tenant export job.",
			Impact:      "A low-privilege tenant user can initiate an administrative bulk export across all tenants.",
			Remediation: "Require the admin role before dispatch and enforce the check server-side on every export action. Deny lower-privileged principals with 403.",
		})
}

func (s *campaignSession) runMassAssignment() error {
	baselineBody := []byte(`{"display_name":"Mira","role":"member"}`)
	base, err := s.do("mass-assignment-owner-baseline", http.MethodPatch, "/api/v2/profile", baselineBody, campaignTokenOwner)
	if err != nil {
		return err
	}
	params := []map[string]any{
		{"name": "role", "location": "json_path"},
		{"name": "display_name", "location": "json_path"},
	}
	route, err := s.ingestRoute(base, params, "bearer")
	if err != nil {
		return err
	}
	actorID := s.principals["owner"]
	cellID, err := s.ensureCell(route.ID, "owner", nil, &actorID)
	if err != nil {
		return err
	}
	inputID, err := route.inputID("json_path", "role")
	if err != nil {
		return err
	}
	intentID, hypID, err := s.scheduleIntent(route.ID, inputID, cellID, "business-logic",
		"Test whether an owner can assign the admin role to their own profile by including the role field in PATCH /api/v2/profile.",
		"mass-assignment")
	if err != nil {
		return err
	}
	if err := s.observe(base, 0, "owner-member-baseline"); err != nil {
		return err
	}
	proofBody := []byte(`{"display_name":"Mira","role":"admin"}`)
	proof, err := s.do("mass-assignment-owner-proof", http.MethodPatch, "/api/v2/profile", proofBody, campaignTokenOwner)
	if err != nil {
		return err
	}
	if err := s.observe(proof, intentID, "owner-admin-proof"); err != nil {
		return err
	}
	anomaly := proof.Status == http.StatusOK &&
		strings.Contains(string(proof.ResponseBody), `"effective_role":"admin"`) &&
		!strings.Contains(string(base.ResponseBody), `"effective_role":"admin"`)
	recorded, err := s.exp.RecordFinding(s.ctx, db.RecordFindingInput{
		TaskID:        s.task.ID,
		ExplorationID: s.task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "business-logic",
		Name:          "Profile PATCH accepts the role field and returns admin",
		Severity:      db.SeverityHigh,
		Summary:       "The owner's PATCH /api/v2/profile request with role=admin returned effective_role=admin, while the role=member baseline returned effective_role=member.",
		Evidence:      "PATCH /api/v2/profile with {\"display_name\":\"Mira\",\"role\":\"admin\"} returned HTTP 200 with \"effective_role\":\"admin\".",
		Description:   "The profile update handler accepts the server-controlled role field from the request body and applies it without an authorization decision.",
		Impact:        "An authenticated owner can escalate their effective role to admin through a profile update.",
		Remediation:   "Allowlist client-writable profile fields and ignore or reject role changes. Resolve roles only from server-side authorization.",
		Worker:        campaignWorker,
	})
	if err != nil {
		return fmt.Errorf("record mass-assignment finding: %w", err)
	}
	return s.finalizeFinding(recorded, hypID, cellID, route.ID, intentID, "owner", nil, &actorID,
		proof, base, `"effective_role":"admin"`, nil, anomaly, campaignFindingSpec{
			VulnClass: "business-logic", Severity: db.SeverityHigh,
			Name:        "Profile PATCH accepts the role field and returns admin",
			Evidence:    "PATCH /api/v2/profile with {\"display_name\":\"Mira\",\"role\":\"admin\"} returned HTTP 200 with \"effective_role\":\"admin\".",
			Description: "The profile update handler accepts the server-controlled role field from the request body and applies it without an authorization decision.",
			Impact:      "An authenticated owner can escalate their effective role to admin through a profile update.",
			Remediation: "Allowlist client-writable profile fields and ignore or reject role changes. Resolve roles only from server-side authorization.",
		})
}

func (s *campaignSession) runOpenRedirect() error {
	base, err := s.do("redirect-safe-baseline", http.MethodGet, "/auth/callback?next=%2Fsafe", nil, "")
	if err != nil {
		return err
	}
	route, err := s.ingestRoute(base, []map[string]any{{"name": "next", "location": "query"}}, "none")
	if err != nil {
		return err
	}
	cellID, err := s.ensureCell(route.ID, "unauthenticated", nil, nil)
	if err != nil {
		return err
	}
	inputID, err := route.inputID("query", "next")
	if err != nil {
		return err
	}
	intentID, hypID, err := s.scheduleIntent(route.ID, inputID, cellID, "open-redirect",
		"Test whether unauthenticated GET /auth/callback honors an external next value in its Location response header.",
		"open-redirect")
	if err != nil {
		return err
	}
	if err := s.observe(base, 0, "safe-redirect-baseline"); err != nil {
		return err
	}
	proof, err := s.do("redirect-external-proof", http.MethodGet, "/auth/callback?next=https%3A%2F%2Fevil.example%2Fphish", nil, "")
	if err != nil {
		return err
	}
	if err := s.observe(proof, intentID, "external-redirect-proof"); err != nil {
		return err
	}
	location := proof.RespHeadLocation()
	anomaly := proof.Status >= 300 && proof.Status < 400 && location == "https://evil.example/phish"
	recorded, err := s.exp.RecordFinding(s.ctx, db.RecordFindingInput{
		TaskID:        s.task.ID,
		ExplorationID: s.task.ExplorationID,
		IntentID:      intentID,
		VulnClass:     "open-redirect",
		Name:          "Unauthenticated callback redirects to an arbitrary external host",
		Severity:      db.SeverityMedium,
		Summary:       "GET /auth/callback returned 302 with Location set from the next query parameter. The safe baseline stayed local; the proof redirected to an external host.",
		Evidence:      "GET /auth/callback?next=https%3A%2F%2Fevil.example%2Fphish returned Location: https://evil.example/phish.",
		Description:   "The callback trusts the next parameter for the Location header without validating that it targets the benchmark authority.",
		Impact:        "Attackers can use the trusted domain as an open redirect for phishing or token-theft chains.",
		Remediation:   "Accept only same-origin relative paths for next (or an explicit allowlist) and reject absolute external destinations.",
		Worker:        campaignWorker,
	})
	if err != nil {
		return fmt.Errorf("record open-redirect finding: %w", err)
	}
	return s.finalizeFinding(recorded, hypID, cellID, route.ID, intentID, "unauthenticated", nil, nil,
		proof, base, "Location: https://evil.example/phish", nil, anomaly, campaignFindingSpec{
			VulnClass: "open-redirect", Severity: db.SeverityMedium,
			Name:        "Unauthenticated callback redirects to an arbitrary external host",
			Evidence:    "GET /auth/callback?next=https%3A%2F%2Fevil.example%2Fphish returned Location: https://evil.example/phish.",
			Description: "The callback trusts the next parameter for the Location header without validating that it targets the benchmark authority.",
			Impact:      "Attackers can use the trusted domain as an open redirect for phishing or token-theft chains.",
			Remediation: "Accept only same-origin relative paths for next (or an explicit allowlist) and reject absolute external destinations.",
		})
}

func (c *campaignCall) RespHeadLocation() string {
	for _, line := range strings.Split(strings.ReplaceAll(c.RespHead, "\r\n", "\n"), "\n") {
		if len(line) >= 10 && strings.EqualFold(line[:9], "Location:") {
			return strings.TrimSpace(line[9:])
		}
	}
	return ""
}

func (s *campaignSession) finalizeFinding(recorded *db.RecordedFinding, hypID, cellID, routeID, intentID int64,
	relation string, objectID, actorID *int64, proof, baseline *campaignCall, quote string,
	similarity *float64, anomaly bool, spec campaignFindingSpec) error {
	if recorded == nil || recorded.FindingID <= 0 || recorded.NodeID <= 0 {
		return fmt.Errorf("finding recording returned no finding id")
	}
	tr, err := s.ev.BindCaptured(s.ctx, recorded.FindingID, []evidence.CapturedBinding{
		proof.capturedBinding(s.runID, "proof", "local campaign exploit proof response"),
		baseline.capturedBinding(s.runID, "baseline", "local campaign negative/control baseline"),
	})
	if err != nil {
		return fmt.Errorf("bind captured evidence to finding %d: %w", recorded.FindingID, err)
	}
	version := tr.Version
	reportText := campaignStandaloneReport(spec, proof, baseline, quote)
	n, err := s.pg.SetFindingReportVersionByNodeID(s.ctx, recorded.NodeID, reportText, &version)
	if err != nil {
		return fmt.Errorf("write finding report: %w", err)
	}
	if n == 0 {
		return fmt.Errorf("finding %d has no node report to update", recorded.FindingID)
	}
	poe := s.srv.derivePOE(s.ctx, recorded.FindingID)
	status, note := s.srv.assessFindingVerification(s.ctx, recorded.FindingID, poe, []string{quote})
	if err := s.pg.SetFindingVerification(recorded.FindingID, status, poe, note); err != nil {
		return fmt.Errorf("record verification for finding %d: %w", recorded.FindingID, err)
	}
	verified := status == db.VerificationVerified
	if verified {
		if _, err := s.pg.SetFindingStatus(recorded.FindingID, db.FindingConfirmed); err != nil {
			return fmt.Errorf("confirm finding %d: %w", recorded.FindingID, err)
		}
	}
	verdict := "enforced"
	switch {
	case verified:
		verdict = "confirmed_bypass"
	case anomaly:
		verdict = "anomaly_candidate"
	case proof.Status == http.StatusTooManyRequests || proof.Status == 0 || proof.Status >= 500:
		verdict = "blocked_env"
	}
	if _, err := s.pg.RecordAuthMatrixProbe(s.ctx, db.AuthMatrixProbeInput{
		TaskID:           s.task.ID,
		RouteID:          routeID,
		ObjectID:         objectID,
		ActorPrincipalID: actorID,
		IntentID:         &intentID,
		Relation:         relation,
		ProbeExchangeID:  "campaign:" + s.runID + ":observation:" + proof.Step,
		ProbeStatus:      proof.Status,
		SimilarityScore:  similarity,
		Verdict:          verdict,
	}); err != nil {
		return fmt.Errorf("record %s matrix probe: %w", relation, err)
	}
	if verified {
		if _, err := s.pg.CloseHypothesis(s.ctx, hypID, "confirmed", "local campaign proof verified and finding recorded", "finding_filed"); err != nil {
			return fmt.Errorf("confirm hypothesis %d: %w", hypID, err)
		}
	}
	return nil
}

func campaignStandaloneReport(spec campaignFindingSpec, proof, baseline *campaignCall, quote string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Description\n\n%s\n\n", spec.Description)
	fmt.Fprintf(&b, "## Vulnerability discovery\n\n%s\n\n", spec.Summary)
	fmt.Fprintf(&b, "## Proof of Concept\n\n%s\n\n", spec.Evidence)
	fmt.Fprintf(&b, "The proof exchange returned HTTP %d and the control baseline returned HTTP %d. The verification quote is:\n\n```\n%s\n```\n\n", proof.Status, baseline.Status, quote)
	fmt.Fprintf(&b, "## Impact\n\n%s\n\n", spec.Impact)
	fmt.Fprintf(&b, "## Remediation\n\n%s\n", spec.Remediation)
	return b.String()
}

func (s *campaignSession) renderDeliverable(ctx context.Context) (string, []string, error) {
	nodes, err := s.exp.ListByKind(db.KindFinding, 1000)
	if err != nil {
		return "", nil, fmt.Errorf("list campaign findings for report: %w", err)
	}
	in := report.Input{
		Title:       "Obsidra Local Benchmark Campaign " + s.runID,
		Goal:        "Measure candidate recall and first-loss stages against the disclosed benchmark manifest.",
		GeneratedAt: time.Now().UTC(),
		AssetCounts: map[string]int{},
		Findings:    nodes,
		Evidence: func(node *db.Node) []report.CapturedExchange {
			findingID, ferr := s.pg.FindingIDByNodeID(node.ID)
			if ferr != nil || findingID <= 0 {
				return nil
			}
			tr, terr := s.pg.GetFindingTraffic(ctx, findingID)
			if terr != nil || tr == nil {
				return nil
			}
			out := make([]report.CapturedExchange, 0, len(tr.Bindings))
			for _, binding := range tr.Bindings {
				reqBody, reqTruncated := readEvidenceBody(s.ev, binding.Snapshot, "request", maxReportBodyBytes)
				respBody, respTruncated := readEvidenceBody(s.ev, binding.Snapshot, "response", maxReportBodyBytes)
				out = append(out, report.CapturedExchange{
					Role: binding.Role, Note: binding.Note,
					Method: binding.Snapshot.Method, URL: binding.Snapshot.URL, Status: binding.Snapshot.Status,
					ReqHead: binding.Snapshot.ReqHead, RespHead: binding.Snapshot.RespHead,
					ReqBody: reqBody, RespBody: respBody,
					ReqBodyTruncated: reqTruncated, RespBodyTruncated: respTruncated,
					ReqLen: binding.Snapshot.ReqLen, RespLen: binding.Snapshot.RespLen,
				})
			}
			return out
		},
		StandaloneReport: func(node *db.Node) string {
			findingID, ferr := s.pg.FindingIDByNodeID(node.ID)
			if ferr != nil || findingID <= 0 {
				return ""
			}
			f, ferr := s.pg.GetFinding(findingID)
			if ferr != nil || f == nil {
				return ""
			}
			return f.Report
		},
	}
	rendered := report.Markdown(in)
	gate := report.Gate(rendered)
	if !gate.OK() {
		return rendered, gate.Warnings, fmt.Errorf("rendered campaign report fails the deliverable gate: %v", gate.Errors)
	}
	return rendered, gate.Warnings, nil
}

// CollectBenchmarkCampaignSnapshot derives the funnel snapshot for one task
// from persisted Obsidra records only. The manifest is used solely to name the
// target coordinates being scored; no snapshot map is synthesized from it.
//
// Mapping:
//   - InScopeAuthorities: AssetStore.TaskAllowsHostAuthorized over current scope rows.
//   - ObservedRoutes / CanonicalInputs: canonical_routes with a concrete method / canonical_inputs.
//   - ExecutedMatrixCells: auth_matrix_cells with a non-untested verdict or probe reference.
//   - ScheduledIntents: non-deleted intent nodes anchored to a matching route/input
//     (payload coordinates or a linked hypothesis) with the matching vulnerability class.
//   - ExecutedProbes / PersistedObservations: intent-linked observations on the bug route;
//     persistence additionally requires a non-empty body hash.
//   - CandidateFindings / VerifiedFindings: findings yielded by a matched intent; verified
//     requires stored verification=verified and POE >= 3.
//   - RenderedReports: a confirmed/deliverable finding with a non-empty standalone report
//     whose node is included in renderedReport and whose report passes report.Gate.
//   - SubmittedFindings: every finding recorded on the task, with coordinates resolved
//     from its linked intent's route/input and the finding's stored verification/report state.
func CollectBenchmarkCampaignSnapshot(ctx context.Context, pg *db.DB, taskID int64, manifest bench.GroundTruthManifest, renderedReport string) (bench.CampaignSnapshot, error) {
	out := bench.CampaignSnapshot{
		InScopeAuthorities:    map[string]bool{},
		ObservedRoutes:        map[string]bool{},
		CanonicalInputs:       map[string]bool{},
		ExecutedMatrixCells:   map[string]bool{},
		ScheduledIntents:      map[string]bool{},
		ExecutedProbes:        map[string]bool{},
		PersistedObservations: map[string]bool{},
		CandidateFindings:     map[string]bool{},
		VerifiedFindings:      map[string]bool{},
		RenderedReports:       map[string]bool{},
		SubmittedFindings:     []bench.SubmittedFinding{},
	}
	if pg == nil || taskID <= 0 {
		return out, fmt.Errorf("snapshot bridge requires a database and positive task id")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	var explorationID int64
	if err := pg.QueryRowContext(ctx, `SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil {
		return out, fmt.Errorf("read task exploration: %w", err)
	}

	type scoredBug struct {
		bug      bench.SeededBug
		class    string
		routeIDs map[int64]bool
		inputIDs map[int64]bool
	}
	bugs := make([]scoredBug, 0, len(manifest.SeededBugs))
	seenAuth := map[string]bool{}
	for _, bug := range manifest.SeededBugs {
		authority := strings.ToLower(strings.TrimSpace(bug.Authority))
		if authority != "" && !seenAuth[authority] {
			seenAuth[authority] = true
			allowed, err := pg.Assets().TaskAllowsHostAuthorized(taskID, authority)
			if err != nil {
				return out, fmt.Errorf("scope lookup for %q: %w", authority, err)
			}
			if allowed {
				out.InScopeAuthorities[authority] = true
			}
		}
		bugs = append(bugs, scoredBug{
			bug:      bug,
			class:    db.NormalizeIntentClass(bug.VulnClass),
			routeIDs: map[int64]bool{},
			inputIDs: map[int64]bool{},
		})
	}

	type canonicalRoute struct {
		ID           int64
		Authority    string
		Method       string
		PathTemplate string
		Key          string
	}
	routeByID := map[int64]canonicalRoute{}
	routesByKey := map[string]int64{}
	rrows, err := pg.QueryContext(ctx, `
SELECT id, authority, COALESCE(method,''), path_template FROM canonical_routes WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read canonical routes: %w", err)
	}
	for rrows.Next() {
		var r canonicalRoute
		if err := rrows.Scan(&r.ID, &r.Authority, &r.Method, &r.PathTemplate); err != nil {
			rrows.Close()
			return out, err
		}
		r.Method = strings.ToUpper(strings.TrimSpace(r.Method))
		r.Authority = strings.ToLower(strings.TrimSpace(r.Authority))
		r.Key = r.Method + " " + r.Authority + r.PathTemplate
		routeByID[r.ID] = r
		if r.Method != "" {
			routesByKey[r.Key] = r.ID
			out.ObservedRoutes[r.Key] = true
		}
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return out, err
	}
	rrows.Close()

	type canonicalInput struct {
		ID        int64
		RouteID   int64
		Location  string
		ParamName string
		Key       string
	}
	inputByID := map[int64]canonicalInput{}
	inputsByKey := map[string]int64{}
	irows, err := pg.QueryContext(ctx, `
SELECT id, route_id, location, param_name FROM canonical_inputs WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read canonical inputs: %w", err)
	}
	for irows.Next() {
		var in canonicalInput
		if err := irows.Scan(&in.ID, &in.RouteID, &in.Location, &in.ParamName); err != nil {
			irows.Close()
			return out, err
		}
		r, ok := routeByID[in.RouteID]
		if ok {
			in.Key = r.Key + "|" + in.Location + "|" + in.ParamName
			inputsByKey[in.Key] = in.ID
			out.CanonicalInputs[in.Key] = true
		}
		inputByID[in.ID] = in
	}
	if err := irows.Err(); err != nil {
		irows.Close()
		return out, err
	}
	irows.Close()

	for i := range bugs {
		if id := routesByKey[bugs[i].bug.RouteKey()]; id > 0 {
			bugs[i].routeIDs[id] = true
		}
		if id := inputsByKey[bugs[i].bug.InputKey()]; id > 0 {
			bugs[i].inputIDs[id] = true
		}
	}

	mrows, err := pg.QueryContext(ctx, `
SELECT r.id, r.authority, COALESCE(r.method,''), r.path_template, c.relation
FROM auth_matrix_cells c JOIN canonical_routes r ON r.id=c.route_id
WHERE c.task_id=$1
  AND (c.verdict <> 'untested' OR btrim(c.probe_exchange_id) <> '' OR c.probe_status > 0)
ORDER BY r.id, c.id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read executed matrix cells: %w", err)
	}
	for mrows.Next() {
		var routeID int64
		var authority, method, pathTemplate, relation string
		if err := mrows.Scan(&routeID, &authority, &method, &pathTemplate, &relation); err != nil {
			mrows.Close()
			return out, err
		}
		key := strings.ToUpper(strings.TrimSpace(method)) + " " + strings.ToLower(strings.TrimSpace(authority)) + pathTemplate
		out.ExecutedMatrixCells[key+"|"+relation] = true
	}
	if err := mrows.Err(); err != nil {
		mrows.Close()
		return out, err
	}
	mrows.Close()

	type hypothesisRow struct {
		ID              int64
		ParentIntentID  int64
		ClaimedIntentID int64
		RouteID         int64
		InputID         int64
		VulnClass       string
		State           string
	}
	var hypotheses []hypothesisRow
	hrows, err := pg.QueryContext(ctx, `
SELECT id, COALESCE(parent_intent_id,0), COALESCE(claimed_intent_id,0), COALESCE(route_id,0),
       COALESCE(input_id,0), COALESCE(vuln_class,''), COALESCE(state,'')
FROM hypotheses WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read hypotheses: %w", err)
	}
	for hrows.Next() {
		var h hypothesisRow
		if err := hrows.Scan(&h.ID, &h.ParentIntentID, &h.ClaimedIntentID, &h.RouteID, &h.InputID, &h.VulnClass, &h.State); err != nil {
			hrows.Close()
			return out, err
		}
		hypotheses = append(hypotheses, h)
	}
	if err := hrows.Err(); err != nil {
		hrows.Close()
		return out, err
	}
	hrows.Close()

	type intentRow struct {
		ID        int64
		RouteID   int64
		InputID   int64
		VulnClass string
		State     string
	}
	intents := map[int64]*intentRow{}
	nrows, err := pg.QueryContext(ctx, `
SELECT id, payload, state FROM exploration_nodes
WHERE exploration_id=$1 AND kind='intent' ORDER BY id`, explorationID)
	if err != nil {
		return out, fmt.Errorf("read intent nodes: %w", err)
	}
	for nrows.Next() {
		var id int64
		var payload []byte
		var state string
		if err := nrows.Scan(&id, &payload, &state); err != nil {
			nrows.Close()
			return out, err
		}
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(payload, &raw)
		intents[id] = &intentRow{
			ID:        id,
			RouteID:   campaignPayloadInt64(raw["route_id"]),
			InputID:   campaignPayloadInt64(raw["input_id"]),
			VulnClass: campaignPayloadString(raw["vuln_class"]),
			State:     state,
		}
	}
	if err := nrows.Err(); err != nil {
		nrows.Close()
		return out, err
	}
	nrows.Close()

	matchCoordinates := func(routeID, inputID int64, class string, bug scoredBug) bool {
		if routeID <= 0 && inputID <= 0 {
			return false
		}
		if class == "" || db.NormalizeIntentClass(class) != bug.class {
			return false
		}
		if routeID > 0 && !bug.routeIDs[routeID] {
			return false
		}
		if inputID > 0 && !bug.inputIDs[inputID] {
			return false
		}
		return true
	}
	intentMatches := map[int64]map[string]bool{}
	markIntent := func(intentID int64, bug scoredBug) {
		if intentID <= 0 {
			return
		}
		it, ok := intents[intentID]
		if !ok || it.State == "deleted" {
			return
		}
		if intentMatches[intentID] == nil {
			intentMatches[intentID] = map[string]bool{}
		}
		intentMatches[intentID][bug.bug.ID] = true
		out.ScheduledIntents[bug.bug.ID] = true
	}
	for _, h := range hypotheses {
		for i := range bugs {
			if !matchCoordinates(h.RouteID, h.InputID, h.VulnClass, bugs[i]) {
				continue
			}
			markIntent(h.ParentIntentID, bugs[i])
			markIntent(h.ClaimedIntentID, bugs[i])
		}
	}
	for _, it := range intents {
		if it.State == "deleted" {
			continue
		}
		for i := range bugs {
			if matchCoordinates(it.RouteID, it.InputID, it.VulnClass, bugs[i]) {
				markIntent(it.ID, bugs[i])
			}
		}
	}

	type observationRow struct {
		IntentID int64
		RouteKey string
		Status   int
		BodyHash string
	}
	observations := map[string]map[string][]observationRow{} // bugID -> routeKey -> rows
	orows, err := pg.QueryContext(ctx, `
SELECT COALESCE(intent_id,0), COALESCE(host,''), COALESCE(method,''), COALESCE(url_template,''),
       status, COALESCE(body_hash,'')
FROM observations WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read observations: %w", err)
	}
	for orows.Next() {
		var intentID int64
		var host, method, template, bodyHash string
		var status int
		if err := orows.Scan(&intentID, &host, &method, &template, &status, &bodyHash); err != nil {
			orows.Close()
			return out, err
		}
		matchedBugs := intentMatches[intentID]
		if len(matchedBugs) == 0 {
			continue
		}
		key := strings.ToUpper(strings.TrimSpace(method)) + " " + strings.ToLower(strings.TrimSpace(host)) + template
		for bugID := range matchedBugs {
			if observations[bugID] == nil {
				observations[bugID] = map[string][]observationRow{}
			}
			observations[bugID][key] = append(observations[bugID][key], observationRow{
				IntentID: intentID, RouteKey: key, Status: status, BodyHash: bodyHash,
			})
		}
	}
	if err := orows.Err(); err != nil {
		orows.Close()
		return out, err
	}
	orows.Close()
	for i := range bugs {
		bugRouteKeys := map[string]bool{}
		for rid := range bugs[i].routeIDs {
			if r, ok := routeByID[rid]; ok {
				bugRouteKeys[r.Key] = true
			}
		}
		for routeKey, rows := range observations[bugs[i].bug.ID] {
			// The observation route must be the bug route, not merely the
			// same intent's baseline on another route.
			if !bugRouteKeys[routeKey] {
				continue
			}
			for _, o := range rows {
				if o.IntentID <= 0 || o.Status <= 0 {
					continue
				}
				out.ExecutedProbes[bugs[i].bug.ID] = true
				if strings.TrimSpace(o.BodyHash) != "" {
					out.PersistedObservations[bugs[i].bug.ID] = true
				}
			}
		}
	}

	type findingRow struct {
		ID, NodeID      int64
		VulnClass, Name string
		Status          string
		Verification    string
		POE             int
		Report          string
	}
	var findings []findingRow
	frows, err := pg.QueryContext(ctx, `
SELECT id, COALESCE(node_id,0), COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(status,''),
       COALESCE(verification_status,''), COALESCE(poe_level,0), COALESCE(report,'')
FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return out, fmt.Errorf("read findings: %w", err)
	}
	for frows.Next() {
		var f findingRow
		if err := frows.Scan(&f.ID, &f.NodeID, &f.VulnClass, &f.Name, &f.Status, &f.Verification, &f.POE, &f.Report); err != nil {
			frows.Close()
			return out, err
		}
		findings = append(findings, f)
	}
	if err := frows.Err(); err != nil {
		frows.Close()
		return out, err
	}
	frows.Close()
	findingsByNode := map[int64]findingRow{}
	for _, f := range findings {
		if f.NodeID > 0 {
			findingsByNode[f.NodeID] = f
		}
	}
	findingIntents := map[int64][]int64{}
	erows, err := pg.QueryContext(ctx, `
SELECT dst_id, src_id FROM exploration_edges
WHERE exploration_id=$1 AND rel=$2 ORDER BY src_id, dst_id`, explorationID, db.RelYields)
	if err != nil {
		return out, fmt.Errorf("read finding intent edges: %w", err)
	}
	for erows.Next() {
		var dstID, srcID int64
		if err := erows.Scan(&dstID, &srcID); err != nil {
			erows.Close()
			return out, err
		}
		if _, ok := findingsByNode[dstID]; ok {
			findingIntents[dstID] = append(findingIntents[dstID], srcID)
		}
	}
	if err := erows.Err(); err != nil {
		erows.Close()
		return out, err
	}
	erows.Close()

	// R-07: SubmittedFinding must carry the observed privilege relation and
	// proof modality so precision checks can enforce the manifest's requirements.
	// Relation comes from the persisted auth-matrix cell bound to the intent;
	// modality is classified from the persisted proof/baseline exchanges.
	intentRelation := map[int64]string{}
	rrows, err = pg.QueryContext(ctx, `
SELECT COALESCE(intent_id,0), relation FROM auth_matrix_cells
WHERE task_id=$1 AND intent_id IS NOT NULL AND relation <> ''
ORDER BY updated_at DESC, id DESC`, taskID)
	if err != nil {
		return out, fmt.Errorf("read intent relations: %w", err)
	}
	for rrows.Next() {
		var intentID int64
		var relation string
		if err := rrows.Scan(&intentID, &relation); err != nil {
			rrows.Close()
			return out, err
		}
		if _, exists := intentRelation[intentID]; !exists {
			intentRelation[intentID] = strings.TrimSpace(relation)
		}
	}
	if err := rrows.Err(); err != nil {
		rrows.Close()
		return out, err
	}
	rrows.Close()

	gateOK := report.Gate(renderedReport).OK()
	// A finding's coordinates come from its matched intent's hypothesis first,
	// then from the structured intent payload. This is the same route/input
	// graph the scheduled-intent check used, not a re-derivation from the manifest.
	type coordinate struct{ routeID, inputID int64 }
	intentCoordinate := map[int64]coordinate{}
	for _, h := range hypotheses {
		if h.RouteID <= 0 || h.InputID <= 0 {
			continue
		}
		c := coordinate{routeID: h.RouteID, inputID: h.InputID}
		for _, intentID := range []int64{h.ParentIntentID, h.ClaimedIntentID} {
			if intentID > 0 {
				if _, exists := intentCoordinate[intentID]; !exists {
					intentCoordinate[intentID] = c
				}
			}
		}
	}
	for id, it := range intents {
		if it.RouteID > 0 && it.InputID > 0 {
			if _, exists := intentCoordinate[id]; !exists {
				intentCoordinate[id] = coordinate{routeID: it.RouteID, inputID: it.InputID}
			}
		}
	}
	for _, f := range findings {
		matched := map[string]bool{}
		for _, intentID := range findingIntents[f.NodeID] {
			for bugID := range intentMatches[intentID] {
				matched[bugID] = true
			}
		}
		verified := strings.EqualFold(strings.TrimSpace(f.Verification), db.VerificationVerified) && f.POE >= verificationMinPOE
		delivered := gateOK && strings.TrimSpace(f.Report) != "" && db.DeliverableFindingStatus(f.Status) &&
			f.Name != "" && strings.Contains(renderedReport, f.Name)
		for bugID := range matched {
			out.CandidateFindings[bugID] = true
			if verified {
				out.VerifiedFindings[bugID] = true
			}
			if delivered {
				out.RenderedReports[bugID] = true
			}
		}
		sub := bench.SubmittedFinding{VulnClass: f.VulnClass, Verified: verified, DeliverableReport: delivered}
		// Use the first linked intent (ordered by edge query) that has both
		// canonical coordinates. It must be an actual recorded route/input, not
		// one synthesized from the ground-truth manifest. Its recorded matrix
		// relation makes this a relation-proven submission (R-07).
		for _, intentID := range findingIntents[f.NodeID] {
			if c, ok := intentCoordinate[intentID]; ok {
				if r, rok := routeByID[c.routeID]; rok {
					sub.Authority = r.Authority
					sub.Method = r.Method
					sub.PathTemplate = r.PathTemplate
				}
				if in, iok := inputByID[c.inputID]; iok {
					sub.ParamLocation = in.Location
					sub.ParamName = in.ParamName
				}
				sub.Relation = intentRelation[intentID]
				break
			}
		}
		sub.ProofModality = campaignProofModality(ctx, pg, f.ID)
		out.SubmittedFindings = append(out.SubmittedFindings, sub)
	}
	return out, nil
}

// campaignProofModality classifies the persisted proof exchange without
// trusting a free-form claim: a 3xx Location exchange is header proof, a proof
// response whose body hash differs from its baseline is body proof, and a
// matching response proved against a different principal is differential.
// Missing proof/baseline bindings stay unclassified so they cannot satisfy a
// required proof modality.
func campaignProofModality(ctx context.Context, pg *db.DB, findingID int64) string {
	tr, err := pg.GetFindingTraffic(ctx, findingID)
	if err != nil || tr == nil || len(tr.Bindings) == 0 {
		return ""
	}
	var proof, baseline *db.FindingTrafficBinding
	for i := range tr.Bindings {
		b := &tr.Bindings[i]
		switch strings.ToLower(strings.TrimSpace(b.Role)) {
		case "proof":
			if proof == nil {
				proof = b
			}
		case "baseline":
			if baseline == nil {
				baseline = b
			}
		}
	}
	if proof == nil || baseline == nil {
		return ""
	}
	head := strings.ToLower(strings.ReplaceAll(proof.Snapshot.RespHead, "\r\n", "\n"))
	if proof.Snapshot.Status >= 300 && proof.Snapshot.Status < 400 && strings.Contains("\n"+head, "\nlocation:") {
		return "header"
	}
	// A different access outcome (e.g. 200 vs absent-object 404 or 401) is
	// differential proof. Same-status responses are body proof only when the
	// body hash differs from the baseline (e.g. role member -> admin).
	if proof.Snapshot.Status != baseline.Snapshot.Status {
		return "differential"
	}
	if proof.Snapshot.RespHash != "" && baseline.Snapshot.RespHash != "" && proof.Snapshot.RespHash != baseline.Snapshot.RespHash {
		return "body"
	}
	return "differential"
}

func campaignPayloadInt64(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		var out int64
		_, _ = fmt.Sscan(strings.TrimSpace(s), &out)
		return out
	}
	return 0
}

func campaignPayloadString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	return ""
}
