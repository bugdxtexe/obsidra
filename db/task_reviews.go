package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ToolBloatStat summarizes one tool's contribution to steps and context bytes.
type ToolBloatStat struct {
	Tool             string `json:"tool"`
	Calls            int    `json:"calls"`
	TotalResultBytes int64  `json:"total_result_bytes"`
	AvgResultBytes   int64  `json:"avg_result_bytes"`
}

// FactoryMetrics is the deterministic post-run self-debugging scorecard for a task:
// exact step allocation (at_target vs analysis vs wait vs paperwork), token re-read
// economics (steps × context), blocked-unverified recall gaps, and top context-bloat tools.
type FactoryMetrics struct {
	AtTargetSteps          int             `json:"at_target_steps"`
	AnalysisSteps          int             `json:"analysis_steps"`
	WaitSteps              int             `json:"wait_steps"`
	PaperworkSteps         int             `json:"paperwork_steps"`
	TotalToolSteps         int             `json:"total_tool_steps"`
	TargetStepRatio        float64         `json:"target_step_ratio"`
	LLMCalls               int             `json:"llm_calls"`
	TotalInputTokens       int64           `json:"total_input_tokens"`
	TotalOutputTokens      int64           `json:"total_output_tokens"`
	InputTokenSharePct     float64         `json:"input_token_share_pct"`
	AvgContextTokens       int64           `json:"avg_context_tokens"`
	MaxContextTokens       int64           `json:"max_context_tokens"`
	InputTokensPerTarget   int64           `json:"input_tokens_per_target_step"`
	BlockedUnverifiedCount int             `json:"blocked_unverified_intents"`
	TopContextBloatTools   []ToolBloatStat `json:"top_context_bloat_tools,omitempty"`
}

// TaskReview is the deterministic settlement audit of a task: what existed when
// it stopped plus self-debugging factory telemetry, built from the store, never from a model.
type TaskReview struct {
	TaskID             int64          `json:"task_id"`
	Status             string         `json:"status"`
	OpenGoals          int            `json:"open_goals"`
	MetGoals           int            `json:"met_goals"`
	ConfirmedFacts     int            `json:"confirmed_facts"`
	QualifyingFindings int            `json:"qualifying_findings"`
	FalsePositives     int            `json:"false_positives"`
	FactoryMetrics     FactoryMetrics `json:"factory_metrics"`
	ReviewedAt         time.Time      `json:"reviewed_at"`
}

// Step bucket constants for ClassifyToolStep.
const (
	StepBucketAtTarget  = "at_target"
	StepBucketAnalysis  = "analysis"
	StepBucketWait      = "wait"
	StepBucketPaperwork = "paperwork"
)

var (
	bashTargetPattern = regexp.MustCompile(`(?i)\b(?:curl|wget|httpx|ffuf|nuclei|nmap|katana|sqlmap|gobuster|feroxbuster|nikto|dalfox|interactsh|nc|ncat|openssl\s+s_client|dig|host|nslookup|subfinder|amass|dnsx|naabu|gau|waybackurls)\b|https?://|urllib|requests\.(?:get|post|put|patch|delete|request|Session)|aiohttp|http\.client|fetch\(`)
	bashWaitPattern   = regexp.MustCompile(`(?i)\bsleep\s+\d+`)
)

// ClassifyToolStep deterministically buckets one tool invocation into
// at_target, analysis, wait, or paperwork. For Bash calls it inspects the actual
// command summary so local grep/jq/python-parsing and sleeps are never miscounted
// as touching the target.
func ClassifyToolStep(tool, summary string) string {
	t := strings.TrimSpace(tool)
	switch t {
	case "Bash":
		if bashWaitPattern.MatchString(summary) && !bashTargetPattern.MatchString(summary) {
			return StepBucketWait
		}
		if bashTargetPattern.MatchString(summary) {
			return StepBucketAtTarget
		}
		return StepBucketAnalysis
	case "browser_session", "oob_create", "recon_run", "obsidra_test_account", "js_depconf_check":
		return StepBucketAtTarget
	case "oob_hits":
		if strings.Contains(summary, "wait_seconds") {
			return StepBucketWait
		}
		return StepBucketAnalysis
	case "traffic_search", "traffic_get", "traffic_blob",
		"js_pipeline", "js_inventory", "js_read", "js_search", "js_deep_analyze",
		"Read", "Grep", "Glob", "analyze_image", "service_intel":
		return StepBucketAnalysis
	default:
		return StepBucketPaperwork
	}
}

// ComputeFactoryMetrics computes step allocation, token economics, blocked recall
// gaps, and top context-bloat tools directly from Postgres activity and llm_usage.
func (d *DB) ComputeFactoryMetrics(ctx context.Context, taskID, expID int64) FactoryMetrics {
	var m FactoryMetrics
	if d == nil || taskID <= 0 {
		return m
	}

	// 1. Classify every tool_use row and measure tool_result byte bloat.
	if expID > 0 {
		rows, err := d.QueryContext(ctx, `
SELECT kind, COALESCE(tool, ''), COALESCE(summary, ''), COALESCE(octet_length(detail::text), 0)
FROM activity
WHERE exploration_id = $1 AND kind IN ('tool_use', 'tool_result') AND COALESCE(tool, '') <> ''`, expID)
		if err == nil {
			bloat := map[string]*ToolBloatStat{}
			for rows.Next() {
				var kind, tool, summary string
				var detailBytes int64
				if rows.Scan(&kind, &tool, &summary, &detailBytes) != nil {
					continue
				}
				if kind == "tool_use" {
					m.TotalToolSteps++
					switch ClassifyToolStep(tool, summary) {
					case StepBucketAtTarget:
						m.AtTargetSteps++
					case StepBucketAnalysis:
						m.AnalysisSteps++
					case StepBucketWait:
						m.WaitSteps++
					default:
						m.PaperworkSteps++
					}
					st := bloat[tool]
					if st == nil {
						st = &ToolBloatStat{Tool: tool}
						bloat[tool] = st
					}
					st.Calls++
				} else if kind == "tool_result" {
					st := bloat[tool]
					if st == nil {
						st = &ToolBloatStat{Tool: tool}
						bloat[tool] = st
					}
					n := detailBytes
					if int64(len(summary)) > n {
						n = int64(len(summary))
					}
					st.TotalResultBytes += n
				}
			}
			rows.Close()
			if m.TotalToolSteps > 0 {
				m.TargetStepRatio = math.Round(float64(m.AtTargetSteps)*1000.0/float64(m.TotalToolSteps)) / 1000.0
			}
			stats := make([]ToolBloatStat, 0, len(bloat))
			for _, st := range bloat {
				if st.Calls > 0 {
					st.AvgResultBytes = st.TotalResultBytes / int64(st.Calls)
				}
				stats = append(stats, *st)
			}
			sort.Slice(stats, func(i, j int) bool {
				if stats[i].TotalResultBytes != stats[j].TotalResultBytes {
					return stats[i].TotalResultBytes > stats[j].TotalResultBytes
				}
				return stats[i].Calls > stats[j].Calls
			})
			if len(stats) > 10 {
				stats = stats[:10]
			}
			m.TopContextBloatTools = stats
		}

		// Blocked-unverified intents (blocked != covered recall gap).
		logDiscarded(fmt.Sprintf("TaskReview blocked-unverified count exploration_id=%d", expID), d.QueryRowContext(ctx, `
SELECT count(*) FROM exploration_nodes
WHERE exploration_id = $1 AND kind = 'intent'
  AND (state = 'blocked' OR COALESCE(payload->>'terminal_cause','') IN ('blocked','waf_blocked','auth_blocked','out_of_budget'))`, expID).Scan(&m.BlockedUnverifiedCount))
	}

	// 2. Token re-read economics from llm_usage.
	var calls int
	var inTok, outTok, avgIn, maxIn int64
	err := d.QueryRowContext(ctx, `
SELECT count(*),
       COALESCE(sum(input_tokens), 0),
       COALESCE(sum(output_tokens), 0),
       COALESCE(avg(input_tokens)::bigint, 0),
       COALESCE(max(input_tokens), 0)
FROM llm_usage WHERE task_id = $1`, fmt.Sprintf("%d", taskID)).Scan(&calls, &inTok, &outTok, &avgIn, &maxIn)
	if err == nil {
		m.LLMCalls = calls
		m.TotalInputTokens = inTok
		m.TotalOutputTokens = outTok
		m.AvgContextTokens = avgIn
		m.MaxContextTokens = maxIn
		if total := inTok + outTok; total > 0 {
			m.InputTokenSharePct = math.Round(float64(inTok)*1000.0/float64(total)) / 10.0
		}
		if m.AtTargetSteps > 0 {
			m.InputTokensPerTarget = inTok / int64(m.AtTargetSteps)
		}
	}

	return m
}

// BuildTaskReview counts the task's settled state and computes factory telemetry. It does not write.
func (d *DB) BuildTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	var r TaskReview
	var expID int64
	r.TaskID = taskID
	err := d.QueryRowContext(ctx, `
SELECT t.status, COALESCE(t.exploration_id, 0),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='open'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='met'),
  (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='fact' AND n.state='confirmed'),
  (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND COALESCE(f.status,'pending') <> 'false_positive'),
  (SELECT count(*) FROM findings f WHERE f.task_id=t.id AND COALESCE(f.status,'pending')='false_positive')
FROM tasks t WHERE t.id=$1`, taskID).Scan(&r.Status, &expID, &r.OpenGoals, &r.MetGoals, &r.ConfirmedFacts, &r.QualifyingFindings, &r.FalsePositives)
	if err == sql.ErrNoRows {
		return TaskReview{}, fmt.Errorf("task %d not found", taskID)
	}
	if err != nil {
		return TaskReview{}, err
	}
	r.FactoryMetrics = d.ComputeFactoryMetrics(ctx, taskID, expID)
	r.ReviewedAt = time.Now()
	return r, nil
}

// RecordTaskReview builds and upserts the review exactly once per settlement.
func (d *DB) RecordTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	r, err := d.BuildTaskReview(ctx, taskID)
	if err != nil {
		return TaskReview{}, err
	}
	metricsJSON, _ := json.Marshal(r.FactoryMetrics)
	_, err = d.ExecContext(ctx, `
INSERT INTO task_reviews(task_id, status, open_goals, met_goals, confirmed_facts, qualifying_findings, false_positives, factory_metrics, reviewed_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,now())
ON CONFLICT (task_id) DO UPDATE SET status=EXCLUDED.status, open_goals=EXCLUDED.open_goals,
  met_goals=EXCLUDED.met_goals, confirmed_facts=EXCLUDED.confirmed_facts,
  qualifying_findings=EXCLUDED.qualifying_findings, false_positives=EXCLUDED.false_positives,
  factory_metrics=EXCLUDED.factory_metrics,
  reviewed_at=now()`, taskID, r.Status, r.OpenGoals, r.MetGoals, r.ConfirmedFacts, r.QualifyingFindings, r.FalsePositives, string(metricsJSON))
	if err != nil {
		return TaskReview{}, err
	}
	return d.GetTaskReview(ctx, taskID)
}

// GetTaskReview returns the recorded review, or ErrNoRows when settlement never
// recorded one (a task that is still running, or one deleted before review).
func (d *DB) GetTaskReview(ctx context.Context, taskID int64) (TaskReview, error) {
	var r TaskReview
	var metricsRaw []byte
	r.TaskID = taskID
	err := d.QueryRowContext(ctx, `SELECT status, open_goals, met_goals, confirmed_facts,
qualifying_findings, false_positives, COALESCE(factory_metrics, '{}'::jsonb), reviewed_at FROM task_reviews WHERE task_id=$1`, taskID).
		Scan(&r.Status, &r.OpenGoals, &r.MetGoals, &r.ConfirmedFacts, &r.QualifyingFindings, &r.FalsePositives, &metricsRaw, &r.ReviewedAt)
	if err == nil && len(metricsRaw) > 0 {
		logDiscarded(fmt.Sprintf("GetTaskReview factory_metrics task_id=%d", taskID), json.Unmarshal(metricsRaw, &r.FactoryMetrics))
	}
	return r, err
}
