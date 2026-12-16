package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// TaskSummary is the read-only row shape list_tasks returns.
type TaskSummary struct {
	ID          string    `json:"id"`
	Name        string    `json:"name,omitempty"`
	Description string    `json:"description"`
	Status      string    `json:"status"`
	CreatedAt   time.Time `json:"created_at"`
}

// TaskDetail is get_task's shape.
type TaskDetail struct {
	TaskSummary
	Goal          string     `json:"goal"`
	CategoryName  string     `json:"category_name,omitempty"`
	CompletedAt   *time.Time `json:"completed_at,omitempty"`
	FindingsCount int        `json:"findings_count"`
}

// FindingSummary is one confirmed finding of a task.
type FindingSummary struct {
	ID        int64     `json:"id"`
	Summary   string    `json:"summary"`
	Severity  string    `json:"severity,omitempty"`
	State     string    `json:"state,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// CompanySummary is one company in the asset model.
type CompanySummary struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// CategorySummary is one task category.
type CategorySummary struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

// ProfileSummary is a configured LLM profile. It deliberately carries no
// credential material, not even the key hint.
type ProfileSummary struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Format    string `json:"format"`
	Model     string `json:"model"`
	IsDefault bool   `json:"is_default"`
}

// TaskControl is the result of pausing or resuming a task.
type TaskControl struct {
	ID     string `json:"id"`
	Paused bool   `json:"paused"`
	Status string `json:"status"`
}

// HintResult reports a hint injected into a running task.
type HintResult struct {
	ID    string `json:"id"`
	Added bool   `json:"added"`
}

// EvidenceScreenshotRequest names either a bound finding evidence pair
// (FindingID + BindingID) or a raw traffic exchange (TrafficID) to render into
// a Caido Screenshot Mode PNG.
type EvidenceScreenshotRequest struct {
	FindingID        int64            `json:"finding_id,omitempty"`
	BindingID        int64            `json:"binding_id,omitempty"`
	TrafficID        string           `json:"traffic_id,omitempty"`
	Layout           string           `json:"layout,omitempty"`             // side_by_side | stacked
	WidthMode        string           `json:"width_mode,omitempty"`         // full | a4 | letter | pixel
	Width            int              `json:"width,omitempty"`              // custom width when width_mode=pixel
	HeadersToHide    []string         `json:"headers_to_hide,omitempty"`    // header names (or !Header to force-show)
	UseDefaultHidden *bool            `json:"use_default_hidden,omitempty"` // default true
	Redact           bool             `json:"redact,omitempty"`             // quick-blur sensitive auth/cookie/API-key headers
	RedactMode       string           `json:"redact_mode,omitempty"`        // blur | opaque | replace
	Highlights       []string         `json:"highlight,omitempty"`          // shorthand highlight markers
	HighlightRules   []map[string]any `json:"highlight_rules,omitempty"`    // full Caido highlight rules
	RedactionRules   []map[string]any `json:"redaction_rules,omitempty"`    // full Caido redaction rules
	ShowTimestamp    bool             `json:"show_timestamp,omitempty"`
	ShowResponseInfo *bool            `json:"show_response_info,omitempty"` // default true
	PrettyJSON       bool             `json:"pretty_json,omitempty"`
}

// EvidenceScreenshotter is an optional Backend capability for rendering HTTP
// request/response pairs as shareable inline PNG evidence screenshots.
type EvidenceScreenshotter interface {
	RenderEvidenceScreenshot(ctx context.Context, req EvidenceScreenshotRequest) (png []byte, meta map[string]any, err error)
}

func evidenceScreenshotTool() tool {
	return tool{
		name:        "screenshot_evidence",
		description: "Render a captured HTTP request/response pair (finding_id+binding_id or traffic_id) into a pixel-faithful Caido Screenshot Mode 2x retina PNG (CodeMirror line numbers, Caido HTTP syntax colors, URL bar, hidden noise headers, blur/opaque/replace redactions, highlight/rectangle marks, tight crop) returned inline.",
		scope:       ScopeEvidenceRead, // IN-7: dedicated scope, never plain read
		schema: objectSchema(
			`"finding_id":{"type":"integer","description":"Standalone finding ID (pair with binding_id; omit when using traffic_id)"}` +
				`,"binding_id":{"type":"integer","description":"Traffic binding ID on the finding (optional; defaults to first proof binding)"}` +
				`,"traffic_id":{"type":"string","description":"Raw captured traffic exchange ID (alternative to finding_id)"}` +
				`,"layout":{"type":"string","enum":["side_by_side","stacked"],"description":"Side by Side (default) or Stacked"}` +
				`,"width_mode":{"type":"string","enum":["full","a4","letter","pixel"],"description":"Content width preset: full (1280px, default), a4 (595px), letter (612px), or pixel"}` +
				`,"width":{"type":"integer","description":"Viewport width in px when width_mode=pixel (480..1920)"}` +
				`,"headers_to_hide":{"type":"array","items":{"type":"string"},"description":"Header names to hide (prefix with ! to force-show)"}` +
				`,"redact":{"type":"boolean","description":"Blur/redact Authorization, Cookie, Set-Cookie, and API-key header values (default true)"}` +
				`,"redact_mode":{"type":"string","enum":["blur","opaque","replace","off"],"description":"Redaction style (default blur); off disables redaction"}` +
				`,"highlight":{"type":"array","items":{"type":"string"},"description":"Proof markers to highlight inside headers and bodies"}` +
				`,"show_timestamp":{"type":"boolean","description":"Show capture timestamp in footer (default false)"}` +
				`,"pretty_json":{"type":"boolean","description":"Pretty-print JSON bodies (default false, raw HTTP like Caido)"}`,
		),
		run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
			ss, ok := b.(EvidenceScreenshotter)
			if !ok {
				return nil, fmt.Errorf("evidence screenshots are not supported by this backend")
			}
			var in EvidenceScreenshotRequest
			if len(args) > 0 {
				if err := json.Unmarshal(args, &in); err != nil {
					return nil, fmt.Errorf("invalid screenshot_evidence arguments")
				}
				// IN-7: Redact defaults TRUE. The bool field cannot distinguish
				// "absent" from "false", so presence in the raw arguments
				// decides: omitted → redact; explicit false → honoured (the
				// caller already holds the dedicated evidence_read scope).
				var rawArgs map[string]json.RawMessage
				if err := json.Unmarshal(args, &rawArgs); err == nil {
					if _, present := rawArgs["redact"]; !present {
						in.Redact = true
					} else if !in.Redact && strings.TrimSpace(in.RedactMode) == "" {
						// Explicit redact:false with no style: encode the opt-out
						// as mode "off" so Normalize's omitted-mode secure default
						// (redact on, GD-16) cannot override the caller's choice.
						in.RedactMode = "off"
					}
				} else {
					in.Redact = true
				}
			} else {
				in.Redact = true
			}
			if in.FindingID <= 0 && strings.TrimSpace(in.TrafficID) == "" {
				return nil, fmt.Errorf("either finding_id or traffic_id is required")
			}
			png, meta, err := ss.RenderEvidenceScreenshot(ctx, in)
			if err != nil {
				return nil, err
			}
			return imageAndTextResult(png, meta)
		},
	}
}

// SpawnRequest is one task-creation request from an external agent.
type SpawnRequest struct {
	Description string `json:"description"`
	Goal        string `json:"goal"`
	Name        string `json:"name,omitempty"`
	CategoryID  int64  `json:"category_id,omitempty"`
}

// SpawnResult identifies the task that was created.
type SpawnResult struct {
	ID     string `json:"id"`
	Name   string `json:"name,omitempty"`
	Status string `json:"status"`
}

// Backend is the data surface the tools read. It is implemented by the server
// package; keeping it an interface is what lets the protocol be tested alone.
type Backend interface {
	ListTasks(ctx context.Context) ([]TaskSummary, error)
	GetTask(ctx context.Context, id string) (TaskDetail, error)
	ListTaskFindings(ctx context.Context, taskID string, limit int) ([]FindingSummary, error)
	ListCompanies(ctx context.Context) ([]CompanySummary, error)
	ListTaskCategories(ctx context.Context) ([]CategorySummary, error)
	ListLLMProfiles(ctx context.Context) ([]ProfileSummary, error)

	PauseTask(ctx context.Context, id string) (TaskControl, error)
	ResumeTask(ctx context.Context, id string) (TaskControl, error)
	AddTaskHint(ctx context.Context, id, text string) (HintResult, error)
	SpawnTask(ctx context.Context, req SpawnRequest) (SpawnResult, error)
}

// tool is one registered MCP tool.
type tool struct {
	name        string
	description string
	scope       Scope
	schema      json.RawMessage
	run         func(ctx context.Context, b Backend, args json.RawMessage) (any, error)
}

const maxFindingsLimit = 200

func objectSchema(props string, required ...string) json.RawMessage {
	req := "[]"
	if len(required) > 0 {
		b, _ := json.Marshal(required)
		req = string(b)
	}
	return json.RawMessage(fmt.Sprintf(`{"type":"object","properties":{%s},"required":%s,"additionalProperties":false}`, props, req))
}

func readTools() []tool {
	return []tool{
		{
			name:        "list_tasks",
			description: "List Obsidra tasks (pentest engagements) with their id, description, status and creation time.",
			scope:       ScopeRead,
			schema:      objectSchema(""),
			run: func(ctx context.Context, b Backend, _ json.RawMessage) (any, error) {
				return b.ListTasks(ctx)
			},
		},
		{
			name:        "get_task",
			description: "Read one task by id, including its goal, status and number of confirmed findings.",
			scope:       ScopeRead,
			schema:      objectSchema(`"id":{"type":"string","description":"Task id from list_tasks"}`, "id"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					ID string `json:"id"`
				}
				if err := json.Unmarshal(args, &in); err != nil || in.ID == "" {
					return nil, fmt.Errorf("id is required")
				}
				return b.GetTask(ctx, in.ID)
			},
		},
		{
			name:        "list_task_findings",
			description: "List the confirmed findings recorded on a task, newest first.",
			scope:       ScopeRead,
			schema:      objectSchema(`"task_id":{"type":"string","description":"Task id"},"limit":{"type":"integer","minimum":1,"maximum":200,"description":"Maximum findings to return, default 50"}`, "task_id"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					TaskID string `json:"task_id"`
					Limit  int    `json:"limit"`
				}
				if err := json.Unmarshal(args, &in); err != nil || in.TaskID == "" {
					return nil, fmt.Errorf("task_id is required")
				}
				limit := in.Limit
				if limit <= 0 {
					limit = 50
				}
				if limit > maxFindingsLimit {
					limit = maxFindingsLimit
				}
				return b.ListTaskFindings(ctx, in.TaskID, limit)
			},
		},
		{
			name:        "list_companies",
			description: "List companies in the asset model, which group task scopes and assets.",
			scope:       ScopeRead,
			schema:      objectSchema(""),
			run: func(ctx context.Context, b Backend, _ json.RawMessage) (any, error) {
				return b.ListCompanies(ctx)
			},
		},
		{
			name:        "list_task_categories",
			description: "List the task categories tasks can be grouped into.",
			scope:       ScopeRead,
			schema:      objectSchema(""),
			run: func(ctx context.Context, b Backend, _ json.RawMessage) (any, error) {
				return b.ListTaskCategories(ctx)
			},
		},
		{
			name:        "pause_task",
			description: "Pause a running task: its planner and workers stop, and it can be resumed later.",
			scope:       ScopeTaskControl,
			schema:      objectSchema(`"task_id":{"type":"string","description":"Task id"}`, "task_id"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					TaskID string `json:"task_id"`
				}
				if err := json.Unmarshal(args, &in); err != nil || in.TaskID == "" {
					return nil, fmt.Errorf("task_id is required")
				}
				return b.PauseTask(ctx, in.TaskID)
			},
		},
		{
			name:        "resume_task",
			description: "Resume a paused task. A task that is not running in this process cannot be controlled.",
			scope:       ScopeTaskControl,
			schema:      objectSchema(`"task_id":{"type":"string","description":"Task id"}`, "task_id"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					TaskID string `json:"task_id"`
				}
				if err := json.Unmarshal(args, &in); err != nil || in.TaskID == "" {
					return nil, fmt.Errorf("task_id is required")
				}
				return b.ResumeTask(ctx, in.TaskID)
			},
		},
		{
			name:        "add_task_hint",
			description: "Inject one strategic hint into a running task; its planner reads it when generating the next round of intents.",
			scope:       ScopeTaskControl,
			schema:      objectSchema(`"task_id":{"type":"string","description":"Task id"},"text":{"type":"string","description":"Hint content"}`, "task_id", "text"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					TaskID string `json:"task_id"`
					Text   string `json:"text"`
				}
				if err := json.Unmarshal(args, &in); err != nil || in.TaskID == "" {
					return nil, fmt.Errorf("task_id is required")
				}
				if in.Text == "" {
					return nil, fmt.Errorf("text is required")
				}
				return b.AddTaskHint(ctx, in.TaskID, in.Text)
			},
		},
		{
			name:        "spawn_task",
			description: "Create and start a new task (engagement) with a description and a goal. Use it to fan out work from an external agent; the task runs under this instance's own agents.",
			scope:       ScopeTaskCreate,
			schema:      objectSchema(`"description":{"type":"string","description":"What the task covers, e.g. the target and surface"},"goal":{"type":"string","description":"What a successful task proves"},"name":{"type":"string","description":"Optional short task name"},"category_id":{"type":"integer","description":"Optional existing task category id"}`, "description", "goal"),
			run: func(ctx context.Context, b Backend, args json.RawMessage) (any, error) {
				var in struct {
					Description string `json:"description"`
					Goal        string `json:"goal"`
					Name        string `json:"name"`
					CategoryID  int64  `json:"category_id"`
				}
				if err := json.Unmarshal(args, &in); err != nil {
					return nil, fmt.Errorf("invalid arguments")
				}
				if strings.TrimSpace(in.Description) == "" || strings.TrimSpace(in.Goal) == "" {
					return nil, fmt.Errorf("description and goal are required")
				}
				return b.SpawnTask(ctx, SpawnRequest{
					Description: in.Description, Goal: in.Goal,
					Name: in.Name, CategoryID: in.CategoryID,
				})
			},
		},
		{
			name:        "list_llm_profiles",
			description: "List the configured LLM profiles (id, name, format, model, default flag). Never includes credentials.",
			scope:       ScopeRead,
			schema:      objectSchema(""),
			run: func(ctx context.Context, b Backend, _ json.RawMessage) (any, error) {
				return b.ListLLMProfiles(ctx)
			},
		},
	}
}
