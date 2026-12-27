package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/browser"
	"obsidra/runctx"
)

const raceProbeToolName = "race_probe"

const raceProbeDescription = "Bounded race and workflow executor over the task-scoped HTTP workbench. burst sends requests concurrently behind a shared start barrier (repeat=2..8 for a single request, or an explicit request list up to 16); sequence sends an ordered workflow. Non-GET/HEAD/OPTIONS requests require allow_mutations=true and are capped at 8. Every response is recorded and returned with req_id/status/duration/sha256 for diff_responses or state-delta proof; it never creates findings automatically."

type raceRequestSpec struct {
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
	JSONBody json.RawMessage   `json:"json_body"`
	Session  string            `json:"session"`
}

type raceProbeArgs struct {
	Action         string            `json:"action"`
	URL            string            `json:"url"`
	Method         string            `json:"method"`
	Headers        map[string]string `json:"headers"`
	Body           string            `json:"body"`
	JSONBody       json.RawMessage   `json:"json_body"`
	Session        string            `json:"session"`
	Requests       []raceRequestSpec `json:"requests"`
	Repeat         int               `json:"repeat"`
	Concurrency    int               `json:"concurrency"`
	AllowMutations bool              `json:"allow_mutations"`
	TimeoutSec     int               `json:"timeout_sec"`
}

func (s *Server) toolRaceProbe() actool.CoreTool {
	return wrTool(raceProbeToolName, raceProbeDescription,
		objSchema(map[string]any{
			"action":          map[string]any{"type": "string", "enum": []string{"burst", "sequence"}, "description": "burst = concurrent barrier; sequence = ordered workflow"},
			"url":             strParam("single-request template URL when requests is omitted"),
			"method":          strParam("single-request template method (default GET)"),
			"headers":         map[string]any{"type": "object", "description": "single-request template headers"},
			"body":            strParam("single-request template raw body"),
			"json_body":       map[string]any{"description": "single-request template JSON body"},
			"session":         strParam("single-request template http_session role"),
			"requests":        map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"type": "object", "description": "request object: method,url,headers,body,json_body,session"}, "description": "explicit request list (mutually exclusive with url template)"},
			"repeat":          map[string]any{"type": "integer", "description": "burst: repeat a single template 2..8 times behind one barrier"},
			"concurrency":     map[string]any{"type": "integer", "description": "optional cap for explicit burst list (2..8; default list length)"},
			"allow_mutations": map[string]any{"type": "boolean", "description": "required for POST/PUT/PATCH/DELETE; cap 8 mutation requests"},
			"timeout_sec":     map[string]any{"type": "integer", "description": "per-request timeout (default 20, max 60)"},
		}, "action"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a raceProbeArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("race_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("race_probe: requires a task context"), nil
			}
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("race_probe: task storage is unavailable"), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			if action != "burst" && action != "sequence" {
				return actool.Errorf("race_probe: action must be burst or sequence"), nil
			}
			if a.Repeat < 0 || a.Concurrency < 0 {
				return actool.Errorf("race_probe: repeat and concurrency must not be negative"), nil
			}
			reqs, err := normalizeRaceRequests(a, action)
			if err != nil {
				return actool.Errorf("race_probe: " + err.Error()), nil
			}
			mutations := 0
			for _, req := range reqs {
				m := strings.ToUpper(strings.TrimSpace(req.Method))
				if m == "" {
					m = "GET"
				}
				if m != "GET" && m != "HEAD" && m != "OPTIONS" {
					mutations++
				}
			}
			if mutations > 0 && !a.AllowMutations {
				return actool.Errorf("race_probe: non-read requests require allow_mutations=true"), nil
			}
			if mutations > 8 {
				return actool.Errorf("race_probe: at most 8 mutation requests per call"), nil
			}
			if len(reqs) > 16 {
				return actool.Errorf("race_probe: at most 16 requests per call"), nil
			}
			gate := s.m.BrowserNavigationGate(taskID)
			for i, req := range reqs {
				u, perr := url.Parse(strings.TrimSpace(req.URL))
				if perr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
					return actool.Errorf(fmt.Sprintf("race_probe: request %d has an invalid URL", i)), nil
				}
				if decision, gerr := gate.Check(ctx, u, browser.KindNavigation); gerr != nil || !decision.Allowed {
					return actool.Errorf(fmt.Sprintf("race_probe: request %d is outside the task navigation scope", i)), nil
				}
			}
			out, err := s.executeRaceRequests(ctx, taskID, action, reqs, a)
			if err != nil {
				return actool.Errorf("race_probe: " + err.Error()), nil
			}
			b, _ := json.Marshal(out)
			return actool.Text(string(b)), nil
		})
}

func normalizeRaceRequests(a raceProbeArgs, action string) ([]raceRequestSpec, error) {
	reqs := append([]raceRequestSpec(nil), a.Requests...)
	if len(reqs) == 0 {
		if strings.TrimSpace(a.URL) == "" {
			return nil, fmt.Errorf("give requests or a url template")
		}
		reqs = []raceRequestSpec{{
			Method: a.Method, URL: a.URL, Headers: a.Headers, Body: a.Body,
			JSONBody: a.JSONBody, Session: a.Session,
		}}
	}
	if action == "burst" && len(reqs) == 1 && a.Repeat > 1 {
		if a.Repeat > 8 {
			return nil, fmt.Errorf("repeat must be 2..8")
		}
		template := reqs[0]
		reqs = make([]raceRequestSpec, a.Repeat)
		for i := range reqs {
			reqs[i] = template
		}
	} else if a.Repeat > 1 && len(reqs) != 1 {
		return nil, fmt.Errorf("repeat only applies to a single request template")
	}
	for i := range reqs {
		if strings.TrimSpace(reqs[i].Method) == "" {
			reqs[i].Method = "GET"
		}
		reqs[i].Method = strings.ToUpper(strings.TrimSpace(reqs[i].Method))
		if strings.TrimSpace(reqs[i].URL) == "" {
			return nil, fmt.Errorf("request %d has no url", i)
		}
		if strings.TrimSpace(reqs[i].Session) == "" {
			reqs[i].Session = a.Session
		}
	}
	return reqs, nil
}

func (s *Server) executeRaceRequests(ctx context.Context, taskID int64, action string, reqs []raceRequestSpec, a raceProbeArgs) (map[string]any, error) {
	timeout := a.TimeoutSec
	if timeout <= 0 {
		timeout = 20
	}
	if timeout > 60 {
		timeout = 60
	}
	results := make([]map[string]any, len(reqs))
	runOne := func(index int, req raceRequestSpec) {
		t0 := time.Now()
		resp, err := s.executeWorkbenchHTTP(ctx, taskID, struct {
			Method          string            `json:"method"`
			URL             string            `json:"url"`
			Headers         map[string]string `json:"headers"`
			Body            string            `json:"body"`
			JSONBody        json.RawMessage   `json:"json_body"`
			Session         string            `json:"session"`
			FollowRedirects bool              `json:"follow_redirects"`
			TimeoutSec      int               `json:"timeout_sec"`
			MaxBodyBytes    int               `json:"max_body_bytes"`
		}{
			Method: req.Method, URL: req.URL, Headers: req.Headers, Body: req.Body,
			JSONBody: req.JSONBody, Session: req.Session, FollowRedirects: false,
			TimeoutSec: timeout, MaxBodyBytes: 64 << 10,
		})
		entry := map[string]any{"index": index, "method": req.Method, "url": req.URL, "duration_ms": time.Since(t0).Milliseconds()}
		if err != nil {
			entry["status"] = "request_failed"
			entry["error"] = err.Error()
		} else {
			entry["req_id"] = resp["req_id"]
			entry["status"] = resp["status"]
			entry["body_sha256"] = resp["sha256"]
			entry["redirect_location"] = resp["redirect_location"]
			entry["duration_ms"] = resp["duration_ms"]
		}
		results[index] = entry
	}
	if action == "sequence" {
		for i, req := range reqs {
			if ctx.Err() != nil {
				break
			}
			runOne(i, req)
		}
	} else {
		// Explicit bursts are capped at 16; a concurrency value below the list
		// length is enforced with a small worker pool, while the shared start
		// barrier still aligns the first wave.
		limit := len(reqs)
		if a.Concurrency > 0 {
			limit = a.Concurrency
		}
		if limit < 2 {
			limit = 2
		}
		if limit > 8 {
			limit = 8
		}
		if limit > len(reqs) {
			limit = len(reqs)
		}
		start := make(chan struct{})
		sem := make(chan struct{}, limit)
		var wg sync.WaitGroup
		for i, req := range reqs {
			wg.Add(1)
			go func(index int, r raceRequestSpec) {
				defer wg.Done()
				<-start
				sem <- struct{}{}
				defer func() { <-sem }()
				runOne(index, r)
			}(i, req)
		}
		close(start)
		wg.Wait()
	}
	statusCounts := map[string]int{}
	for _, r := range results {
		if r == nil {
			continue
		}
		statusCounts[fmt.Sprint(r["status"])]++
	}
	return map[string]any{
		"action": action, "requests": len(reqs), "results": results,
		"status_counts": statusCounts,
		"note":          "Response differences/state changes are leads until proven with baseline controls and owned accounts.",
	}, nil
}
