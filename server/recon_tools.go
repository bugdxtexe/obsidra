package server

import (
	"context"
	"encoding/json"
	"log"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/recon"
)

const reconRunToolName = "recon_run"

// reconTools builds the real source runner. Fixtures may supply endpoints and a
// client; production supplies neither and still gets the same handler and store.
func (s *Server) reconTools(options ...recon.Options) []actool.CoreTool {
	opts := recon.Options{}
	if len(options) > 0 {
		opts = options[0]
	}
	if opts.Store == nil && s != nil && s.m != nil && s.m.PG() != nil {
		opts.Store = s.m.PG().Recon()
	}
	if opts.URLScanAPIKey == "" && s != nil && s.m != nil && s.m.PG() != nil {
		// The key lives with the other provider keys, so an operator configures it the
		// same way as Brave/Tavily instead of in a second place.
		if key, ok, _ := s.m.PG().GetSetting(settingURLScanKey); ok {
			opts.URLScanAPIKey = key
		}
	}
	return []actool.CoreTool{s.toolReconRun(opts)}
}

func (s *Server) toolReconRun(opts recon.Options) actool.CoreTool {
	return wrTool(reconRunToolName,
		"Run Wayback or Common Crawl synchronously for an exact host. Returns persisted public run metadata only; observations are not promoted to assets.",
		objSchema(map[string]any{
			"source":    map[string]any{"type": "string", "enum": []string{"wayback", "commoncrawl", "urlscan"}, "description": "archive source: wayback and commoncrawl are CDX indexes; urlscan is URLScan.io search and needs urlscan_api_key configured on the server"},
			"target":    strParam("exact target host or HTTP(S) URL; paths select the host and subdomains are excluded"),
			"page_size": map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "default": 100, "description": "maximum CDX records per page"},
			"resume":    map[string]any{"type": "boolean", "default": false, "description": "continue the latest persisted next-page cursor for this source and target"},
		}, "source", "target"),
		func(ctx context.Context, input json.RawMessage) (actool.Result, error) {
			var args struct {
				Source   string `json:"source"`
				Target   string `json:"target"`
				PageSize int    `json:"page_size"`
				Resume   bool   `json:"resume"`
			}
			if err := json.Unmarshal(input, &args); err != nil {
				return actool.Errorf("invalid recon_run input"), nil
			}
			var taskID *int64
			if id := agent.RunInfoFrom(ctx).TaskID; id > 0 {
				taskID = &id
			}
			runner := recon.New(opts)
			run, runErr := runner.Run(ctx, args.Source, recon.Request{
				TaskID: taskID, Target: args.Target, PageSize: args.PageSize, Resume: args.Resume,
			})
			if run.ID == 0 {
				if runErr == nil {
					return actool.Errorf("recon run did not start"), nil
				}
				return actool.Errorf(runErr.Error()), nil
			}
			if taskID != nil && *taskID > 0 && s != nil && s.m != nil && s.m.PG() != nil {
				_, _ = s.m.PG().SyncReconObservationsToCanonical(ctx, *taskID)
			}
			result, err := jsonResult(run)
			if runErr != nil {
				result.IsError = true
			}
			return result, err
		})
}

// deferredSystemTools reads the catalog rows of the seeded deferred system
// host tools (currently recon_run and js_pipeline) and returns the enabled
// deferred ones' agent bindings, keyed by tool name. A tool that is not
// seeded, disabled, or no longer deferred is simply absent: it must not be
// advertised through the deferred path.
func (s *Server) deferredSystemTools(names ...string) map[string][]string {
	out := map[string][]string{}
	if s == nil || s.m == nil || s.m.PG() == nil {
		return out
	}
	for _, name := range names {
		row, err := s.m.PG().GetTool(name)
		if err == nil && row != nil && row.Enabled && row.Deferred {
			out[row.Key] = row.Agents
		}
	}
	return out
}

// seedReconTools keeps recon_run discoverable and deferred, bound to the worker
// by default so task runs can resolve it.
func (s *Server) seedReconTools() {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return
	}
	agents := json.RawMessage(`["worker"]`)
	for _, tool := range s.reconTools() {
		schema, _ := json.Marshal(tool.InputSchema())
		if err := s.m.PG().SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
			continue
		}
		if _, err := s.m.PG().Exec(`UPDATE tools SET deferred=true WHERE key=$1 AND system=true`, tool.Name()); err != nil {
			log.Printf("[tools] %s: deferred=true update: %v", tool.Name(), err)
		}
	}
	const flag = "recon_run_worker_binding_v1"
	if v, _, _ := s.m.PG().GetSetting(flag); v != "true" {
		if err := s.m.PG().AddAgentToToolBinding("worker", []string{reconRunToolName}); err == nil {
			_ = s.m.PG().SetSetting(flag, "true")
		}
	}
}
