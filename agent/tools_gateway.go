package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
)

// SurfaceFetchHeaders is the same egress fetcher as SurfaceFetch but lets the caller
// add request headers (e.g. a subscription-key probe). The server wires it; when it is
// nil, probe_gateway falls back to SurfaceFetch without extra headers.
var SurfaceFetchHeaders func(ctx context.Context, rawURL string, headers map[string]string) (status int, contentType string, body []byte, respHeaders map[string][]string, err error)

// fetchGatewayProbe executes one gateway probe using SurfaceFetchHeaders when wired,
// falling back to SurfaceFetch (without custom headers) when SurfaceFetchHeaders is nil.
func fetchGatewayProbe(ctx context.Context, rawURL string, headers map[string]string) (status int, body []byte, respHeaders map[string][]string, err error) {
	if fetch := CurrentSurfaceFetchHeaders(); fetch != nil {
		status, _, body, respHeaders, err = fetch(ctx, rawURL, headers)
		return status, body, respHeaders, err
	}
	if fetch := CurrentSurfaceFetch(); fetch != nil {
		status, _, body, err = fetch(ctx, rawURL)
		return status, body, nil, err
	}
	return 0, nil, nil, fmt.Errorf("no egress fetcher is configured")
}

// probeGateway records the access state of bounded host/path probes so a gated surface
// becomes evidence ("needs subscription", "policy forbids") instead of a bare 404.
func (t *ToolSet) probeGateway() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: "probe_gateway",
		Description: "Probe up to 20 paths on one host and record the access state per path " +
			"(reachable, gated_subscription, gated_auth, forbidden_policy, not_routed, server_error). " +
			"Use it against a gateway/dependency host learned from a target response so the planner knows " +
			"whether a surface is gated or truly absent; pass header_name/header_value to test an access " +
			"contract (e.g. Ocp-Apim-Subscription-Key). Idempotent: repeated states do not change the ledger.",
		Schema: obj(map[string]any{
			"host":         str("Hostname to probe (must be in scope or a learned dependency)."),
			"paths":        map[string]any{"type": "array", "items": str("Absolute path, e.g. /mfa"), "description": "Up to 20 paths."},
			"header_name":  str("Optional request header name for an accession probe."),
			"header_value": str("Optional request header value for an accession probe."),
		}, "host", "paths"),
		ReadOnly: func(json.RawMessage) bool { return false },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if CurrentSurfaceFetchHeaders() == nil && CurrentSurfaceFetch() == nil {
				return actool.Errorf("probe_gateway is not available: no egress fetcher is configured"), nil
			}
			if t.as == nil || t.taskID <= 0 {
				return actool.Errorf("probe_gateway is not available outside a task run"), nil
			}
			var args struct {
				Host        string   `json:"host"`
				Paths       []string `json:"paths"`
				HeaderName  string   `json:"header_name"`
				HeaderValue string   `json:"header_value"`
			}
			if err := json.Unmarshal(in, &args); err != nil {
				return actool.Errorf("invalid arguments: " + err.Error()), nil
			}
			host := strings.TrimSpace(args.Host)
			if host == "" {
				return actool.Errorf("host is required"), nil
			}
			if ok, err := t.as.TaskAllowsHostAuthorized(t.taskID, host); err != nil || !ok {
				return actool.Errorf(fmt.Sprintf("host %s is outside this task's authorized scope", host)), nil
			}
			if len(args.Paths) > 20 {
				args.Paths = args.Paths[:20]
			}
			headers := map[string]string{}
			if strings.TrimSpace(args.HeaderName) != "" {
				headers[strings.TrimSpace(args.HeaderName)] = args.HeaderValue
			}
			type result struct {
				URL       string `json:"url"`
				Status    int    `json:"status"`
				State     string `json:"state"`
				Changed   bool   `json:"changed"`
				Prev      string `json:"prev,omitempty"`
				Challenge string `json:"challenge,omitempty"`
			}
			out := make([]result, 0, len(args.Paths))
			for _, p := range args.Paths {
				p = strings.TrimSpace(p)
				if p == "" || !strings.HasPrefix(p, "/") {
					continue
				}
				raw := "https://" + host + p
				if _, err := url.Parse(raw); err != nil {
					continue
				}
				status, body, respHeaders, err := fetchGatewayProbe(ctx, raw, headers)
				if err != nil {
					out = append(out, result{URL: raw, State: "error"})
					continue
				}
				_, state, changed, prev, rerr := t.as.RecordSurfaceAccessEdge(ctx, t.taskID, host, p, db.EdgeInput{StatusCode: status, Headers: respHeaders, Body: string(body)}, "")
				if rerr != nil {
					out = append(out, result{URL: raw, Status: status, State: "record_error"})
					continue
				}
				challenge := ""
				if prev != "" && changed {
					challenge = db.AccessStateChangeNote(prev, state)
				}
				out = append(out, result{URL: raw, Status: status, State: state, Changed: changed, Prev: prev, Challenge: challenge})
			}
			payload, _ := json.Marshal(map[string]any{"host": host, "results": out})
			return actool.Text(string(payload)), nil
		},
	})
}
