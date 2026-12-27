package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/browser"
	"obsidra/runctx"
)

const graphQLProbeToolName = "graphql_probe"

const graphQLProbeDescription = "Bounded GraphQL testing over the task-scoped HTTP workbench. introspect sends one introspection POST and returns a capped schema summary (query/mutation fields, args, input types) plus req_id; authz_probe replays the same GraphQL operation under named http_session roles (e.g. anon,user_a,user_b) without following redirects and returns status/error counts and req_ids for diff_responses. It never creates findings automatically."

type graphQLProbeArgs struct {
	Action      string         `json:"action"`
	URL         string         `json:"url"`
	Session     string         `json:"session"`
	Query       string         `json:"query"`
	Variables   map[string]any `json:"variables"`
	Sessions    []string       `json:"sessions"`
	MaxRequests int            `json:"max_requests"`
}

const graphQLIntrospectionQuery = `query ObsidraIntrospection { __schema { queryType { name } mutationType { name } types { name kind fields { name args { name type { kind name ofType { kind name } } } type { kind name ofType { kind name } } } inputFields { name type { kind name ofType { kind name } } } } } }`

func (s *Server) toolGraphQLProbe() actool.CoreTool {
	return wrTool(graphQLProbeToolName, graphQLProbeDescription,
		objSchema(map[string]any{
			"action":       map[string]any{"type": "string", "enum": []string{"introspect", "authz_probe"}, "description": "GraphQL probe operation"},
			"url":          strParam("GraphQL endpoint URL"),
			"session":      strParam("introspect only: optional named http_session role jar"),
			"query":        strParam("authz_probe: GraphQL document to replay across sessions"),
			"variables":    map[string]any{"type": "object", "description": "authz_probe: optional GraphQL variables object"},
			"sessions":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "authz_probe: named http_session roles to replay; default [anon]"},
			"max_requests": map[string]any{"type": "integer", "description": "authz_probe: request cap (default 4, max 8)"},
		}, "action", "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a graphQLProbeArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("graphql_probe: invalid input"), nil
			}
			taskID := runctx.From(ctx).TaskID
			if taskID <= 0 {
				return actool.Errorf("graphql_probe: requires a task context"), nil
			}
			if s == nil || s.m == nil || s.m.pg == nil {
				return actool.Errorf("graphql_probe: task storage is unavailable"), nil
			}
			rawURL := strings.TrimSpace(a.URL)
			u, err := url.Parse(rawURL)
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("graphql_probe: url must be a valid http(s) URL"), nil
			}
			gate := s.m.BrowserNavigationGate(taskID)
			if decision, gerr := gate.Check(ctx, u, browser.KindNavigation); gerr != nil || !decision.Allowed {
				return actool.Errorf("graphql_probe: endpoint is outside the task navigation scope"), nil
			}
			action := strings.ToLower(strings.TrimSpace(a.Action))
			switch action {
			case "introspect":
				body, _ := json.Marshal(map[string]any{"query": graphQLIntrospectionQuery})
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
				}{Method: "POST", URL: rawURL, JSONBody: body, Session: a.Session, FollowRedirects: false, TimeoutSec: 25, MaxBodyBytes: 256 << 10})
				if err != nil {
					return actool.Errorf("graphql_probe: introspection request failed"), nil
				}
				schema, perr := parseGraphQLIntrospection(rawWorkbenchBody(resp))
				out := map[string]any{
					"action": "introspect", "req_id": resp["req_id"], "status": resp["status"],
					"schema": schema,
				}
				if perr != nil {
					out["schema_error"] = perr.Error()
					out["note"] = "introspection may be disabled; mine operations from JS/traffic instead"
				}
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			case "authz_probe":
				if strings.TrimSpace(a.Query) == "" {
					return actool.Errorf("graphql_probe: authz_probe requires query"), nil
				}
				sessions := a.Sessions
				if len(sessions) == 0 {
					sessions = []string{"anon"}
				}
				max := a.MaxRequests
				if max <= 0 {
					max = 4
				}
				if max > 8 {
					max = 8
				}
				if len(sessions) > max {
					sessions = sessions[:max]
				}
				payload := map[string]any{"query": a.Query}
				if len(a.Variables) > 0 {
					payload["variables"] = a.Variables
				}
				body, _ := json.Marshal(payload)
				results := make([]map[string]any, 0, len(sessions))
				for _, session := range sessions {
					if ctx.Err() != nil {
						break
					}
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
					}{Method: "POST", URL: rawURL, JSONBody: body, Session: strings.TrimSpace(session), FollowRedirects: false, TimeoutSec: 25, MaxBodyBytes: 128 << 10})
					if err != nil {
						results = append(results, map[string]any{"session": session, "status": "request_failed"})
						continue
					}
					summary := summarizeGraphQLResponse(resp)
					summary["session"] = session
					results = append(results, summary)
				}
				out := map[string]any{
					"action": "authz_probe", "url": rawURL, "requests": len(results), "results": results,
					"note": "Compare req_ids with diff_responses; status/error differences are leads, not proof.",
				}
				b, _ := json.Marshal(out)
				return actool.Text(string(b)), nil
			default:
				return actool.Errorf("graphql_probe: action must be introspect or authz_probe"), nil
			}
		})
}

func rawWorkbenchBody(resp map[string]any) string {
	body, _ := resp["body"].(string)
	if start := strings.Index(body, "<UNTRUSTED_TARGET_DATA "); start >= 0 {
		if nl := strings.IndexByte(body[start:], '\n'); nl >= 0 {
			body = body[start+nl+1:]
		}
	}
	if end := strings.LastIndex(body, "\n</UNTRUSTED_TARGET_DATA>"); end >= 0 {
		body = body[:end]
	}
	return body
}

func parseGraphQLIntrospection(body string) (map[string]any, error) {
	if strings.TrimSpace(body) == "" {
		return nil, fmt.Errorf("introspection response body is unavailable")
	}
	var env struct {
		Data struct {
			Schema *struct {
				QueryType    *struct{ Name string } `json:"queryType"`
				MutationType *struct{ Name string } `json:"mutationType"`
				Types        []struct {
					Name   string `json:"name"`
					Kind   string `json:"kind"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
					InputFields []struct {
						Name string `json:"name"`
					} `json:"inputFields"`
				} `json:"types"`
			} `json:"__schema"`
		} `json:"data"`
		Errors []map[string]any `json:"errors"`
	}
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		return nil, fmt.Errorf("response is not JSON GraphQL introspection")
	}
	if env.Data.Schema == nil {
		if len(env.Errors) > 0 {
			return nil, fmt.Errorf("introspection returned GraphQL errors")
		}
		return nil, fmt.Errorf("response has no data.__schema")
	}
	queryName := ""
	if env.Data.Schema.QueryType != nil {
		queryName = env.Data.Schema.QueryType.Name
	}
	mutationName := ""
	if env.Data.Schema.MutationType != nil {
		mutationName = env.Data.Schema.MutationType.Name
	}
	ops := make([]map[string]any, 0, 200)
	inputTypes := make([]string, 0, 50)
	for _, typ := range env.Data.Schema.Types {
		if strings.HasPrefix(typ.Name, "__") {
			continue
		}
		if len(typ.InputFields) > 0 {
			if len(inputTypes) < 100 {
				inputTypes = append(inputTypes, typ.Name)
			}
		}
		kind := "query"
		if typ.Name == mutationName {
			kind = "mutation"
		} else if typ.Name != queryName {
			continue
		}
		for _, f := range typ.Fields {
			args := make([]string, 0, len(f.Args))
			for _, arg := range f.Args {
				args = append(args, arg.Name)
			}
			ops = append(ops, map[string]any{"kind": kind, "field": f.Name, "args": args})
			if len(ops) >= 200 {
				break
			}
		}
		if len(ops) >= 200 {
			break
		}
	}
	return map[string]any{
		"query_type": queryName, "mutation_type": mutationName,
		"type_count": len(env.Data.Schema.Types), "operations": ops,
		"input_types": inputTypes, "truncated": len(ops) >= 200,
	}, nil
}

func summarizeGraphQLResponse(resp map[string]any) map[string]any {
	out := map[string]any{"req_id": resp["req_id"], "status": resp["status"], "redirect_location": resp["redirect_location"]}
	body := rawWorkbenchBody(resp)
	sum := sha256.Sum256([]byte(body))
	out["body_sha256"] = hex.EncodeToString(sum[:16])
	var env struct {
		Data   json.RawMessage   `json:"data"`
		Errors []json.RawMessage `json:"errors"`
	}
	if json.Unmarshal([]byte(body), &env) == nil {
		out["has_data"] = len(env.Data) > 0 && string(env.Data) != "null"
		out["error_count"] = len(env.Errors)
	} else {
		out["body_json"] = false
	}
	return out
}
