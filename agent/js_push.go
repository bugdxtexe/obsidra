package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"strings"

	"obsidra/db"
)

const maxWorkerJSDossierChars = 1600

// JSDossierEntry summarizes one first-party analyzed JavaScript bundle for
// launch-time push-injection so workers immediately exploit deep_re dossiers,
// sinks, and unpacked source-map modules instead of re-curling minified JS.
type JSDossierEntry struct {
	FileID        int64
	URL           string
	DeepRESummary string
	Sinks         []string
	SecretKinds   []string
}

// RenderWorkerJSDossierBlock formats first-party JS analysis dossiers with
// direct js_read/js_search pointers for worker launch context.
func RenderWorkerJSDossierBlock(entries []JSDossierEntry) string {
	if len(entries) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n### First-party JS intelligence (pre-loaded; inspect via js_read(file_id=...) or js_search instead of curling minified bundles)\n")
	for _, e := range entries {
		name := e.URL
		if u, err := url.Parse(e.URL); err == nil && u.Path != "" {
			name = u.Hostname() + "/" + path.Base(u.Path)
		}
		var details []string
		if s := strings.TrimSpace(e.DeepRESummary); s != "" {
			details = append(details, "deep_re: "+clipChainStr(s, 180))
		}
		if len(e.Sinks) > 0 {
			sinks := e.Sinks
			if len(sinks) > 4 {
				sinks = sinks[:4]
			}
			details = append(details, "sinks: "+strings.Join(sinks, ", "))
		}
		if len(e.SecretKinds) > 0 {
			details = append(details, "secrets: "+strings.Join(e.SecretKinds, ", "))
		}
		line := fmt.Sprintf("- [file_id=%d] %s — %s\n", e.FileID, name, strings.Join(details, " | "))
		if b.Len()+len(line) > maxWorkerJSDossierChars {
			b.WriteString("- ...(truncated; call js_inventory / js_search for remaining bundles)\n")
			break
		}
		b.WriteString(line)
	}
	// Bundle URLs, sink labels and model-derived deep_re summaries come from
	// target-controlled JavaScript. The worker launch block is appended to the
	// SYSTEM prompt, so it must be fenced/scanned exactly like tool output and
	// any hostile closing tag escaped.
	return WrapUntrustedTargetData("js_dossier", b.String())
}

// loadWorkerJSDossier queries the highest-signal analyzed first-party JS bundles
// (prioritizing deep_re dossiers, sinks, and secret findings) for the task's target hosts.
func loadWorkerJSDossier(ctx context.Context, pg *db.DB, taskID int64, assets []*db.Asset, intentSummary string) string {
	if pg == nil || taskID <= 0 {
		return ""
	}
	hostSet := map[string]bool{}
	for _, a := range assets {
		if a != nil {
			if h := strings.ToLower(strings.TrimSpace(a.ScopeHost())); h != "" {
				hostSet[h] = true
			}
		}
	}
	for _, h := range extractDiscoveryClaimHosts(intentSummary) {
		hostSet[strings.ToLower(h)] = true
	}

	rows, err := pg.QueryContext(ctx, `
SELECT f.id, f.url, r.sinks, r.secret_findings, r.metadata
FROM js_files f
JOIN LATERAL (
  SELECT sinks, secret_findings, metadata
  FROM js_analysis_records
  WHERE file_id = f.id
  ORDER BY updated_at DESC, id DESC
  LIMIT 1
) r ON true
WHERE f.task_id = $1
  AND coalesce(r.metadata->'classification'->>'kind', '') NOT IN ('vendor', 'waf_bot')
  AND (
    coalesce(r.metadata->'deep_re'->>'summary', '') <> ''
    OR jsonb_array_length(coalesce(r.sinks, '[]'::jsonb)) > 0
    OR jsonb_array_length(coalesce(r.secret_findings, '[]'::jsonb)) > 0
  )
ORDER BY (CASE WHEN coalesce(r.metadata->'deep_re'->>'summary', '') <> '' THEN 0 ELSE 1 END), f.id DESC
LIMIT 20`, taskID)
	if err != nil {
		return ""
	}
	defer rows.Close()

	var matched, fallback []JSDossierEntry
	for rows.Next() {
		var fid int64
		var rawURL string
		var sinksRaw, secretsRaw, metaRaw []byte
		if err := rows.Scan(&fid, &rawURL, &sinksRaw, &secretsRaw, &metaRaw); err != nil {
			continue
		}
		var meta map[string]any
		_ = json.Unmarshal(metaRaw, &meta)
		deepSummary := ""
		if deep, ok := meta["deep_re"].(map[string]any); ok {
			deepSummary, _ = deep["summary"].(string)
		}

		var rawSinks []map[string]any
		_ = json.Unmarshal(sinksRaw, &rawSinks)
		var sinks []string
		seenSink := map[string]bool{}
		for _, sk := range rawSinks {
			k, _ := sk["kind"].(string)
			lbl, _ := sk["label"].(string)
			entry := k
			if lbl != "" && lbl != k {
				entry = k + ": " + clipChainStr(lbl, 50)
			}
			if entry != "" && !seenSink[entry] {
				seenSink[entry] = true
				sinks = append(sinks, entry)
			}
		}

		var rawSec []map[string]any
		_ = json.Unmarshal(secretsRaw, &rawSec)
		var secKinds []string
		seenSec := map[string]bool{}
		for _, sec := range rawSec {
			k, _ := sec["kind"].(string)
			if k == "" {
				continue
			}
			label := k
			if k == "jwt" {
				switch {
				case sec["privileged"] == true:
					label = "jwt(privileged)"
				case sec["risk"] == "public":
					label = "jwt(public)"
				}
			}
			if k == "url_query_secret" {
				if param, _ := sec["param"].(string); param != "" {
					label = k + ":" + param
				}
			}
			if !seenSec[label] {
				seenSec[label] = true
				secKinds = append(secKinds, label)
			}
		}

		e := JSDossierEntry{
			FileID:        fid,
			URL:           rawURL,
			DeepRESummary: deepSummary,
			Sinks:         sinks,
			SecretKinds:   secKinds,
		}
		if len(hostSet) > 0 {
			if u, perr := url.Parse(rawURL); perr == nil && hostSet[strings.ToLower(u.Hostname())] {
				matched = append(matched, e)
				continue
			}
		}
		fallback = append(fallback, e)
	}
	chosen := matched
	if len(chosen) == 0 {
		chosen = fallback
	}
	if len(chosen) > 6 {
		chosen = chosen[:6]
	}
	return RenderWorkerJSDossierBlock(chosen)
}
