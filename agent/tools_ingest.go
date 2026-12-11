package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/db"
	"obsidra/scannerparse"
)

// Scanner-artifact ingest: deterministic parsers writing assets and facts,
// instead of the model re-typing raw scanner output. High/critical nuclei and
// SARIF findings are also promoted to finding records.

const maxIngestFacts = 50

// resolveIngestFile reads a model-supplied path, trying as-is first and then
// relative to this task's data directory.
func (t *ToolSet) resolveIngestFile(path string) ([]byte, string, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, "", fmt.Errorf("path is required")
	}
	candidates := []string{path}
	if !filepath.IsAbs(path) && t.taskID > 0 {
		candidates = append(candidates,
			filepath.Join("data", "tasks", fmt.Sprint(t.taskID), path),
			filepath.Join("data", "tasks", fmt.Sprint(t.taskID), "i"+fmt.Sprint(t.taskID), path),
		)
	}
	var lastErr error
	for _, c := range candidates {
		b, err := os.ReadFile(c)
		if err == nil {
			return b, c, nil
		}
		lastErr = err
	}
	return nil, "", fmt.Errorf("cannot read %q (tried %v): %v", path, candidates, lastErr)
}

func (t *ToolSet) recordIngestFact(summary, detail, evidence string) (int64, error) {
	if t.ts == nil {
		return 0, fmt.Errorf("exploration store unavailable")
	}
	return t.recordOneFact(factItem{
		Summary: summary, Detail: detail, Evidence: evidence, Confidence: "observed",
	}, t.ownerNode)
}

// promoteIngestFinding turns a high/critical scanner finding into a real
// finding record (same write path as report_finding, without traffic refs).
func (t *ToolSet) promoteIngestFinding(ctx context.Context, source string, f scannerparse.Finding) error {
	if t.ts == nil {
		return fmt.Errorf("exploration store unavailable")
	}
	name := truncateRunes(f.Title, 96)
	if name == "" {
		name = truncateRunes(f.RuleID, 96)
	}
	input := db.RecordFindingInput{
		TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: t.ownerNode,
		VulnClass: f.RuleID, Name: name, Severity: f.Severity,
		Summary: truncateRunes(f.Description, 500), Evidence: truncateRunes(f.Evidence, 2000),
		Worker: t.worker,
	}
	if t.findingRecorder != nil {
		_, err := t.findingRecorder.Record(ctx, input, nil)
		return err
	}
	_, err := t.ts.RecordFinding(ctx, input)
	return err
}

func (t *ToolSet) ingestFindings(ctx context.Context, source string, findings []scannerparse.Finding, promote bool) (recorded int, promoted int, errs []string) {
	for _, f := range findings {
		if recorded >= maxIngestFacts {
			errs = append(errs, fmt.Sprintf("truncated: %d findings not recorded (cap %d)", len(findings)-recorded, maxIngestFacts))
			break
		}
		summary := f.Title
		if summary == "" {
			summary = f.RuleID
		}
		detail := fmt.Sprintf("[%s|%s] %s", source, f.Severity, f.Description)
		if f.URL != "" {
			detail += " | " + f.URL
		}
		if f.Host != "" {
			detail += " | host=" + f.Host
			if f.Port != 0 {
				detail += fmt.Sprintf(":%d", f.Port)
			}
		}
		evidence := f.Evidence
		if evidence == "" {
			evidence = f.URL
		}
		evidence = truncateRunes(evidence, 300)
		if _, err := t.recordIngestFact(summary, truncateRunes(detail, 1200), evidence); err != nil {
			errs = append(errs, err.Error())
			continue
		}
		recorded++
		if promote && (f.Severity == "critical" || f.Severity == "high") {
			if err := t.promoteIngestFinding(ctx, source, f); err != nil {
				errs = append(errs, fmt.Sprintf("promote %s: %v", f.RuleID, err))
			} else {
				promoted++
			}
		}
	}
	return recorded, promoted, errs
}

func (t *ToolSet) ingestNmapXML() actool.CoreTool {
	return writeTool(
		"ingest_nmap_xml",
		"Parse an nmap XML output file and register its hosts/ports as assets plus vuln-script findings as facts. Prefer an absolute path (e.g. a .tool-spill path from a previous scan). Returns {assets, facts, findings, errors}.",
		obj(map[string]any{
			"path": str("Path to the nmap XML file (absolute preferred)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			data, _, err := t.resolveIngestFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			assets, findings, err := scannerparse.ParseNmapXML(data)
			if err != nil {
				return actool.Errorf("parse nmap xml: " + err.Error()), nil
			}
			created := 0
			var errs []string
			if t.as != nil {
				for _, as := range assets {
					var id int64
					var uerr error
					if net.ParseIP(as.Host) != nil {
						id, uerr = t.as.UpsertIP(db.UpsertIPReq{
							IP: as.Host, TaskID: t.taskID,
							OpenPorts: []db.PortService{{Port: as.Port, Service: as.Service}},
						})
					} else if as.Host != "" {
						id, uerr = t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: as.Host, TaskID: t.taskID})
					}
					if uerr != nil {
						errs = append(errs, fmt.Sprintf("%s: %v", as.Host, uerr))
						continue
					}
					if id > 0 {
						created++
					}
				}
			}
			recorded, promoted, ferrs := t.ingestFindings(ctx, "nmap", findings, false)
			errs = append(errs, ferrs...)
			return jsonResult(map[string]any{"assets": created, "facts": recorded, "promoted": promoted, "findings": len(findings), "errors": errs})
		},
	)
}

func (t *ToolSet) ingestNucleiJSONL() actool.CoreTool {
	return writeTool(
		"ingest_nuclei_jsonl",
		"Parse nuclei JSONL output (one finding JSON per line) and record each finding as a fact with its severity, matched URL and curl evidence. Critical/high findings are also promoted to finding records. Returns {facts, promoted, findings, skipped, errors}; skipped counts malformed lines dropped during parse.",
		obj(map[string]any{
			"path": str("Path to the nuclei JSONL file (absolute preferred)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			data, _, err := t.resolveIngestFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings, skipped, err := scannerparse.ParseNucleiJSONLReport(data)
			if err != nil {
				return actool.Errorf("parse nuclei jsonl: " + err.Error()), nil
			}
			recorded, promoted, errs := t.ingestFindings(ctx, "nuclei", findings, true)
			if skipped > 0 {
				errs = append(errs, fmt.Sprintf("skipped %d malformed nuclei line(s)", skipped))
			}
			return jsonResult(map[string]any{"facts": recorded, "promoted": promoted, "findings": len(findings), "skipped": skipped, "errors": errs})
		},
	)
}

func (t *ToolSet) ingestSARIF() actool.CoreTool {
	return writeTool(
		"ingest_sarif",
		"Parse a SARIF report (semgrep/codeql/etc.) and record each result as a fact with rule id, severity, location and message. Critical/high results are also promoted to finding records. Returns {facts, promoted, findings, errors}.",
		obj(map[string]any{
			"path": str("Path to the SARIF file (absolute preferred)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			data, _, err := t.resolveIngestFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings, err := scannerparse.ParseSARIF(data)
			if err != nil {
				return actool.Errorf("parse sarif: " + err.Error()), nil
			}
			recorded, promoted, errs := t.ingestFindings(ctx, "sarif", findings, true)
			return jsonResult(map[string]any{"facts": recorded, "promoted": promoted, "findings": len(findings), "errors": errs})
		},
	)
}

func (t *ToolSet) ingestFFUFJSON() actool.CoreTool {
	return writeTool(
		"ingest_ffuf_json",
		"Parse ffuf JSON output (-of json) and record each hit as a fact with status/length/words evidence. Returns {facts, findings, errors}.",
		obj(map[string]any{
			"path": str("Path to the ffuf JSON file (absolute preferred)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			data, _, err := t.resolveIngestFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			findings, err := scannerparse.ParseFFUFJSON(data)
			if err != nil {
				return actool.Errorf("parse ffuf json: " + err.Error()), nil
			}
			recorded, promoted, errs := t.ingestFindings(ctx, "ffuf", findings, false)
			return jsonResult(map[string]any{"facts": recorded, "promoted": promoted, "findings": len(findings), "errors": errs})
		},
	)
}

func (t *ToolSet) ingestSubfinderText() actool.CoreTool {
	return writeTool(
		"ingest_subfinder_text",
		"Parse subfinder plain-text output (one hostname per line) and register each discovered subdomain as an asset. Returns {assets, errors}.",
		obj(map[string]any{
			"path": str("Path to the subfinder output file (absolute preferred)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path string `json:"path"`
			}
			_ = json.Unmarshal(in, &a)
			data, _, err := t.resolveIngestFile(a.Path)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if t.as == nil {
				return actool.Errorf("asset store unavailable"), nil
			}
			hosts := scannerparse.ParseSubfinderText(string(data))
			created := 0
			var errs []string
			for _, h := range hosts {
				if created >= 500 {
					errs = append(errs, "truncated at 500 subdomains")
					break
				}
				if _, err := t.as.UpsertSubdomain(db.UpsertSubdomainReq{Domain: h, TaskID: t.taskID}); err != nil {
					errs = append(errs, fmt.Sprintf("%s: %v", h, err))
					continue
				}
				created++
			}
			return jsonResult(map[string]any{"assets": created, "hosts": len(hosts), "errors": errs})
		},
	)
}

func (t *ToolSet) ingestLockfiles() actool.CoreTool {
	return writeTool(
		"ingest_lockfiles",
		"Parse dependency lockfiles (requirements.txt, package-lock.json, go.mod, go.sum, Cargo.lock) and record one fact per file listing its packages with ecosystem + provenance. Returns {files, facts, packages, errors}.",
		obj(map[string]any{
			"paths": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "Paths to lockfiles (absolute preferred)",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Paths []string `json:"paths"`
			}
			_ = json.Unmarshal(in, &a)
			files := map[string]string{}
			var errs []string
			for _, p := range a.Paths {
				b, resolved, err := t.resolveIngestFile(p)
				if err != nil {
					errs = append(errs, err.Error())
					continue
				}
				files[resolved] = string(b)
			}
			deps := scannerparse.ParseLockfiles(files)
			bySource := map[string][]scannerparse.PackageDep{}
			var order []string
			for _, d := range deps {
				if _, ok := bySource[d.Source]; !ok {
					order = append(order, d.Source)
				}
				bySource[d.Source] = append(bySource[d.Source], d)
			}
			recorded := 0
			for _, src := range order {
				list := bySource[src]
				var names []string
				eco := ""
				for _, d := range list {
					eco = d.Ecosystem
					v := d.Version
					if v == "" {
						v = "(unpinned)"
					}
					names = append(names, d.Name+"@"+v)
				}
				summary := fmt.Sprintf("dependencies(%s) from %s: %d packages", eco, filepath.Base(src), len(list))
				detail := truncateRunes(strings.Join(names, ", "), 1500)
				if _, err := t.recordIngestFact(summary, detail, src); err != nil {
					errs = append(errs, err.Error())
					continue
				}
				recorded++
			}
			return jsonResult(map[string]any{"files": len(bySource), "facts": recorded, "packages": len(deps), "errors": errs})
		},
	)
}
