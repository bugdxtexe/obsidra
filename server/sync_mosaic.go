package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"obsidra/db"
	"obsidra/ingest"
	"obsidra/mcphttp"
)

// Asset sync (Mosaic data source).
//
// Mosaic is a recon engine (Python, SQLite graph) exposed as an MCP http
// transport server: verified-host enumeration with provenance, probe attrs
// and scan triggering. Like ScopeSentry it maps into Obsidra's company +
// asset model through the shared ingest path. The data source is an http
// transport MCP row named "Mosaic" (url + optional X-API-Key in mcp_servers);
// unlike ScopeSentry the key is optional because mosaic deploys localhost /
// tunnel-only by default.

const (
	mosaicMCPName      = "Mosaic"
	mosaicMaxPerTarget = 5000 // ingest guard per target per asset type
	mosaicDefaultPage  = 100
)

// findMCPByName returns the MCP server row with the given name, or nil.
// (Relocated here when the ScopeSentry sync was removed; shared with the
// notify API's queryInt helper below.)
func (s *Server) findMCPByName(name string) (*db.MCPServer, error) {
	all, err := s.m.pg.ListMCP()
	if err != nil {
		return nil, err
	}
	for _, m := range all {
		if m.Name == name {
			return m, nil
		}
	}
	return nil, nil
}

// envHasValue reports whether any value in an MCP env map is non-blank
// (shared by the program pollers; relocated from the removed ScopeSentry sync).
func envHasValue(raw json.RawMessage) bool {
	for _, v := range jsonStrMap(raw) {
		if strings.TrimSpace(v) != "" {
			return true
		}
	}
	return false
}

func queryInt(r *http.Request, key string, def int) int {
	if v := r.URL.Query().Get(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// mosaicClient dials the configured Mosaic MCP (http transport). The env
// map doubles as HTTP headers (X-API-Key). Callers must Close the client.
func (s *Server) mosaicClient(ctx context.Context) (*mcphttp.Client, error) {
	m, err := s.findMCPByName(mosaicMCPName)
	if err != nil {
		return nil, err
	}
	if m == nil {
		return nil, fmt.Errorf("data source %s does not exist, create it first", mosaicMCPName)
	}
	if m.URL == "" {
		return nil, fmt.Errorf("data source %s has no URL configured, configure it first", mosaicMCPName)
	}
	return mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure)
}

// ---------- GET /api/sync/mosaic/status ----------

func (s *Server) syncMSStatus(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	m, err := s.findMCPByName(mosaicMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resp := map[string]any{
		"exists":         m != nil,
		"configured":     false,
		"enabled":        false,
		"reachable":      false,
		"agent_bindings": 0,
		"tools":          []string{},
	}
	if m == nil {
		writeJSON(w, 200, resp)
		return
	}
	// Key optional (localhost deployments run without a token): configured
	// means an address is set.
	resp["configured"] = m.URL != ""
	resp["enabled"] = m.Enabled
	resp["url"] = m.URL
	if n, err := s.m.pg.MCPAgentBindingCount(m.ID); err == nil {
		resp["agent_bindings"] = n
	}
	if m.Tools != nil {
		resp["tools"] = m.Tools
	}
	if m.URL != "" && m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		defer cancel()
		if cl, cerr := mcphttp.New(ctx, m.Name, m.URL, jsonStrMap(m.Env), m.Insecure); cerr == nil {
			if _, terr := cl.Tools(ctx); terr == nil {
				resp["reachable"] = true
			}
			_ = cl.Close()
		}
	}
	writeJSON(w, 200, resp)
}

// ---------- POST /api/sync/mosaic/datasource ----------

func (s *Server) syncMSDatasource(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var body struct {
		URL    string `json:"url"`
		APIKey string `json:"api_key"`
	}
	_ = decode(r, &body)
	body.URL = strings.TrimSpace(body.URL)
	body.APIKey = strings.TrimSpace(body.APIKey)

	m, err := s.findMCPByName(mosaicMCPName)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if m == nil {
		m = &db.MCPServer{Name: mosaicMCPName, Transport: "http", Env: json.RawMessage(`{"X-API-Key":""}`)}
	}
	if body.URL != "" {
		m.URL = body.URL
	}
	if body.APIKey != "" {
		env, _ := json.Marshal(map[string]string{"X-API-Key": body.APIKey})
		m.Env = env
	}
	m.Enabled = m.URL != ""

	id, err := pg.SaveMCP(m)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	m.ID = id
	if m.Enabled {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		_ = s.discoverAndCacheMCP(ctx, m)
		cancel()
	}
	writeJSON(w, 200, map[string]any{"id": id, "enabled": m.Enabled})
}

// ---------- GET /api/sync/mosaic/targets ----------

func (s *Server) syncMSTargets(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.mosaicClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	text, err := cl.Call(ctx, "list_targets", map[string]any{})
	if err != nil {
		writeErr(w, 502, "list_targets failed: "+err.Error())
		return
	}
	var targets []map[string]any
	if err := json.Unmarshal([]byte(text), &targets); err != nil {
		writeErr(w, 502, "parsing the target list failed: "+err.Error())
		return
	}
	// Enrich with verified-host counts (ScopeSentry workbench shows asset
	// counts per project; the mosaic workbench mirrors that column).
	for _, t := range targets {
		root, _ := t["root"].(string)
		if root == "" {
			continue
		}
		if htext, herr := cl.Call(ctx, "list_verified_hosts", map[string]any{"target_root": root, "limit": 1}); herr == nil {
			var env struct {
				Total int `json:"total"`
			}
			if json.Unmarshal([]byte(htext), &env) == nil {
				t["verified"] = env.Total
			}
		}
	}
	writeJSON(w, 200, map[string]any{"targets": targets})
}

// ---------- POST /api/sync/mosaic/sync ----------

type msSyncReq struct {
	Targets       []string `json:"targets"`
	CreateCompany bool     `json:"create_company"`
	PageSize      int      `json:"page_size"`
	// AssetTypes optionally restricts which asset families sync
	// (subdomain/service/ip/endpoint); empty means all.
	AssetTypes []string `json:"asset_types"`
	// OnlyNew syncs only hosts the latest continuous diff marked new.
	OnlyNew bool `json:"only_new"`
}

type msHost struct {
	Host    string   `json:"host"`
	IPs     []string `json:"ips"`
	Ports   []int    `json:"ports"`
	Sources []string `json:"sources"`
	Attrs   struct {
		Title  *string  `json:"title"`
		Status *int     `json:"status"`
		Tech   []string `json:"tech"`
		URL    string   `json:"url"`
	} `json:"attrs"`
}

func (s *Server) syncMSRun(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	as := s.assetStore()
	cs := s.companyStore()
	if as == nil || cs == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req msSyncReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if len(req.Targets) == 0 {
		writeErr(w, 400, "targets must not be empty")
		return
	}
	pageSize := req.PageSize
	if pageSize <= 0 || pageSize > 500 {
		pageSize = mosaicDefaultPage
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
	defer cancel()
	cl, err := s.mosaicClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	synced := map[string]int{"subdomain": 0, "app": 0, "service": 0, "ip": 0, "endpoint": 0}
	var companies []string
	var programs []string
	var warnings, errs []string
	var scopeStats []map[string]any
	madeCompany := false

	for _, target := range req.Targets {
		if req.CreateCompany {
			name, roots, programHandle, perr := s.msTargetMeta(ctx, cl, target)
			if perr != nil {
				warnings = append(warnings, fmt.Sprintf("fetching details for target %s failed: %v", target, perr))
			} else if name != "" {
				cid, cerr := cs.UpsertByName(name)
				if cerr != nil {
					warnings = append(warnings, fmt.Sprintf("creating company %s failed: %v", name, cerr))
				} else {
					companies = append(companies, name)
					madeCompany = true
					if programHandle != "" {
						_, _, perr2 := s.m.pg.UpsertBountyProgram(&db.BountyProgram{
							Platform: "hackerone", Handle: programHandle, Name: name, CompanyID: &cid,
						})
						if perr2 == nil {
							// UpsertBountyProgram does not persist company_id (its INSERT
							// lacks the column); link explicitly.
							_, perr2 = s.m.pg.Exec(`UPDATE bounty_programs SET company_id = $1 WHERE platform = 'hackerone' AND handle = $2`, cid, programHandle)
						}
						if perr2 != nil {
							warnings = append(warnings, fmt.Sprintf("linking program %s failed: %v", programHandle, perr2))
						} else {
							programs = append(programs, programHandle)
						}
					}
					if len(roots) > 0 {
						added, skipped, invalid, scopeErrs := cs.AddScope(cid, roots, "mosaic:"+name)
						scopeStats = append(scopeStats, map[string]any{
							"company": name, "roots": len(roots), "added": added,
							"skipped": skipped, "invalid": invalid,
						})
						if invalid > 0 {
							warnings = append(warnings, fmt.Sprintf(
								"target %s: %d of %d scope line(s) are not valid scope roots, so those assets will not be attributed to %s",
								name, invalid, len(roots), name))
						}
						warnings = append(warnings, scopeErrs...)
					}
				}
			}
		}

		hosts, truncated, ferr := s.msPageAll(ctx, cl, target, pageSize)
		if ferr != nil {
			errs = append(errs, fmt.Sprintf("hosts(%s) fetch failed: %v", target, ferr))
			continue
		}
		if truncated {
			warnings = append(warnings, fmt.Sprintf("hosts(%s) hit the %d row cap, truncated", target, mosaicMaxPerTarget))
		}
		typeSet := map[string]bool{"subdomain": true, "service": true, "ip": true, "endpoint": true}
		if len(req.AssetTypes) > 0 {
			typeSet = map[string]bool{}
			for _, t := range req.AssetTypes {
				typeSet[t] = true
			}
		}
		var newSet map[string]bool
		if req.OnlyNew {
			newSet = map[string]bool{}
			if dtext, derr := cl.Call(ctx, "scan_diff", map[string]any{"target_root": target}); derr != nil {
				warnings = append(warnings, fmt.Sprintf("only_new: scan_diff for %s failed (%v); syncing all hosts", target, derr))
				newSet = nil
			} else {
				var diff msDiff
				if json.Unmarshal([]byte(dtext), &diff) == nil {
					for _, h := range diff.NewHosts {
						newSet[h] = true
					}
				} else {
					warnings = append(warnings, fmt.Sprintf("only_new: parsing scan_diff for %s failed; syncing all hosts", target))
					newSet = nil
				}
			}
		}
		for _, h := range hosts {
			if newSet != nil && !newSet[h.Host] {
				continue
			}
			if e := s.msIngest(as, h, synced, typeSet); e != "" {
				errs = append(errs, e)
			}
		}
		// Findings-depth sync: crawl endpoints + param inventory become
		// endpoint assets (secrets are never synced across).
		for _, ftype := range []string{"endpoint", "params"} {
			if !typeSet["endpoint"] {
				break
			}
			finds, ftrunc, ferr := s.msPageFindings(ctx, cl, target, ftype, pageSize)
			if ferr != nil {
				errs = append(errs, fmt.Sprintf("findings(%s,%s) fetch failed: %v", ftype, target, ferr))
				continue
			}
			if ftrunc {
				warnings = append(warnings, fmt.Sprintf("findings(%s,%s) hit the %d row cap, truncated", ftype, target, mosaicMaxPerTarget))
			}
			for _, f := range finds {
				if e := s.msIngestFinding(as, f, synced); e != "" {
					errs = append(errs, e)
				}
			}
		}
	}

	if madeCompany {
		_ = cs.RecomputeAttribution()
	}

	writeJSON(w, 200, map[string]any{
		"synced":    synced,
		"companies": companies,
		"programs":  programs,
		"scope":     scopeStats,
		"warnings":  warnings,
		"errors":    errs,
	})
}

// msTargetMeta fetches a target's display name (its root) and scope roots
// (allow-rule patterns) for company + scope creation.
func (s *Server) msTargetMeta(ctx context.Context, cl *mcphttp.Client, root string) (string, []string, string, error) {
	text, err := cl.Call(ctx, "target_detail", map[string]any{"root": root})
	if err != nil {
		return "", nil, "", err
	}
	var t struct {
		Root    string `json:"root"`
		Program string `json:"program"`
		Rules   []struct {
			Kind    string `json:"kind"`
			Pattern string `json:"pattern"`
		} `json:"rules"`
	}
	if err := json.Unmarshal([]byte(text), &t); err != nil {
		return "", nil, "", err
	}
	var roots []string
	seen := map[string]bool{}
	for _, r := range t.Rules {
		if !strings.HasPrefix(r.Kind, "allow") || r.Pattern == "" {
			continue
		}
		// Obsidra scope lines are bare domains/IPs/CIDRs — H1-style
		// "*.epicgames.com" wildcards are rejected by AddScope validation,
		// which would leave every synced asset unattributed. Strip "*.".
		root := strings.TrimPrefix(r.Pattern, "*.")
		if !seen[root] {
			seen[root] = true
			roots = append(roots, root)
		}
	}
	return t.Root, roots, t.Program, nil
}

// msPageAll pages list_verified_hosts for one target until a short page or
// the protection cap.
func (s *Server) msPageAll(ctx context.Context, cl *mcphttp.Client, target string, pageSize int) (hosts []msHost, truncated bool, err error) {
	for offset := 0; ; offset += pageSize {
		text, cerr := cl.Call(ctx, "list_verified_hosts", map[string]any{
			"target_root": target, "offset": offset, "limit": pageSize,
		})
		if cerr != nil {
			return hosts, truncated, cerr
		}
		var env struct {
			Hosts []msHost `json:"hosts"`
			Total int      `json:"total"`
		}
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return hosts, truncated, uerr
		}
		if len(env.Hosts) == 0 {
			break
		}
		hosts = append(hosts, env.Hosts...)
		if len(hosts) >= mosaicMaxPerTarget {
			hosts = hosts[:mosaicMaxPerTarget]
			truncated = true
			break
		}
		if len(env.Hosts) < pageSize {
			break
		}
	}
	return hosts, truncated, nil
}

// msIngest writes one mosaic verified host through the SHARED ingestion
// path (same asset gate as every other source; TaskID 0 = no task context).
func (s *Server) msIngest(as *db.AssetStore, h msHost, synced map[string]int, typeSet map[string]bool) string {
	req := ingest.Request{Store: as, Worker: "mosaic"}
	insert := func(item ingest.Item) (bool, string) {
		outcome, err := ingest.Insert(req, []ingest.Item{item})
		if err != nil {
			return false, err.Error()
		}
		if reason, refused := outcome.Errors["0"]; refused {
			return false, reason
		}
		return len(outcome.Results) > 0, ""
	}
	if h.Host == "" {
		return ""
	}
	recordType := "A"
	var recordValue []string
	if len(h.IPs) > 0 {
		recordType = "A"
		recordValue = h.IPs
	}
	if typeSet["subdomain"] {
		if ok, reason := insert(ingest.Item{Type: "subdomain", Domain: h.Host, RecordType: recordType, RecordValue: recordValue}); !ok {
			return reason
		}
		synced["subdomain"]++
	}
	for _, ip := range h.IPs {
		if !typeSet["ip"] {
			break
		}
		if ip == "" {
			continue
		}
		if ok, _ := insert(ingest.Item{Type: "ip", IP: ip, BoundDomains: []string{h.Host}}); ok {
			synced["ip"]++
		}
	}
	for _, port := range h.Ports {
		if !typeSet["service"] {
			break
		}
		if port == 80 || port == 443 {
			continue
		}
		item := ingest.Item{Type: "service", Domain: h.Host, Port: port, Proto: "tcp", ServiceName: msPortServiceName(port)}
		if len(h.IPs) > 0 {
			item.ServiceIP = h.IPs[0]
		}
		if ok, _ := insert(item); ok {
			synced["service"]++
		}
	}
	if typeSet["service"] && h.Attrs.URL != "" {
		title := ""
		if h.Attrs.Title != nil {
			title = *h.Attrs.Title
		}
		item := ingest.Item{
			Type:         "service",
			URL:          h.Attrs.URL,
			Technologies: h.Attrs.Tech,
			StatusCode:   h.Attrs.Status,
			PageTitle:    title,
		}
		if len(h.IPs) > 0 {
			item.ServiceIP = h.IPs[0]
		}
		if ok, _ := insert(item); ok {
			synced["service"]++
		}
	}
	return ""
}

// ---------- Recon console proxy (hosts / health / scan launch) ----------
//
// Thin JSON pass-throughs over the Mosaic MCP tools, for the Recon page.
// The Go server stays the only place holding the MCP row credentials; the
// browser never talks to mosaic directly.

func (s *Server) msProxyCall(w http.ResponseWriter, r *http.Request, tool string, args map[string]any) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	cl, err := s.mosaicClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()
	text, err := cl.Call(ctx, tool, args)
	if err != nil {
		writeErr(w, 502, tool+" failed: "+err.Error())
		return
	}
	var out any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		writeErr(w, 502, "parsing "+tool+" result failed: "+err.Error())
		return
	}
	writeJSON(w, 200, out)
}

// GET /api/sync/mosaic/hosts?target_root=&offset=&limit=
func (s *Server) syncMSHosts(w http.ResponseWriter, r *http.Request) {
	args := map[string]any{
		"offset": queryInt(r, "offset", 0),
		"limit":  queryInt(r, "limit", 100),
	}
	if tr := r.URL.Query().Get("target_root"); tr != "" {
		args["target_root"] = tr
	}
	if so := r.URL.Query().Get("sort"); so != "" {
		args["sort"] = so
	}
	s.msProxyCall(w, r, "list_verified_hosts", args)
}

// GET /api/sync/mosaic/hosts/{host}
func (s *Server) syncMSHostDetail(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "host_detail", map[string]any{"host": r.PathValue("host")})
}

// GET /api/sync/mosaic/health
func (s *Server) syncMSHealth(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "source_health", map[string]any{})
}

// POST /api/sync/mosaic/scan {target, mode, rounds}
func (s *Server) syncMSStartScan(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Target string `json:"target"`
		Mode   string `json:"mode"`
		Rounds int    `json:"rounds"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	mode := body.Mode
	if mode == "" {
		mode = "quick"
	}
	rounds := body.Rounds
	if rounds <= 0 {
		rounds = 2
	}
	s.msProxyCall(w, r, "trigger_scan", map[string]any{
		"target": body.Target, "mode": mode, "rounds": rounds,
	})
}

// GET /api/sync/mosaic/scan/{job_id}
func (s *Server) syncMSScanStatus(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "scan_status", map[string]any{"job_id": r.PathValue("job_id")})
}

// POST /api/sync/mosaic/scan/{job_id}/cancel
func (s *Server) syncMSCancelScan(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "cancel_scan", map[string]any{"job_id": r.PathValue("job_id")})
}

// ---------- Service control + target management proxies ----------

// GET /api/sync/mosaic/service
func (s *Server) syncMSServiceStatus(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "service_status", map[string]any{})
}

// POST /api/sync/mosaic/service {service, action}
func (s *Server) syncMSServiceControl(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Service string `json:"service"`
		Action  string `json:"action"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	s.msProxyCall(w, r, "service_control", map[string]any{
		"service": body.Service, "action": body.Action,
	})
}

// POST /api/sync/mosaic/targets {program} | {root, rules:[{kind,pattern}]}
func (s *Server) syncMSAddTarget(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body map[string]any
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	s.msProxyCall(w, r, "add_target", body)
}

// DELETE /api/sync/mosaic/targets/{root}
func (s *Server) syncMSDeleteTarget(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "delete_target", map[string]any{"root": r.PathValue("root")})
}

type msFinding struct {
	Value       string   `json:"value"`
	Host        string   `json:"host"`
	FindingType string   `json:"finding_type"`
	Params      []string `json:"params"`
}

func msPortServiceName(port int) string {
	switch port {
	case 21:
		return "ftp"
	case 22:
		return "ssh"
	case 23:
		return "telnet"
	case 3306:
		return "mysql"
	case 3389:
		return "rdp"
	case 5432:
		return "postgres"
	case 5900:
		return "vnc"
	case 6379:
		return "redis"
	case 9200:
		return "elasticsearch"
	case 27017:
		return "mongodb"
	default:
		return ""
	}
}

// msPageFindings pages list_findings for one target + finding_type.
func (s *Server) msPageFindings(ctx context.Context, cl *mcphttp.Client, target, ftype string, pageSize int) ([]msFinding, bool, error) {
	var out []msFinding
	truncated := false
	for offset := 0; ; offset += pageSize {
		text, cerr := cl.Call(ctx, "list_findings", map[string]any{
			"target_root": target, "finding_type": ftype, "offset": offset, "limit": pageSize,
		})
		if cerr != nil {
			return out, truncated, cerr
		}
		var env struct {
			Findings []msFinding `json:"findings"`
			Total    int         `json:"total"`
		}
		if uerr := json.Unmarshal([]byte(text), &env); uerr != nil {
			return out, truncated, uerr
		}
		if len(env.Findings) == 0 {
			break
		}
		out = append(out, env.Findings...)
		if len(out) >= mosaicMaxPerTarget {
			out = out[:mosaicMaxPerTarget]
			truncated = true
			break
		}
		if len(env.Findings) < pageSize {
			break
		}
	}
	return out, truncated, nil
}

// msIngestFinding maps one mosaic finding to an endpoint asset through the
// shared ingest path. Secret candidates are never synced across.
func (s *Server) msIngestFinding(as *db.AssetStore, f msFinding, synced map[string]int) string {
	req := ingest.Request{Store: as, Worker: "mosaic"}
	insert := func(item ingest.Item) (bool, string) {
		outcome, err := ingest.Insert(req, []ingest.Item{item})
		if err != nil {
			return false, err.Error()
		}
		if reason, refused := outcome.Errors["0"]; refused {
			return false, reason
		}
		return len(outcome.Results) > 0, ""
	}
	switch f.FindingType {
	case "endpoint":
		url := f.Value
		if strings.HasPrefix(url, "/") {
			if f.Host == "" {
				return ""
			}
			url = "https://" + f.Host + url
		}
		if ok, reason := insert(ingest.Item{Type: "endpoint", URL: url, Method: "GET"}); !ok {
			return reason
		}
		synced["endpoint"]++
	case "params":
		if f.Host == "" || len(f.Params) == 0 {
			return ""
		}
		params := make([]map[string]any, 0, len(f.Params))
		for _, name := range f.Params {
			params = append(params, map[string]any{"name": name})
		}
		if ok, reason := insert(ingest.Item{Type: "endpoint", URL: "https://" + f.Host + "/", Method: "GET", Params: params}); !ok {
			return reason
		}
		synced["endpoint"]++
	}
	return ""
}

// ---------- Continuous diff: proxy + program-feed ingest ----------

var msJuicyKeywords = []string{
	"admin", "dev", "staging", "stage", "test", "internal", "intranet",
	"auth", "sso", "login", "vpn", "jenkins", "gitlab", "debug",
	"backup", "legacy", "beta", "alpha", "uat", "portal", "api",
}

func msJuicyMatches(host string) []string {
	var out []string
	for _, kw := range msJuicyKeywords {
		if strings.Contains(host, kw) {
			out = append(out, kw)
		}
	}
	return out
}

type msDiff struct {
	TargetRoot      string   `json:"target_root"`
	ScanID          string   `json:"scan_id"`
	NewHosts        []string `json:"new_hosts"`
	DeadHosts       []string `json:"dead_hosts"`
	Flapping        []string `json:"flapping"`
	PersistentCount int      `json:"persistent_count"`
}

// GET /api/sync/mosaic/diff?target_root=
func (s *Server) syncMSDiff(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "scan_diff", map[string]any{"target_root": r.URL.Query().Get("target_root")})
}

// POST /api/sync/mosaic/diff/ingest {target_root}
// Turns the latest continuous diff into program_feed events (idempotent
// via dedupe on scan_id+host), flagging juicy new hosts separately.
func (s *Server) syncMSDiffIngest(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	var body struct {
		Target string `json:"target_root"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()
	cl, err := s.mosaicClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()

	text, err := cl.Call(ctx, "scan_diff", map[string]any{"target_root": body.Target})
	if err != nil {
		writeErr(w, 502, "scan_diff failed: "+err.Error())
		return
	}
	var diff msDiff
	if err := json.Unmarshal([]byte(text), &diff); err != nil {
		writeErr(w, 502, "parsing scan_diff failed: "+err.Error())
		return
	}
	_, _, programHandle, merr := s.msTargetMeta(ctx, cl, body.Target)
	if merr != nil {
		writeErr(w, 502, "target_detail failed: "+merr.Error())
		return
	}
	resp := map[string]any{
		"target_root": body.Target, "scan_id": diff.ScanID,
		"new": len(diff.NewHosts), "dead": len(diff.DeadHosts), "flapping": len(diff.Flapping),
		"events_created": 0, "program": programHandle, "linked": false,
	}
	if programHandle == "" {
		resp["warning"] = "target has no program handle; events not recorded"
		writeJSON(w, 200, resp)
		return
	}
	var programID int64
	qerr := s.m.pg.QueryRow(`SELECT id FROM bounty_programs WHERE platform='hackerone' AND handle=$1`, programHandle).Scan(&programID)
	if qerr != nil {
		resp["warning"] = "program not found (sync the target first)"
		writeJSON(w, 200, resp)
		return
	}
	resp["linked"] = true
	created := 0
	emit := func(kind, summary, host, tag string) {
		payload, _ := json.Marshal(map[string]any{"host": host, "target_root": body.Target, "scan_id": diff.ScanID, "tag": tag})
		if isNew, ierr := s.m.pg.InsertProgramEvent(programID, kind, summary, payload, "mosaic:"+diff.ScanID+":"+tag+":"+host); ierr == nil && isNew {
			created++
		}
	}
	for _, host := range diff.NewHosts {
		emit("mosaic_new_host", "New verified host: "+host, host, "new")
		if juicy := msJuicyMatches(host); len(juicy) > 0 {
			emit("mosaic_juicy_host", fmt.Sprintf("Juicy new host: %s (%s)", host, strings.Join(juicy, ",")), host, "juicy")
		}
	}
	for _, host := range diff.DeadHosts {
		emit("mosaic_dead_host", "Host no longer verifying: "+host, host, "dead")
	}
	resp["events_created"] = created
	writeJSON(w, 200, resp)
}

// ---------- Findings browser + screenshots ----------

// GET /api/sync/mosaic/findings?target_root=&finding_type=&offset=&limit=
func (s *Server) syncMSFindings(w http.ResponseWriter, r *http.Request) {
	args := map[string]any{
		"offset": queryInt(r, "offset", 0),
		"limit":  queryInt(r, "limit", 100),
	}
	if v := r.URL.Query().Get("target_root"); v != "" {
		args["target_root"] = v
	}
	if v := r.URL.Query().Get("finding_type"); v != "" {
		args["finding_type"] = v
	}
	if r.URL.Query().Get("include_secrets") == "true" {
		args["include_secrets"] = true
	}
	s.msProxyCall(w, r, "list_findings", args)
}

// GET /api/sync/mosaic/shot/{host} — streams the stored PNG (404 JSON when none).
func (s *Server) syncMSHostScreenshot(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	cl, err := s.mosaicClient(ctx)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	defer cl.Close()
	text, err := cl.Call(ctx, "host_screenshot", map[string]any{"host": r.PathValue("host")})
	if err != nil {
		writeErr(w, 502, "host_screenshot failed: "+err.Error())
		return
	}
	var out struct {
		Exists    bool   `json:"exists"`
		PNGBase64 string `json:"png_base64"`
		Error     string `json:"error"`
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		writeErr(w, 502, "parsing host_screenshot failed: "+err.Error())
		return
	}
	if !out.Exists {
		msg := "no screenshot captured"
		if out.Error != "" {
			msg = out.Error
		}
		writeErr(w, 404, msg)
		return
	}
	png, err := base64.StdEncoding.DecodeString(out.PNGBase64)
	if err != nil {
		writeErr(w, 502, "decoding screenshot failed: "+err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=300")
	w.WriteHeader(200)
	_, _ = w.Write(png)
}

// POST /api/sync/mosaic/shot/{host}/take — capture now via mosaic's Chrome.
func (s *Server) syncMSTakeScreenshot(w http.ResponseWriter, r *http.Request) {
	s.msProxyCall(w, r, "take_screenshot", map[string]any{"host": r.PathValue("host")})
}
