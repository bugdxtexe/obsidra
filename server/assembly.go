package server

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"

	"obsidra-sdk/skill"
	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/db"
	"obsidra/runctx"
	"obsidra/traffic"
)

// assembledVisionAnalyzer is installed by Server startup so task-bound and
// conversation-bound ToolSets (notably mobile_pentest) can invoke analyze_image
// using the configured vision_profile_id instead of failing with nil analyzer.
var assembledVisionAnalyzer func(ctx context.Context, imagePath, question string) (string, error)

func wireAssembledVision(fn func(ctx context.Context, imagePath, question string) (string, error)) {
	assembledVisionAnalyzer = fn
}

// assembledTrafficURLResolver (AG-4) resolves a recorded traffic exchange id
// to its URL for ToolSet proof-role fingerprint keying. Installed at startup
// by wireToolsWithAccounts (which holds the Manager/traffic store); the
// wireTools closure has no Manager handle, hence the package-level seam,
// mirroring assembledVisionAnalyzer above. Nil → agent keeps its heuristic.
var assembledTrafficURLResolver func(id string) (string, bool)

func wireTrafficURLResolver(fn func(id string) (string, bool)) {
	assembledTrafficURLResolver = fn
	agent.SetDefaultTrafficURLResolver(fn)
}

// assembledTrafficStats returns the run's HTTP traffic totals and state_drift
// rows for one task from the traffic store (trafficTaskStats). Installed at
// startup next to the URL resolver; nil → graph_overview omits http_traffic.
var assembledTrafficStats func(taskID int64) (map[string]any, error)

func wireTrafficStats(fn func(taskID int64) (map[string]any, error)) {
	assembledTrafficStats = fn
	agent.SetDefaultTrafficStats(fn)
}

// trafficURLResolverFor adapts the traffic store to the agent seam:
// exchange id → recorded URL via ReadEvidence (the store's by-id reader).
// Nil store (capture disabled) resolves nothing.
func trafficURLResolverFor(tr *traffic.Traffic) func(id string) (string, bool) {
	return func(id string) (string, bool) {
		if tr == nil || strings.TrimSpace(id) == "" {
			return "", false
		}
		var found string
		err := tr.ReadEvidence(context.Background(), []string{id}, func(e traffic.EvidenceExchange) error {
			found = e.URL
			return nil
		})
		if err != nil || found == "" {
			return "", false
		}
		return found, true
	}
}

// wireAgentAugment connects the PG agent_visibility table into the agent runtime:
// an agent's visible skills are loaded from the filesystem and packed into one
// Skill meta-tool; its visible stdio MCP servers are spawned and expanded to
// mcp__server__tool. skillDir is the root directory of all skill subdirectories.
// hostTools, if set, returns runtime host tools (currently the traffic tools when
// capture is on) to add to EVERY agent's base list — the DB tools table then
// filters them per-agent binding. Empty/nil → no host tools this run (capture off).
func wireAgentAugment(pg *db.DB, skillDir string, hostTools func() ([]actool.CoreTool, map[string][]string), taskProxy func(taskID int64) (addr, ca string, ok bool)) {
	agent.SetSkillRoot(skillDir)
	agent.SetToolDeferral(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []string {
		return dynamicDeferredTools(pg, ctx, agentKey, tools)
	})
	agent.SetToolAugment(func(ctx context.Context, agentKey string) ([]actool.CoreTool, agent.DeferredInfo, func()) {
		a, err := pg.GetAgentByKey(agentKey)
		if err != nil || a == nil {
			return nil, agent.DeferredInfo{}, nil
		}
		var extra []actool.CoreTool

		// --- skills: load visible skills into reg (used for the Skill meta-tool
		// and to know which MCP servers are skill-gated). ---
		var reg *skill.Registry
		if names, _ := pg.AgentSkillNames(a.ID); len(names) > 0 {
			nameSet := make(map[string]bool, len(names))
			for _, n := range names {
				nameSet[n] = true
			}
			if allReg, err := loadSkillsConfined(skillDir); err == nil && allReg != nil {
				reg = skill.NewRegistry()
				for _, s := range allReg.List() {
					// match by directory name (Base of Dir), not by skill display Name
					if s.Dir != "" && nameSet[filepath.Base(s.Dir)] {
						reg.Add(s)
					}
				}
				if len(reg.List()) == 0 {
					reg = nil
				}
			}
		}
		// A server named by any visible skill's `mcps:` is skill-gated: its tools
		// are deferred + locked (not in the global block) until that skill loads.
		gated := map[string]bool{}
		if reg != nil {
			for _, s := range reg.List() {
				for _, srv := range s.MCPs {
					gated[srv] = true
				}
			}
		}

		// --- mcp: connect enabled servers that are directly visible to this agent
		// OR skill-gated (named in a visible skill's mcps field). Directly-visible
		// and NOT gated → global (unlocked from session start). Skill-gated →
		// deferred until that skill is invoked (regardless of direct visibility).
		var closers []io.Closer
		serverTools := map[string][]string{} // server name → its tool names
		var allNames, globalNames []string
		globalSet := map[string]bool{}
		{
			mcpIDs, _ := pg.AgentVisible(a.ID, "mcp")
			want := idSet(mcpIDs)
			all, _ := pg.ListMCP()
			for _, m := range all {
				if !m.Enabled {
					continue
				}
				directVisible := want[m.ID]
				skillGated := gated[m.Name]
				if !directVisible && !skillGated {
					continue // neither directly visible nor referenced by a visible skill
				}
				// Browser egress is task-scoped: when the current run's task has a
				// capture proxy (jump host or rotating egress pool), spawn a copy of the
				// browser MCP whose --proxy-server points at that proxy, so browser
				// traffic rotates with the task instead of the instance-wide lane.
				mcp := m
				if taskID := runctx.From(ctx).TaskID; taskID > 0 && m.Name == browserMCPName && taskProxy != nil {
					if addr, ca, ok := taskProxy(taskID); ok && addr != "" {
						mcp = browserMCPWithProxy(m, addr, ca)
					}
				}
				browserOutputDir := ""
				if mcp.Name == browserMCPName {
					if dir, derr := os.MkdirTemp("", "obsidra-browser-mcp-*"); derr == nil {
						browserOutputDir = dir
						mcp = browserMCPWithOutputDir(mcp, dir)
					} else {
						log.Printf("[mcp] %s output dir unavailable: %v", m.Name, derr)
					}
				}
				cl, err := connectMCPWithRetry(ctx, mcp)
				if err != nil {
					log.Printf("[mcp] %s connection failed: %v", m.Name, err)
					continue
				}
				closer := &onceCloser{fn: cl.Close}
				closers = append(closers, closer)
				if browserOutputDir != "" {
					dir := browserOutputDir
					closers = append(closers, &onceCloser{fn: func() error { return os.RemoveAll(dir) }})
				}
				ts, err := cl.Tools(ctx)
				if err != nil {
					log.Printf("[mcp] %s tools/list failed: %v", m.Name, err)
					continue
				}
				syncMCPToolCache(pg, mcp, ts)
				// Transport-neutral sensitive-call enforcement: mcphttp filters
				// its own calls, a stdio client cannot, so wrap what it cannot
				// enforce. Without this the seeded (stdio) browser MCP server
				// served state-changing browser tools with no approval flow.
				wrapSensitive := !sensitiveCallEnforcingClient(cl)
				filtered := make([]actool.CoreTool, 0, len(ts))
				for _, t := range ts {
					if !mcpToolAllowed(m.Name, t.Name()) {
						continue // e.g. 2captcha scraping/search: admitted servers only
					}
					if wrapSensitive {
						t = wrapSensitiveMCPTool(t, m.Name)
					}
					filtered = append(filtered, t)
				}
				if browserMCPLeaseHook != nil && isBrowserMCPServer(mcp, ts) {
					var browserCleanup func()
					filtered, browserCleanup = browserMCPLeaseHook(ctx, closer.Close, mcp, ts, filtered, browserOutputDir)
					if browserCleanup != nil {
						closers = append(closers, &onceCloser{fn: func() error {
							browserCleanup()
							return nil
						}})
					}
				}
				for _, t := range filtered {
					extra = append(extra, t)
					if mcpToolsDeferred(m.Name) {
						allNames = append(allNames, t.Name()) // schema withheld, discovered via SearchExtraTools
					}
					serverTools[m.Name] = append(serverTools[m.Name], t.Name())
					if directVisible && !skillGated && mcpToolsDeferred(m.Name) {
						// directly visible and not gated → available from session start
						globalNames = append(globalNames, t.Name())
						globalSet[t.Name()] = true
					}
					// skill-gated tools stay out of globalNames; unlocked via unlockSkill()
				}
			}
		}

		// Shared call-gate: global MCP tools are unlocked from the start; skill-gated
		// ones are unlocked when their skill loads (or replayed from history — C2).
		unlock := actool.NewUnlockSet(globalNames...)
		unlockSkill := func(skillName string) {
			if reg == nil {
				return
			}
			if s, ok := reg.Get(skillName); ok {
				for _, srv := range s.MCPs {
					unlock.Add(serverTools[srv]...)
				}
			}
		}

		// Skill meta-tool: on load, unlock the skill's MCPs and reveal their names
		// (the ones not already in the global block).
		if reg != nil {
			reg.OnInvoke = func(s skill.Skill) string {
				unlockSkill(s.Name)
				var reveal []string
				for _, srv := range s.MCPs {
					for _, n := range serverTools[srv] {
						if !globalSet[n] {
							reveal = append(reveal, n)
						}
					}
				}
				return actool.RenderDeferredToolsBlock(reveal)
			}
			// Attribution for the usage ledger: ToolAugment only gets (ctx, agentKey),
			// so the run's task/session ids ride in on the ctx (agent.RunInfo). Read it
			// once here — this closure is rebuilt per run, so the captured value always
			// belongs to this run.
			extra = append(extra, meterSkillTool(reg.Tool(), pg, reg, a.Key, agent.RunInfoFrom(ctx)))
		}

		// host tools (traffic / orchestration / custom) — added to every agent's base;
		// ToolResolve then keeps them only for agents the tool is bound to. Custom
		// tools flagged deferred contribute their names to the deferred wiring so
		// their schema is withheld (SearchExtraTools/ExecuteExtraTool), same as MCP.
		if hostTools != nil {
			ht, deferredBinds := hostTools()
			extra = append(extra, ht...)
			for name, boundAgents := range deferredBinds {
				if !contains(boundAgents, a.Key) {
					continue // only defer names this agent is actually bound to
				}
				allNames = append(allNames, name)       // schema withheld from the prompt
				globalNames = append(globalNames, name) // advertised in the deferred block
				globalSet[name] = true
				if unlock != nil {
					unlock.Add(name) // global deferred → callable from the start
				}
			}
		}
		cleanup := func() {
			for _, c := range closers {
				_ = c.Close()
			}
		}
		def := agent.DeferredInfo{
			Deferred:    allNames,
			GlobalNames: globalNames,
			Unlock:      unlock,
			UnlockSkill: unlockSkill,
		}
		return extra, def, cleanup
	})
}

func idSet(ids []int64) map[int64]bool {
	m := make(map[int64]bool, len(ids))
	for _, id := range ids {
		m[id] = true
	}
	return m
}

// seedPrompts writes each built-in agent's code-default prompt body into
// agent_prompts on startup — first-insert only (SeedPromptIfEmpty is a no-op once
// any version exists), so the DB becomes the authoritative editable source while
// user edits survive restarts. Runs after seedBuiltins has created the agent rows.
func seedPrompts(pg *db.DB) {
	for key, tmpl := range agent.BuiltinPromptSeeds() {
		a, err := pg.GetAgentByKey(key)
		if err != nil || a == nil {
			log.Printf("[prompts] seed %s skipped: agent does not exist (%v)", key, err)
			continue
		}
		if err := pg.SeedPromptIfEmpty(a.ID, tmpl); err != nil {
			log.Printf("[prompts] seed %s failed: %v", key, err)
		}
	}
}

// wireTools seeds the built-in tool catalog (idempotent, first-insert only so page
// edits survive restart) and wires the DB tools table into the agent runtime: at
// tool-assembly time each built-in tool is filtered by its agent binding / enabled
// flag and, if kept, wrapped so the model sees the DB-overridden description/schema
// and default args get injected. MCP/skill/host tools have no row and pass through.
func wireTools(pg *db.DB, domainReg map[string]actool.CoreTool) {
	agent.FindingTrafficBindingEnabled = func() bool { return pg.GetBool(settingAgentTrafficBinding, true) }
	// Seed the experiential KB corpus (idempotent by title; agent-written
	// entries accumulate alongside).
	if n, err := pg.SeedKBEntries(context.Background(), db.DefaultKBEntries()); err != nil {
		log.Printf("[kb] seed entries failed: %v", err)
	} else if n > 0 {
		log.Printf("[kb] seeded %d playbook entries", n)
	}
	// Seed the built-in domain tools (first-insert only; DO NOTHING preserves edits).
	// No startup prune: rows we didn't seed are left alone so future user-defined
	// custom tools (system=false, added via the UI) survive restarts.
	for _, s := range agent.BuiltinToolSeeds() {
		schema, _ := json.Marshal(s.Schema)
		agents, _ := json.Marshal(s.Agents)
		if err := pg.SeedTool(s.Key, s.Desc, schema, agents); err != nil {
			log.Printf("[tools] seed %s failed: %v", s.Key, err)
		}
	}
	// Idempotent schema/binding migrations for existing deployments whose tools
	// table was seeded before worker capability recording or structured rung fields:
	// 1. Ensure record_capability is bound to "worker" (as well as "planner") so
	//    workers can persist Rung-1/2 primitives directly into the capability ledger.
	// 2. Refresh record_chain_checkpoint schema/description so workers see
	//    current_rung (1..4) and artifact_paths.
	if row, err := pg.GetTool("record_capability"); err == nil && row != nil && !contains(row.Agents, "worker") {
		updatedAgents, _ := json.Marshal(append(append([]string(nil), row.Agents...), "worker"))
		_ = pg.UpdateTool(row.Key, row.Description, row.Schema, updatedAgents, row.Enabled)
	}
	for _, s := range agent.BuiltinToolSeeds() {
		if s.Key != "record_chain_checkpoint" {
			continue
		}
		if row, err := pg.GetTool(s.Key); err == nil && row != nil && !strings.Contains(string(row.Schema), `"current_rung"`) {
			schema, _ := json.Marshal(s.Schema)
			agents, _ := json.Marshal(row.Agents)
			_ = pg.UpdateTool(row.Key, s.Desc, schema, agents, row.Enabled)
		}
	}
	// Seed the traffic host tools so they're bindable per-agent like built-ins.
	// Default binding = worker (preserves prior behavior). Their runtime availability
	// is still gated by the global capture switch (hostTools() returns them only when
	// capture is on), so an off-capture binding simply never surfaces the tool.
	trafficAgents, _ := json.Marshal([]string{"worker"})
	for _, t := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := pg.SeedTool(t.Name(), t.Description(), schema, trafficAgents); err != nil {
			log.Printf("[tools] seed %s failed: %v", t.Name(), err)
		}
	}
	// bashInteractiveShellNote is appended to Bash's description ONLY for agents whose
	// interactive_shell is on, so Bash points at shell_open for interactive programs
	// without ever referencing a tool that isn't injected (§14.1/§14.2).
	const bashInteractiveShellNote = "\n\nFor programs that need interactive input (msfconsole / interactive ssh login / REPLs such as mysql, psql, python / password or yes/no prompts / nc reverse shell) do not use Bash (it has no stdin and will hang); use shell_open to start an interactive session (and shell_close when done). One-shot non-interactive commands still use Bash."
	agent.SetToolResolve(func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool {
		rows, err := pg.ListTools()
		if err != nil {
			log.Printf("[tools] reading the tools table failed, allowing by code default: %v", err)
			return tools
		}
		byKey := make(map[string]*db.Tool, len(rows))
		for _, t := range rows {
			byKey[t.Key] = t
		}
		runInfo := agent.RunInfoFrom(ctx)
		resolve := func(t actool.CoreTool, row *db.Tool) actool.CoreTool {
			var schema map[string]any
			if len(row.Schema) > 0 {
				_ = json.Unmarshal(row.Schema, &schema)
			}
			return meterTool(agent.DecorateTool(t, row.Description, schema), pg, row.Key, agentKey, runInfo)
		}
		out := tools[:0:0]
		for _, t := range tools {
			row, known := byKey[t.Name()]
			if !known { // MCP/skill/host tool: no row → untouched
				out = append(out, t)
				continue
			}
			if !row.Enabled || !contains(row.Agents, agentKey) {
				continue // disabled globally or not bound to this agent → drop
			}
			out = append(out, resolve(t, row))
		}
		// inject: domain tools bound to this agent in the DB but absent from the
		// incoming list. Covers agents (Auto, custom) whose base only has DefaultTools
		// and therefore never includes ToolSet-backed domain tools. Per-task instances
		// in the base always win: inList is built from the original incoming list so a
		// worker's own upsert_asset is never shadowed by the server-level registry copy.
		if len(domainReg) > 0 || runInfo.ExplorationID > 0 {
			inList := make(map[string]bool, len(tools))
			for _, t := range tools {
				inList[t.Name()] = true
			}
			var taskReg map[string]actool.CoreTool
			var taskTS *agent.ToolSet
			for _, row := range rows {
				if row.Kind == "shell" || !row.Enabled || !contains(row.Agents, agentKey) || inList[row.Key] {
					continue
				}
				// A task-bound run must never receive the server-level taskID=0 copy of a
				// domain tool: resolve from the task ToolSet first, fall back to the global
				// registry only for tools that legitimately work task-less. The task copy
				// also carries the task's coverage switch so a coverage-off task is not
				// silently re-handed list_untested_assets through the back door.
				var inst actool.CoreTool
				ok := false
				if runInfo.ExplorationID > 0 && pg != nil {
					if taskReg == nil {
						taskTS = agent.NewToolSet(pg.Exploration(runInfo.ExplorationID), agentKey)
						taskTS.SetTaskID(runInfo.TaskID)
						taskTS.SetOwnerNode(runInfo.IntentID)
						taskTS.SetTrafficURLResolver(assembledTrafficURLResolver) // AG-4: proof-role URL keying
						taskTS.SetTrafficStats(assembledTrafficStats)             // http_traffic block (status counts + state_drift)
						if assembledVisionAnalyzer != nil {
							taskTS.SetVisionAnalyzer(assembledVisionAnalyzer)
						}
						if as := pg.Assets(); as != nil {
							taskTS.SetAssetStore(as, as.Companies())
							taskTS.SetCoverageEnabled(as.CoverageEnabled(runInfo.TaskID))
						}
						taskReg = make(map[string]actool.CoreTool)
						for _, dt := range taskTS.AllDomainTools() {
							if taskTS.CoverageDisabled() && taskTS.IsCoverageOnlyTool(dt.Name()) {
								continue
							}
							taskReg[dt.Name()] = dt
						}
					}
					inst, ok = taskReg[row.Key]
				}
				// The registry fallback must not defeat the task's coverage switch: on a
				// coverage-disabled task a coverage-only tool (list_untested_assets) stays
				// out even though the server-level copy exists. go test -run
				// TestToolResolveInjectsTaskBoundInstancesAndHonorsCoverage proved the
				// fallback re-injected it (the registry copy also lacks task context).
				if !ok && !(taskTS != nil && taskTS.CoverageDisabled() && taskTS.IsCoverageOnlyTool(row.Key)) {
					inst, ok = domainReg[row.Key]
				}
				if !ok {
					continue // not a domain tool; custom/host tools are injected via hostTools()
				}
				out = append(out, resolve(inst, row))
			}
		}
		// shell hints: user-defined kind="shell" tools are not callable — they are
		// environment declarations that tell the model which command-line tools are
		// installed. Collect the ones bound to this agent and append to Bash's description.
		var shellHints []string
		for _, row := range rows {
			if row.Kind == "shell" && row.Enabled && contains(row.Agents, agentKey) {
				shellHints = append(shellHints, "- "+row.Key+": "+row.Description)
			}
		}
		if len(shellHints) > 0 {
			note := "\n\nThe following tools are installed in this bash environment and can be called directly through Bash:\n" + strings.Join(shellHints, "\n")
			for i, t := range out {
				if t.Name() == "Bash" {
					out[i] = agent.DecorateTool(t, t.Description()+note, t.InputSchema())
					break
				}
			}
		}
		// interactive shell: gated purely by the agent's interactive_shell flag (like
		// web_search), NOT by tools-table binding. When on, inject the 5 shell_* tools
		// and COUPLE the Bash description addendum so it points at shell_open — and never
		// dangles when off. See docs/interactive-shell-design.md §14.2.
		if !actool.InteractiveShellDisabled() {
			if a, err := pg.GetAgentByKey(agentKey); err == nil && a != nil && a.InteractiveShell {
				out = append(out, actool.ShellSessionTools()...)
				for i, t := range out {
					if t.Name() == "Bash" {
						out[i] = agent.DecorateTool(t, t.Description()+bashInteractiveShellNote, t.InputSchema())
						break
					}
				}
			}
		}
		return out
	})
}

func contains(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// buildDomainReg builds a name→CoreTool registry from a server-level ToolSet
// (real AssetStore, nil ExplorationStore, taskID=0). Used by ToolResolve to inject
// domain tools into agents (Auto, custom) that don't own a per-task ToolSet.
// nil as → returns nil (no injection, graceful degradation).
//
// The nil ExplorationStore is deliberate — these instances are task-less by
// construction — so every tool here must tolerate it. Asset/company tools do
// (they only need the AssetStore); the exploration-graph tools refuse with a
// clear message via ToolSet.needExploration. Binding one of them to a task-less
// agent in the tools table is therefore a useless tool, not a crash.
func buildDomainReg(as *db.AssetStore, trafficURLResolver func(id string) (string, bool)) map[string]actool.CoreTool {
	if as == nil {
		return nil
	}
	serverTS := agent.NewToolSet(nil, "")
	serverTS.SetTrafficURLResolver(trafficURLResolver) // AG-4: proof-role URL keying (nil-safe in agent)
	serverTS.SetAssetStore(as, as.Companies())
	if assembledVisionAnalyzer != nil {
		serverTS.SetVisionAnalyzer(assembledVisionAnalyzer)
	}
	reg := make(map[string]actool.CoreTool)
	for _, t := range serverTS.AllDomainTools() {
		if serverTS.RequiresExploration(t.Name()) {
			continue
		}
		reg[t.Name()] = t
	}
	return reg
}

func jsonStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func jsonStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

// browserMCPWithProxy returns a copy of the browser MCP configured to use proxy (and
// its CA) instead of the instance-wide capture proxy. The stored row is untouched:
// only this run's spawned process uses the task-scoped upstream.
func browserMCPWithProxy(src *db.MCPServer, proxy, cert string) *db.MCPServer {
	cp := *src
	args, env := browserProxyArgs(decodeStrSlice(cp.Args), proxy, cert)
	cp.Args = encodeJSON(args)
	e := decodeStrMap(cp.Env)
	delete(e, "NODE_EXTRA_CA_CERTS")
	for k, v := range env {
		e[k] = v
	}
	cp.Env = encodeJSON(e)
	return &cp
}
