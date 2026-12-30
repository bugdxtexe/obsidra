package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "obsidra-sdk/tool"
	"obsidra/runctx"
)

const mobileScreenWalkToolName = "mobile_screen_walk"

const mobileScreenWalkDescription = "Bounded screen walk on the leased Android device: repeatedly observes the foreground app's accessibility tree " +
	"(mobile_ui_observe) and taps the next safe clickable control (clickable, enabled, not editable/password, has text or description; never tapped twice) " +
	"through mobile_ui_action, recording each screen's fingerprint, visible texts and clickables plus each tap's delivery outcome. " +
	"Stops on a repeated screen fingerprint, no candidate left, or max_screens (default 5, max 10). " +
	"Uses the same serial/package/task ownership checks as mobile_ui_observe/action; evidence comes from those tools' snapshots. " +
	"Screens and taps are leads, not findings."

type mobileScreenWalkArgs struct {
	Serial        string `json:"serial"`
	Package       string `json:"package"`
	MaxScreens    int    `json:"max_screens"`
	RequestPrefix string `json:"request_prefix"`
	Screenshots   bool   `json:"screenshots"`
}

// mobileWalkCandidates returns the indices into nodes of the safe tap
// candidates for one screen: clickable, enabled, not editable/password, with a
// text or description, not yet tapped in this walk. Pure function.
func mobileWalkCandidates(nodes []MobileUINode, tapped map[int]bool, limit int) []int {
	out := make([]int, 0, 8)
	for i, n := range nodes {
		if tapped[i] {
			continue
		}
		if !n.Clickable || !n.Enabled || n.Editable || n.Password {
			continue
		}
		if strings.TrimSpace(n.Text) == "" && strings.TrimSpace(n.Description) == "" {
			continue
		}
		out = append(out, i)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

// mobileScreenSummary renders one observed screen as a compact map.
func mobileScreenSummary(s *MobileUISnapshot) map[string]any {
	if s == nil {
		return nil
	}
	texts := make([]string, 0, 12)
	clickables := 0
	for _, n := range s.Nodes {
		if n.Clickable {
			clickables++
		}
		t := strings.TrimSpace(n.Text)
		if t == "" {
			t = strings.TrimSpace(n.Description)
		}
		if t != "" && len(texts) < 12 {
			texts = append(texts, t)
		}
	}
	return map[string]any{
		"snapshot_id": s.ID,
		"fingerprint": s.Fingerprint,
		"nodes":       len(s.Nodes),
		"clickables":  clickables,
		"texts":       texts,
	}
}

func (s *Server) toolMobileScreenWalk() actool.CoreTool {
	return wrTool(mobileScreenWalkToolName, mobileScreenWalkDescription,
		objSchema(map[string]any{
			"serial":         strParam("adb serial returned by mobile_ensure_device"),
			"package":        strParam("Android package to walk (the task app)"),
			"max_screens":    map[string]any{"type": "integer", "description": "maximum screens to visit (default 5, max 10)"},
			"request_prefix": strParam("optional prefix for the per-tap request_id (default mwalk)"),
			"screenshots":    map[string]any{"type": "boolean", "description": "optional: capture a screenshot on each observe (default false, faster)"},
		}, "serial", "package"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a mobileScreenWalkArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("mobile_screen_walk: invalid input"), nil
			}
			if strings.TrimSpace(a.Serial) == "" || strings.TrimSpace(a.Package) == "" {
				return actool.Errorf("mobile_screen_walk: serial and package are required"), nil
			}
			if s == nil || s.m == nil {
				return actool.Errorf("mobile_screen_walk: server unavailable"), nil
			}
			maxScreens := a.MaxScreens
			if maxScreens <= 0 {
				maxScreens = 5
			}
			if maxScreens > 10 {
				maxScreens = 10
			}
			prefix := strings.TrimSpace(a.RequestPrefix)
			if prefix == "" {
				prefix = "mwalk"
			}
			taskID := ""
			if tid := runctx.From(ctx).TaskID; tid > 0 {
				taskID = strconv.FormatInt(tid, 10)
			}
			screenshot := a.Screenshots
			screens := make([]map[string]any, 0, maxScreens)
			taps := make([]map[string]any, 0, maxScreens)
			seen := map[string]bool{}
			stopped := "max_screens"
			for step := 0; step < maxScreens; step++ {
				if ctx.Err() != nil {
					stopped = "context_done"
					break
				}
				snap, oerr := s.MobileUIObserve(ctx, MobileUIObserveInput{Serial: strings.TrimSpace(a.Serial), TaskID: taskID, Package: strings.TrimSpace(a.Package), Screenshot: &screenshot})
				if oerr != nil {
					if len(screens) == 0 {
						return actool.Errorf("mobile_screen_walk: observe failed: " + oerr.Error()), nil
					}
					stopped = "observe_failed"
					break
				}
				fp := snap.Fingerprint
				if fp == "" {
					fp = snap.ID
				}
				if seen[fp] {
					stopped = "repeated_screen"
					break
				}
				seen[fp] = true
				screens = append(screens, mobileScreenSummary(snap))
				// Node ids ("nN") are indices into THIS snapshot: never carry a
				// tapped set across screens, or an index reused on the next screen
				// would be skipped as "already tapped".
				tapped := map[int]bool{}
				cands := mobileWalkCandidates(snap.Nodes, tapped, 1)
				if len(cands) == 0 {
					stopped = "no_candidate"
					break
				}
				idx := cands[0]
				tapped[idx] = true
				nodeID := "n" + strconv.Itoa(idx)
				reqID := fmt.Sprintf("%s-%d", prefix, step)
				outcome, aerr := s.MobileUIAction(ctx, MobileUIActionInput{Serial: strings.TrimSpace(a.Serial), TaskID: taskID, Package: strings.TrimSpace(a.Package), RequestID: reqID, SnapshotID: snap.ID, NodeID: nodeID, Action: "tap", Screenshot: &screenshot})
				tap := map[string]any{"node_id": nodeID, "request_id": reqID}
				if len(snap.Nodes) > idx {
					if t := strings.TrimSpace(snap.Nodes[idx].Text); t != "" {
						tap["text"] = t
					} else if d := strings.TrimSpace(snap.Nodes[idx].Description); d != "" {
						tap["description"] = d
					}
				}
				if aerr != nil {
					tap["delivered"] = false
					tap["error"] = aerr.Error()
					taps = append(taps, tap)
					stopped = "action_failed"
					break
				}
				tap["delivered"] = outcome != nil && outcome.ActionDelivered
				taps = append(taps, tap)
			}
			body := map[string]any{
				"action": "walk", "serial": strings.TrimSpace(a.Serial), "package": strings.TrimSpace(a.Package),
				"screens_visited": len(screens), "screens": screens, "taps": taps, "stopped": stopped,
				"note": "Screen/tap records are leads: confirm any effect with the observed evidence (snapshot_id, screenshot) and the traffic captured through the device proxy before report_finding.",
			}
			b, _ := json.Marshal(body)
			return actool.Text(string(b)), nil
		})
}
