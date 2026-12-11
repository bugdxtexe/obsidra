package agent

import (
	"context"
	"encoding/json"
	"strings"

	"obsidra-sdk/permission"
	actool "obsidra-sdk/tool"
)

// VisionActionAuthorizer supplies an independent engagement decision before an image leaves
// the machine. It exists because a screenshot can carry a session cookie, a customer record
// or an internal panel, and the image is sent to a third-party provider: the operator
// configured that provider once, but "configured once" is not the same as agreeing to this
// particular page. Nil is deliberately fail-closed, mirroring the account tools.
type VisionActionAuthorizer func(ctx context.Context, metadata json.RawMessage) permission.Decision

// AuthorizeVisionAnalysis is installed by the server using its approval workflow.
var AuthorizeVisionAnalysis VisionActionAuthorizer

// analyzeImage lets a worker read a screenshot it captured. The image goes to a separate
// vision profile and only a text summary comes back, which keeps image bytes out of the
// main conversation (they would blow the context window and be re-billed every turn) and
// keeps the vision spend visible on its own lane.
//
// The tool is only offered when the server wired an analyzer, so an install with no vision
// profile never sees a tool that would fail.
func (t *ToolSet) analyzeImage() actool.CoreTool {
	return readTool("analyze_image",
		"Read a screenshot or image file captured during this run and get a text description back. Use it for what text tools cannot see: login walls, captcha and 2FA prompts, admin panels, charts, rendered business logic, or a page that looks blocked. "+
			"Give a path inside this run's working directory (relative paths resolve there), or the absolute path of a screenshot this task's browser session returned (under the task's protected evidence directory). Ask a specific question when you know what you are looking for. "+
			"The image is sent to a separate vision model, so do not send files containing credentials you do not need read.",
		obj(map[string]any{
			"path":     str("image path, relative to this run's working directory (PNG or JPEG)"),
			"question": str("optional: what to look for, for example 'is there a login form and what fields does it have'"),
		}, "path"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if t.visionAnalyze == nil {
				return actool.Errorf("analyze_image is not available: no vision profile is configured. Ask the operator to set one on the vision settings, or reason from the captured HTML and traffic instead."), nil
			}
			var a struct {
				Path     string `json:"path"`
				Question string `json:"question"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			path := strings.TrimSpace(a.Path)
			if path == "" {
				return actool.Errorf("path is required"), nil
			}
			question := strings.TrimSpace(a.Question)
			if question == "" {
				question = "Describe what this screenshot shows and extract anything relevant to security testing: forms, fields, authentication state, error messages, versions, endpoints, and anything that looks like a restriction or a wall."
			}
			// Ask before the bytes move. A denied call never reaches the provider, so the
			// prompt is a real gate and not a notification after the fact.
			authorizeVision := CurrentAuthorizeVisionAnalysis()
			if authorizeVision == nil {
				return actool.Errorf("analyze_image needs an approval workflow, which is not available in this run; reason from the captured HTML and traffic instead"), nil
			}
			meta, _ := json.Marshal(map[string]string{"path": path, "question": question})
			if decision := authorizeVision(ctx, meta); decision.Behavior != permission.Allow {
				reason := strings.TrimSpace(decision.Message)
				if reason == "" {
					reason = "the operator did not approve sending this image to the vision provider"
				}
				return actool.Errorf("analyze_image was not approved: " + reason), nil
			}
			summary, err := t.visionAnalyze(ctx, path, question)
			if err != nil {
				return actool.Errorf("image analysis failed: " + err.Error()), nil
			}
			if strings.TrimSpace(summary) == "" {
				return actool.Text("the vision model returned no description; try a more specific question or a smaller crop"), nil
			}
			return actool.Text(summary), nil
		})
}
