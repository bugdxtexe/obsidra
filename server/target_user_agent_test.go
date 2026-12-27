package server

import (
	"net/http"
	"testing"

	"obsidra/requestpolicy"
)

// TestTaskUserAgentUsesCommonIdentity keeps the workbench's default target UA
// aligned with the rest of the assessment traffic so one task does not present
// several browser identities to the same origin.
func TestTaskUserAgentUsesCommonIdentity(t *testing.T) {
	s := &Server{}
	got := s.taskUserAgent(0)
	if got != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("taskUserAgent(0) = %q, want common assessment identity %q", got, requestpolicy.DefaultAssessmentUserAgent)
	}
}

func TestWorkbenchBrowserHeadersFillMissingDefaults(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://target.test/", nil)
	applyWorkbenchBrowserHeaders(req)
	if req.Header.Get("Accept") == "" {
		t.Fatal("workbench request has no Accept header; add the normal browser default")
	}
	if req.Header.Get("Accept-Language") == "" {
		t.Fatal("workbench request has no Accept-Language header; add the normal browser default")
	}
}
