package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMobileToolsRegisteredWithValidSchemas(t *testing.T) {
	s := &Server{}
	for _, tool := range []struct {
		name string
		fn   func() interface {
			Name() string
			Description() string
			InputSchema() map[string]any
		}
	}{
		{mobilePipelineToolName, func() interface {
			Name() string
			Description() string
			InputSchema() map[string]any
		} {
			return s.toolMobilePipeline()
		}},
		{mobileDoctorToolName, func() interface {
			Name() string
			Description() string
			InputSchema() map[string]any
		} {
			return s.toolMobileDoctor()
		}},
	} {
		got := tool.fn()
		if got.Name() != tool.name {
			t.Fatalf("tool name = %q, want %q", got.Name(), tool.name)
		}
		if strings.TrimSpace(got.Description()) == "" {
			t.Fatalf("tool %s has empty description", tool.name)
		}
		if raw, err := json.Marshal(got.InputSchema()); err != nil || len(raw) < 2 {
			t.Fatalf("tool %s invalid schema: %v", tool.name, err)
		}
	}
}

func TestResolveSafeMobilePathRejectsEscape(t *testing.T) {
	dir := t.TempDir()
	apk := filepath.Join(dir, "sample.apk")
	_ = os.WriteFile(apk, []byte("zip"), 0o600)
	s := &Server{m: &Manager{dir: dir}}

	if got, err := s.resolveSafeMobilePath("sample.apk"); err != nil || got != apk {
		t.Fatalf("expected valid relative path, got %q err=%v", got, err)
	}
	if _, err := s.resolveSafeMobilePath("/etc/passwd"); err == nil {
		t.Fatalf("expected traversal/escape path /etc/passwd to be rejected")
	}
	if _, err := s.resolveSafeMobilePath("../../etc/passwd"); err == nil {
		t.Fatalf("expected relative traversal path to be rejected")
	}
}

func TestMobileDoctorReturnsLocalStatusWithoutCloud(t *testing.T) {
	s := &Server{}
	status := s.checkMobileDoctor(context.Background())
	if _, hasRevyl := status["revyl_cloud"]; hasRevyl {
		t.Fatalf("cloud mobile should remain deferred out of local mobile_doctor: %+v", status)
	}
	if rec, _ := status["recommended_runtime"].(string); rec == "" {
		t.Fatalf("expected non-empty recommended_runtime: %+v", status)
	}
}

func TestCancelTaskChatCancelsTaskTriggeredMobileConversations(t *testing.T) {
	ctx1, cancel1 := context.WithCancelCause(context.Background())
	ctx2, cancel2 := context.WithCancelCause(context.Background())
	s := &Server{
		chatCancel: map[string]context.CancelCauseFunc{
			"task:42:conv-1151": cancel1,
			"task:99:conv-1152": cancel2,
		},
	}
	if !s.cancelTaskChat("42", context.Canceled) {
		t.Fatalf("expected cancelTaskChat(42) to report cancellation")
	}
	if ctx1.Err() == nil {
		t.Fatalf("expected task 42 triggered conversation to be canceled")
	}
	if ctx2.Err() != nil {
		t.Fatalf("expected unrelated task 99 conversation to stay alive")
	}
}

func TestAssembledVisionWiresAnalyzeImageIntoDomainToolSet(t *testing.T) {
	prev := assembledVisionAnalyzer
	t.Cleanup(func() { assembledVisionAnalyzer = prev })
	called := false
	wireAssembledVision(func(_ context.Context, path, q string) (string, error) {
		called = true
		return "ok:" + path, nil
	})
	if assembledVisionAnalyzer == nil {
		t.Fatal("expected assembledVisionAnalyzer to be wired")
	}
	got, err := assembledVisionAnalyzer(context.Background(), "screen.png", "what is on screen")
	if err != nil || !called || got != "ok:screen.png" {
		t.Fatalf("unexpected vision wiring result: called=%v got=%q err=%v", called, got, err)
	}
}
