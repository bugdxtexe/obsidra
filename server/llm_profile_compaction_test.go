package server

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestValidateLLMProfileCompactionThreshold(t *testing.T) {
	cases := []struct {
		name    string
		profile db.LLMProfile
		wantErr string
	}{
		{name: "zero is automatic", profile: db.LLMProfile{}},
		{name: "below minimum rejected", profile: db.LLMProfile{CompactionThresholdTokens: 999}, wantErr: "at least 1000"},
		{name: "fits explicit window", profile: db.LLMProfile{ContextWindowK: 200, CompactionThresholdTokens: 150000}},
		{name: "above explicit window rejected", profile: db.LLMProfile{ContextWindowK: 200, CompactionThresholdTokens: 200001}, wantErr: "cannot exceed the context window"},
		{name: "fits inferred 1M window", profile: db.LLMProfile{Model: "deepseek-v4.1-flash-1017", CompactionThresholdTokens: 800000}},
		{name: "above inferred 1M window rejected", profile: db.LLMProfile{Model: "deepseek-v4.1-flash-1017", CompactionThresholdTokens: 1000001}, wantErr: "cannot exceed the context window"},
		{name: "above default 200K window rejected", profile: db.LLMProfile{Model: "custom-model", CompactionThresholdTokens: 200001}, wantErr: "cannot exceed the context window"},
		{name: "exactly at window allowed", profile: db.LLMProfile{ContextWindowK: 32, CompactionThresholdTokens: 32000}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateLLMProfileCompactionThreshold(&tc.profile)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
	if err := validateLLMProfileCompactionThreshold(nil); err != nil {
		t.Fatalf("nil profile must be accepted as no-op, got %v", err)
	}
}
