package agent

import (
	"strings"
	"testing"

	"obsidra/db"
)

func TestIntentPayloadTextPrefersSummaryFields(t *testing.T) {
	cases := []struct {
		payload string
		want    string
	}{
		{`{"title":"Probe billing IDOR","objective":"x"}`, "Probe billing IDOR"},
		{`{"objective":"  climb the chain  "}`, "climb the chain"},
		{`{"unknown":42}`, `{"unknown":42}`},
		{`not json at all`, "not json at all"},
		{``, ""},
	}
	for _, tc := range cases {
		if got := intentPayloadText([]byte(tc.payload)); got != tc.want {
			t.Fatalf("intentPayloadText(%q) = %q, want %q", tc.payload, got, tc.want)
		}
	}
}

func TestBuildWorkerStatePackNilSafe(t *testing.T) {
	pack := buildWorkerStatePack(nil, nil)
	if !strings.Contains(pack, "Fresh-context state pack") {
		t.Fatalf("pack missing header: %q", pack)
	}
	if !strings.Contains(pack, "browser_session") {
		t.Fatalf("pack missing first-actions guidance: %q", pack)
	}
}

func TestBuildWorkerStatePackIncludesIntent(t *testing.T) {
	intent := &db.Node{Payload: []byte(`{"title":"Billing entitlement probe"}`), Anchors: []int64{11, 22}}
	pack := buildWorkerStatePack(nil, intent)
	if !strings.Contains(pack, "Billing entitlement probe") {
		t.Fatalf("pack missing intent text: %q", pack)
	}
	if !strings.Contains(pack, "11 22") {
		t.Fatalf("pack missing anchors: %q", pack)
	}
	if len([]rune(pack)) > statePackMaxRunes {
		t.Fatalf("pack exceeds cap: %d runes", len([]rune(pack)))
	}
}
