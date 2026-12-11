package agent

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// errOOBCollaborator fails every lookup.
type errOOBCollaborator struct{}

func (errOOBCollaborator) NewOOBToken(context.Context, int64, string, time.Duration) (*db.OOBToken, error) {
	return nil, errors.New("boom")
}
func (errOOBCollaborator) ListOOBHits(context.Context, int64, string, int64, int) ([]db.OOBHit, error) {
	return nil, errors.New("boom")
}
func (errOOBCollaborator) OOBPublicURL() string { return "https://oob.example" }

// AG-13: a callback lookup error is NOT proof. The gate fails closed
// (quarantine path) instead of vouching for the blind claim.
func TestOOBProofLookupErrorFailsClosed(t *testing.T) {
	ts := &ToolSet{taskID: 5, oob: errOOBCollaborator{}}
	cited := "blind SSRF via https://oob.example/oob/" + strings.Repeat("a", 32)
	if proven, _ := ts.oobProofForBlind(context.Background(), cited); proven {
		t.Error("cited-token lookup error must not prove a blind claim")
	}
	if proven, _ := ts.oobProofForBlind(context.Background(), "blind SSRF confirmed via callback"); proven {
		t.Error("token-less lookup error must not prove a blind claim")
	}
}

// AG-13: a token-less claim must not be vouched by any historical hit.
// Without a cited token (and without a known intent start to compare
// against), no hit counts.
func TestOOBProofTokenlessHistoricalHitDoesNotVouch(t *testing.T) {
	fake := &fakeOOBCollaborator{hits: []db.OOBHit{{
		ID: 1, Token: strings.Repeat("b", 32), TaskID: 5, Proto: "http",
		RemoteAddr: "203.0.113.9", ReceivedAt: time.Now(),
	}}}
	ts := &ToolSet{taskID: 5, oob: fake}
	if proven, _ := ts.oobProofForBlind(context.Background(), "blind SSRF confirmed via callback, remote_addr 203.0.113.9"); proven {
		t.Error("token-less claim was vouched by a historical task hit")
	}
}

// AG-13: a token-less claim may be proven by a hit recorded AFTER the
// intent started (known start), but not by one from before it.
func TestOOBProofTokenlessHitAfterIntentStartProves(t *testing.T) {
	start := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	fake := &fakeOOBCollaborator{hits: []db.OOBHit{{
		ID: 3, Token: strings.Repeat("d", 32), TaskID: 5, Proto: "http",
		RemoteAddr: "203.0.113.9", ReceivedAt: start.Add(-time.Hour),
	}}}
	ts := &ToolSet{taskID: 5, oob: fake}
	if proven, _ := ts.oobProofForBlindSince(context.Background(), "blind SSRF confirmed via callback", start); proven {
		t.Error("hit from before intent start must not prove a token-less claim")
	}
	fake.hits[0].ReceivedAt = start.Add(time.Minute)
	if proven, _ := ts.oobProofForBlindSince(context.Background(), "blind SSRF confirmed via callback", start); !proven {
		t.Error("hit after intent start must prove a token-less claim")
	}
}

// Control: a cited token with a recorded hit still proves the claim.
func TestOOBProofCitedTokenHitStillProves(t *testing.T) {
	tok := strings.Repeat("c", 32)
	fake := &fakeOOBCollaborator{hits: []db.OOBHit{{
		ID: 7, Token: tok, TaskID: 5, Proto: "dns", ReceivedAt: time.Now(),
	}}}
	ts := &ToolSet{taskID: 5, oob: fake}
	proven, detail := ts.oobProofForBlind(context.Background(), "blind XXE fetched https://oob.example/oob/"+tok)
	if !proven {
		t.Fatalf("cited token with a hit must prove, detail=%q", detail)
	}
}
