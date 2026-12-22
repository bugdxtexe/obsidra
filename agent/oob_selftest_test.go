package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"obsidra/db"
)

// recordingOOB is a fake collaborator whose hit list is filled by an httptest
// handler to simulate a callback endpoint this deployment actually records.
type recordingOOB struct {
	token string
	hits  []db.OOBHit
}

func (r *recordingOOB) NewOOBToken(context.Context, int64, string, time.Duration) (*db.OOBToken, error) {
	return &db.OOBToken{Token: r.token, TaskID: 5}, nil
}
func (r *recordingOOB) ListOOBHits(_ context.Context, _ int64, _ string, _ int64, _ int) ([]db.OOBHit, error) {
	return r.hits, nil
}
func (r *recordingOOB) OOBPublicURL() string { return "" }

type brokenOOB struct{ recordingOOB }

func (brokenOOB) ListOOBHits(context.Context, int64, string, int64, int) ([]db.OOBHit, error) {
	return nil, errors.New("boom")
}

// A callback URL served by something that does not record hits here (an external
// collaborator, a wrong host, an unreachable host) must come back verified=false
// so the worker knows an empty oob_hits is not a negative.
func TestOOBSelfProbeUnverifiedWhenNoHitRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Answers 200 like the external collaborator, but nothing is recorded.
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := &recordingOOB{token: strings.Repeat("a", 32)}
	if oobSelfProbe(context.Background(), c, srv.URL+"/oob/"+c.token, 5, c.token) {
		t.Fatal("probe reported verified although no hit was recorded")
	}
}

// When the callback endpoint records the probe hit, verified=true; and the
// self-test hit must never be shown as a callback from the target.
func TestOOBSelfProbeVerifiedWhenRecordedAndFiltered(t *testing.T) {
	c := &recordingOOB{token: strings.Repeat("a", 32)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.hits = append(c.hits, db.OOBHit{ID: 1, Token: c.token, TaskID: 5, UserAgent: r.UserAgent(), ReceivedAt: time.Now()})
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	if !oobSelfProbe(context.Background(), c, srv.URL+"/oob/"+c.token, 5, c.token) {
		t.Fatal("probe did not verify a recorded hit")
	}
	if vis := visibleOOBHits(c.hits); len(vis) != 0 {
		t.Fatalf("self-test hit leaked into visible callbacks: %+v", vis)
	}
	// A real callback stays visible next to the self-test hit.
	c.hits = append(c.hits, db.OOBHit{ID: 2, Token: c.token, TaskID: 5, UserAgent: "curl/8.0", ReceivedAt: time.Now()})
	if vis := visibleOOBHits(c.hits); len(vis) != 1 || vis[0].UserAgent != "curl/8.0" {
		t.Fatalf("visible callbacks = %+v, want only the real one", vis)
	}
	if oobSelfProbe(context.Background(), &brokenOOB{}, srv.URL+"/oob/x", 5, "x") {
		t.Fatal("lookup error must not verify the instrument")
	}
}

// A self-test hit must not vouch for a blind claim.
func TestOOBProofIgnoresSelfTestHit(t *testing.T) {
	fake := &fakeOOBCollaborator{hits: []db.OOBHit{{
		ID: 1, Token: strings.Repeat("b", 32), TaskID: 5, Proto: "http",
		UserAgent: db.OOBSelfTestUserAgent, ReceivedAt: time.Now(),
	}}}
	ts := &ToolSet{taskID: 5, oob: fake}
	if proven, _ := ts.oobProofForBlind(context.Background(), "blind SSRF via https://oob.example/oob/"+strings.Repeat("b", 32)); proven {
		t.Fatal("self-test hit vouched for a blind claim")
	}
}

// limitOOB is a collaborator whose ListOOBHits honours limit (newest first),
// like the real DB query.
type limitOOB struct {
	hits []db.OOBHit
}

func (l *limitOOB) NewOOBToken(context.Context, int64, string, time.Duration) (*db.OOBToken, error) {
	return &db.OOBToken{Token: strings.Repeat("c", 32), TaskID: 5}, nil
}
func (l *limitOOB) ListOOBHits(_ context.Context, _ int64, token string, afterID int64, limit int) ([]db.OOBHit, error) {
	out := []db.OOBHit{}
	for i := len(l.hits) - 1; i >= 0; i-- {
		h := l.hits[i]
		if h.ID <= afterID || (token != "" && h.Token != token) {
			continue
		}
		out = append(out, h)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}
func (l *limitOOB) OOBPublicURL() string { return "https://oob.example" }

// A real cited-token hit must not be masked by a newer self-test hit when the
// lookup is limited (regression for the limit=1 -> 5 fix).
func TestOOBProofCitedTokenNotMaskedBySelfTestHit(t *testing.T) {
	tok := strings.Repeat("c", 32)
	f := &limitOOB{hits: []db.OOBHit{
		{ID: 1, Token: tok, TaskID: 5, UserAgent: "curl/8.0", ReceivedAt: time.Now()},
		{ID: 2, Token: tok, TaskID: 5, UserAgent: db.OOBSelfTestUserAgent, ReceivedAt: time.Now()},
	}}
	ts := &ToolSet{taskID: 5, oob: f}
	if proven, _ := ts.oobProofForBlind(context.Background(), "blind SSRF via https://oob.example/oob/"+tok); !proven {
		t.Fatal("real cited-token hit was masked by a newer self-test hit")
	}
}
