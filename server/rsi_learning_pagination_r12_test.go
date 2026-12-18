package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"
	"time"

	"obsidra/db"
)

// F-L11: operator list handlers must pass before_id and KB q into SQL so older
// pages and older matches are not lost to a post-LIMIT in-memory filter.
func TestLearningR12OperatorListPaginationAppliedInSQL(t *testing.T) {
	s, pg := rsiTestServerWithDB(t)
	ctx := context.Background()
	uniq := fmt.Sprintf("r12pg%d", time.Now().UnixNano())

	// KB: create one older matching entry, then several newer non-matching rows.
	needleTitle := "r12 kb needle " + uniq
	needleDesc := "token " + uniq + "needle only here"
	needleID, err := pg.AddKBEntry(ctx, db.KBEntry{Title: needleTitle, Description: needleDesc, Detail: "detail", Tags: []string{"r12"}})
	if err != nil {
		t.Fatal(err)
	}
	var kbNewTitles []string
	for i := 0; i < 4; i++ {
		title := fmt.Sprintf("r12 kb newer %s %d", uniq, i)
		kbNewTitles = append(kbNewTitles, title)
		if _, err := pg.AddKBEntry(ctx, db.KBEntry{Title: title, Description: "no match here", Detail: "detail", Tags: []string{"r12"}}); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM kb_entries WHERE title LIKE $1`, "%"+uniq+"%")
	})
	rec := rsiMemoryCall(s.rsiKBList, http.MethodGet, "/api/rsi/kb?limit=1&q="+url.QueryEscape(uniq+"needle"), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("kb q list status = %d body=%s", rec.Code, rec.Body.String())
	}
	var kbResp struct {
		Entries []db.KBEntry `json:"entries"`
		HasMore bool         `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &kbResp); err != nil {
		t.Fatalf("kb resp json: %v body=%s", err, rec.Body.String())
	}
	if len(kbResp.Entries) != 1 || kbResp.Entries[0].ID != needleID {
		t.Fatalf("kb q page entries=%+v, want older match id %d (post-LIMIT filter bug)", kbResp.Entries, needleID)
	}

	// Legislation: 3 pending proposals, newest-first keyset pages of size 1.
	var legIDs []int64
	for i := 0; i < 3; i++ {
		id, _, err := pg.InsertLegislationProposal(ctx, db.LegislationProposal{
			Title: fmt.Sprintf("r12 leg %s %d", uniq, i), Description: "desc", Detail: "detail", Commands: []string{"echo r12"},
		})
		if err != nil {
			t.Fatal(err)
		}
		legIDs = append(legIDs, id)
	}
	t.Cleanup(func() {
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM legislation_proposals WHERE title LIKE $1`, "%"+uniq+"%")
	})
	// All pending proposals are returned newest first; request the newest page.
	rec = rsiMemoryCall(s.rsiLegislationList, http.MethodGet, "/api/rsi/legislation?status=pending&limit=1", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("legislation list = %d body=%s", rec.Code, rec.Body.String())
	}
	var legResp struct {
		Proposals  []db.LegislationProposal `json:"proposals"`
		HasMore    bool                     `json:"has_more"`
		NextBefore int64                    `json:"next_before_id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &legResp); err != nil {
		t.Fatalf("leg resp json: %v body=%s", err, rec.Body.String())
	}
	if len(legResp.Proposals) != 1 || !legResp.HasMore || legResp.Proposals[0].ID == 0 {
		t.Fatalf("legislation first page = %+v has_more=%v, want newest row with has_more", legResp.Proposals, legResp.HasMore)
	}
	if legResp.Proposals[0].ID < legIDs[0] {
		t.Fatalf("legislation first page newest id %d is older than created rows %v", legResp.Proposals[0].ID, legIDs)
	}
	if legResp.NextBefore != legResp.Proposals[0].ID && legResp.NextBefore != 0 {
		t.Fatalf("legislation next_before_id = %d, want last page id %d", legResp.NextBefore, legResp.Proposals[0].ID)
	}
	cursor := legResp.Proposals[0].ID
	rec = rsiMemoryCall(s.rsiLegislationList, http.MethodGet, fmt.Sprintf("/api/rsi/legislation?status=pending&limit=1&before_id=%d", cursor), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("legislation second page = %d body=%s", rec.Code, rec.Body.String())
	}
	var legResp2 struct {
		Proposals []db.LegislationProposal `json:"proposals"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &legResp2); err != nil {
		t.Fatal(err)
	}
	// There must be at least one older pending proposal (we created three), and
	// every returned id must be strictly below the cursor.
	if len(legResp2.Proposals) == 0 {
		t.Fatalf("legislation before_id page empty despite older pending rows (cursor=%d created=%v)", cursor, legIDs)
	}
	for _, p := range legResp2.Proposals {
		if p.ID >= cursor {
			t.Fatalf("legislation before_id page returned id %d >= cursor %d", p.ID, cursor)
		}
	}

	// Learnings: 3 rows for our own task, keyset pages of size 1.
	task, err := pg.CreateTask("r12 pagination task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = pg.DeleteTask(task.ID)
		_, _ = pg.ExecContext(context.Background(), `DELETE FROM target_learnings WHERE task_id=$1`, task.ID)
	})
	var learnIDs []int64
	for i := 0; i < 3; i++ {
		l, err := pg.AdmitTargetLearning(ctx, db.TargetLearning{
			TaskID: task.ID, Host: "api.lab.local", Kind: db.LearningKindFact, Line: fmt.Sprintf("r12 learning %s %d", uniq, i),
			EvidenceExchangeID: "ex:" + uniq + fmt.Sprint(i), DeathCondition: db.DeathCondition{Host: "api.lab.local", ContradictCodes: []int{403}},
		})
		if err != nil {
			t.Fatal(err)
		}
		learnIDs = append(learnIDs, l.ID)
	}
	rec = rsiMemoryCall(s.rsiLearningsList, http.MethodGet, fmt.Sprintf("/api/rsi/learnings?task_id=%d&limit=1", task.ID), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("learnings first page = %d body=%s", rec.Code, rec.Body.String())
	}
	var learnResp struct {
		Learnings []db.TargetLearning `json:"learnings"`
		HasMore   bool                `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &learnResp); err != nil {
		t.Fatalf("learnings json: %v body=%s", err, rec.Body.String())
	}
	if len(learnResp.Learnings) != 1 || learnResp.Learnings[0].ID != learnIDs[2] || !learnResp.HasMore {
		t.Fatalf("learnings first page = %+v has_more=%v, want newest id %d and more", learnResp.Learnings, learnResp.HasMore, learnIDs[2])
	}
	rec = rsiMemoryCall(s.rsiLearningsList, http.MethodGet, fmt.Sprintf("/api/rsi/learnings?task_id=%d&limit=1&before_id=%d", task.ID, learnResp.Learnings[0].ID), "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("learnings second page = %d body=%s", rec.Code, rec.Body.String())
	}
	var learnResp2 struct {
		Learnings []db.TargetLearning `json:"learnings"`
		HasMore   bool                `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &learnResp2); err != nil {
		t.Fatal(err)
	}
	if len(learnResp2.Learnings) != 1 || learnResp2.Learnings[0].ID != learnIDs[1] || !learnResp2.HasMore {
		t.Fatalf("learnings second page = %+v has_more=%v, want id %d and more", learnResp2.Learnings, learnResp2.HasMore, learnIDs[1])
	}
	rec = rsiMemoryCall(s.rsiLearningsList, http.MethodGet, fmt.Sprintf("/api/rsi/learnings?task_id=%d&limit=1&before_id=%d", task.ID, learnResp2.Learnings[0].ID), "", nil)
	var learnResp3 struct {
		Learnings []db.TargetLearning `json:"learnings"`
		HasMore   bool                `json:"has_more"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &learnResp3); err != nil {
		t.Fatal(err)
	}
	if len(learnResp3.Learnings) != 1 || learnResp3.Learnings[0].ID != learnIDs[0] || learnResp3.HasMore {
		t.Fatalf("learnings third page = %+v has_more=%v, want oldest id %d and no more", learnResp3.Learnings, learnResp3.HasMore, learnIDs[0])
	}
}
