package db

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// FindingSubmission is one external submission-lifecycle transition for a
// finding, persisted as a findings_events row with kind='submission'. Keeping
// it in findings_events avoids a schema migration while preserving a full
// auditable timeline.
type FindingSubmission struct {
	ID         int64     `json:"id"`
	FindingID  int64     `json:"finding_id"`
	Status     string    `json:"status"`
	ExternalID string    `json:"external_id,omitempty"`
	Payout     string    `json:"payout,omitempty"`
	Notes      string    `json:"notes,omitempty"`
	Actor      string    `json:"actor,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

var findingSubmissionStatuses = map[string]bool{
	"ready": true, "submitted": true, "accepted": true, "duplicate": true,
	"rejected": true, "paid": true, "withdrawn": true,
}

// ValidFindingSubmissionStatus reports whether status is a tracked external
// submission lifecycle state.
func ValidFindingSubmissionStatus(status string) bool {
	return findingSubmissionStatuses[strings.ToLower(strings.TrimSpace(status))]
}

func normalizeFindingSubmissionStatus(status string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(status))
	if !findingSubmissionStatuses[s] {
		return "", fmt.Errorf("submission status must be one of ready, submitted, accepted, duplicate, rejected, paid, withdrawn")
	}
	return s, nil
}

// RecordFindingSubmission appends one submission-lifecycle transition. It
// requires a real external id once the finding leaves the local ready state.
func (d *DB) RecordFindingSubmission(ctx context.Context, findingID int64, status, externalID, payout, notes, actor string) (*FindingSubmission, error) {
	if d == nil || findingID <= 0 {
		return nil, fmt.Errorf("finding_id is required")
	}
	status, err := normalizeFindingSubmissionStatus(status)
	if err != nil {
		return nil, err
	}
	externalID = strings.TrimSpace(externalID)
	if status != "ready" && status != "withdrawn" && externalID == "" {
		return nil, fmt.Errorf("external_id (report URL or platform report id) is required for status %q", status)
	}
	var exists int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM findings WHERE id=$1`, findingID).Scan(&exists); err != nil {
		return nil, err
	}
	if exists == 0 {
		return nil, fmt.Errorf("finding %d not found", findingID)
	}
	prev, err := d.LatestFindingSubmission(ctx, findingID)
	if err != nil {
		return nil, err
	}
	fromStatus := ""
	oldExternal := ""
	if prev != nil {
		fromStatus = prev.Status
		oldExternal = prev.ExternalID
	}
	meta, _ := json.Marshal(map[string]string{"payout": strings.TrimSpace(payout), "notes": strings.TrimSpace(notes)})
	if strings.TrimSpace(actor) == "" {
		actor = "operator"
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO findings_events
(finding_id, kind, actor, from_status, to_status, field, old_value, new_value, note)
VALUES ($1,'submission',$2,$3,$4,'submission',$5,$6,$7) RETURNING id`,
		findingID, strings.TrimSpace(actor), fromStatus, status, oldExternal, externalID, string(meta)).Scan(&id)
	if err != nil {
		return nil, err
	}
	return &FindingSubmission{
		ID: id, FindingID: findingID, Status: status, ExternalID: externalID,
		Payout: strings.TrimSpace(payout), Notes: strings.TrimSpace(notes), Actor: strings.TrimSpace(actor), CreatedAt: time.Now().UTC(),
	}, nil
}

// FindingSubmissionHistory returns a finding's external submission timeline,
// newest first.
func (d *DB) FindingSubmissionHistory(ctx context.Context, findingID int64) ([]FindingSubmission, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, finding_id, to_status, COALESCE(new_value,''), note, actor, created_at
FROM findings_events WHERE finding_id=$1 AND kind='submission' ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingSubmission{}
	for rows.Next() {
		var s FindingSubmission
		var note string
		if err := rows.Scan(&s.ID, &s.FindingID, &s.Status, &s.ExternalID, &note, &s.Actor, &s.CreatedAt); err != nil {
			return nil, err
		}
		var meta struct {
			Payout string `json:"payout"`
			Notes  string `json:"notes"`
		}
		if json.Unmarshal([]byte(note), &meta) == nil {
			s.Payout, s.Notes = meta.Payout, meta.Notes
		} else {
			s.Notes = note
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// LatestFindingSubmission returns the newest submission event, or nil when
// the finding has not entered the external lifecycle.
func (d *DB) LatestFindingSubmission(ctx context.Context, findingID int64) (*FindingSubmission, error) {
	history, err := d.FindingSubmissionHistory(ctx, findingID)
	if err != nil || len(history) == 0 {
		return nil, err
	}
	return &history[0], nil
}

// FindingRootCauseCluster is a conservative read-only grouping of findings
// that likely describe one root cause: same vulnerability class and either a
// shared normalized endpoint or a near-identical title.
type FindingRootCauseCluster struct {
	ClusterID        string   `json:"cluster_id"`
	VulnClass        string   `json:"vulnclass"`
	PrimaryFindingID int64    `json:"primary_finding_id"`
	FindingIDs       []int64  `json:"finding_ids"`
	SharedEndpoints  []string `json:"shared_endpoints,omitempty"`
	SharedTerms      []string `json:"shared_terms,omitempty"`
}

type rootCauseFinding struct {
	id          int64
	vulnclass   string
	name        string
	summary     string
	status      string
	endpoints   map[string]bool
	terms       map[string]bool
	duplicateOf *int64
}

func findingTitleTerms(name string) map[string]bool {
	out := map[string]bool{}
	stop := map[string]bool{"the": true, "and": true, "for": true, "with": true, "from": true, "that": true, "this": true, "into": true, "via": true, "user": true, "users": true, "using": true}
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte(' ')
		}
	}
	for _, w := range strings.Fields(b.String()) {
		if len(w) >= 4 && !stop[w] {
			out[w] = true
		}
	}
	return out
}

func setIntersection(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// ListFindingRootCauseClusters groups a task's findings into likely root-cause
// clusters. It is advisory and read-only: the existing duplicate_of/case
// workflow remains the authoritative merge mechanism.
func (d *DB) ListFindingRootCauseClusters(ctx context.Context, taskID int64) ([]FindingRootCauseCluster, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, COALESCE(vulnclass,''), COALESCE(name,''), COALESCE(summary,''), COALESCE(status,''), duplicate_of
FROM findings WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var fs []*rootCauseFinding
	for rows.Next() {
		f := &rootCauseFinding{}
		if err := rows.Scan(&f.id, &f.vulnclass, &f.name, &f.summary, &f.status, &f.duplicateOf); err != nil {
			return nil, err
		}
		f.vulnclass = strings.ToLower(strings.TrimSpace(f.vulnclass))
		f.endpoints = endpointTokens(f.name + " " + f.summary)
		f.terms = findingTitleTerms(f.name)
		fs = append(fs, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	parent := make([]int, len(fs))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		if parent[x] != x {
			parent[x] = find(parent[x])
		}
		return parent[x]
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	for i := 0; i < len(fs); i++ {
		for j := i + 1; j < len(fs); j++ {
			if fs[i].vulnclass == "" || fs[i].vulnclass != fs[j].vulnclass {
				continue
			}
			sharedEP := setIntersection(fs[i].endpoints, fs[j].endpoints)
			sharedTerms := setIntersection(fs[i].terms, fs[j].terms)
			jaccard := 0.0
			unionTerms := len(fs[i].terms) + len(fs[j].terms) - len(sharedTerms)
			if unionTerms > 0 {
				jaccard = float64(len(sharedTerms)) / float64(unionTerms)
			}
			if len(sharedEP) > 0 || jaccard >= 0.6 {
				union(i, j)
			}
		}
	}
	groups := map[int][]*rootCauseFinding{}
	for i, f := range fs {
		root := find(i)
		groups[root] = append(groups[root], f)
	}
	var out []FindingRootCauseCluster
	for _, members := range groups {
		if len(members) < 2 {
			continue
		}
		sort.Slice(members, func(i, j int) bool {
			// Prefer a confirmed primary; otherwise lowest finding id.
			ci, cj := members[i].status == FindingConfirmed, members[j].status == FindingConfirmed
			if ci != cj {
				return ci
			}
			return members[i].id < members[j].id
		})
		primary := members[0].id
		ids := make([]int64, 0, len(members))
		epCount := map[string]int{}
		termCount := map[string]int{}
		for _, m := range members {
			ids = append(ids, m.id)
			for e := range m.endpoints {
				epCount[e]++
			}
			for t := range m.terms {
				termCount[t]++
			}
		}
		var sharedEP, sharedTerms []string
		for e, n := range epCount {
			if n >= 2 {
				sharedEP = append(sharedEP, e)
			}
		}
		for t, n := range termCount {
			if n >= 2 {
				sharedTerms = append(sharedTerms, t)
			}
		}
		sort.Strings(sharedEP)
		sort.Strings(sharedTerms)
		out = append(out, FindingRootCauseCluster{
			ClusterID: fmt.Sprintf("%s:%d", members[0].vulnclass, primary),
			VulnClass: members[0].vulnclass, PrimaryFindingID: primary,
			FindingIDs: ids, SharedEndpoints: sharedEP, SharedTerms: sharedTerms,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PrimaryFindingID < out[j].PrimaryFindingID })
	return out, nil
}
