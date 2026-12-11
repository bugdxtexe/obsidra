package db

import (
	"context"
	"database/sql"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Finding cases consolidate findings that describe the same issue. The signature
// is deterministic (class plus normalised title), so the same bug reported from
// two workers, or twice from one, lands in one case without a model deciding.
type FindingCase struct {
	ID        int64               `json:"id"`
	TaskID    int64               `json:"task_id"`
	VulnClass string              `json:"vulnclass"`
	Signature string              `json:"signature"`
	CreatedAt time.Time           `json:"created_at"`
	Members   []FindingCaseMember `json:"members"`
}

// FindingCaseMember is one finding in a case; the first one is the primary and
// the rest are duplicates.
type FindingCaseMember struct {
	FindingID int64  `json:"finding_id"`
	Role      string `json:"role"`
}

var duplicateOfRE = regexp.MustCompile(`(?i)\bfindings?\s+#?(\d+)\b`)

// findingCaseSignature normalises a finding's identity: class and title, case
// folded, whitespace collapsed.
func findingCaseSignature(vulnclass, name string) string {
	fields := strings.Fields(strings.ToLower(vulnclass + " " + name))
	return strings.Join(fields, " ")
}

// LinkFindingCase links a finding to its case, creating the case on first sight.
// duplicate is true when this finding joined an existing case.
func (d *DB) LinkFindingCase(ctx context.Context, findingID int64) (caseID int64, duplicate bool, err error) {
	return linkFindingCase(ctx, d, findingID)
}

// caseQueryer is satisfied by *DB and *sql.Tx, so the worker's transactional write
// path can link a case in the same transaction as the finding.
type caseQueryer interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

// linkFindingCase is LinkFindingCase over any queryer.
func linkFindingCase(ctx context.Context, q caseQueryer, findingID int64) (caseID int64, duplicate bool, err error) {
	var taskID *int64
	var vulnclass, name string
	err = q.QueryRowContext(ctx, `SELECT task_id, vulnclass, COALESCE(name,'') FROM findings WHERE id=$1`, findingID).
		Scan(&taskID, &vulnclass, &name)
	if err == sql.ErrNoRows {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if taskID == nil {
		return 0, false, nil // a finding detached from its task has no case
	}
	signature := findingCaseSignature(vulnclass, name)
	if signature == "" {
		return 0, false, nil
	}
	err = q.QueryRowContext(ctx, `INSERT INTO finding_cases(task_id, vulnclass, signature)
VALUES($1,$2,$3) ON CONFLICT (task_id, signature) DO NOTHING RETURNING id`,
		*taskID, vulnclass, signature).Scan(&caseID)
	if err == sql.ErrNoRows {
		duplicate = true
		if err := q.QueryRowContext(ctx, `SELECT id FROM finding_cases WHERE task_id=$1 AND signature=$2`,
			*taskID, signature).Scan(&caseID); err != nil {
			return 0, false, err
		}
	} else if err != nil {
		return 0, false, err
	}
	role := "primary"
	if duplicate {
		role = "duplicate"
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO finding_case_members(case_id, finding_id, role)
VALUES($1,$2,$3) ON CONFLICT (case_id, finding_id) DO NOTHING`, caseID, findingID, role); err != nil {
		return 0, false, err
	}
	return caseID, duplicate, nil
}

// ListFindingCases returns a task's cases with their members, oldest case first.
func (d *DB) ListFindingCases(ctx context.Context, taskID int64) ([]FindingCase, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, task_id, vulnclass, signature, created_at
FROM finding_cases WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingCase
	for rows.Next() {
		var c FindingCase
		if err := rows.Scan(&c.ID, &c.TaskID, &c.VulnClass, &c.Signature, &c.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		members, err := d.findingCaseMembers(ctx, out[i].ID)
		if err != nil {
			return nil, err
		}
		out[i].Members = members
	}
	return out, nil
}

func (d *DB) findingCaseMembers(ctx context.Context, caseID int64) ([]FindingCaseMember, error) {
	rows, err := d.QueryContext(ctx, `SELECT finding_id, role FROM finding_case_members WHERE case_id=$1 ORDER BY role='duplicate', finding_id`, caseID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingCaseMember
	for rows.Next() {
		var m FindingCaseMember
		if err := rows.Scan(&m.FindingID, &m.Role); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// attachDuplicateCase puts findingID into the canonical finding's case as a duplicate,
// creating the canonical's case first when needed, and drops findingID's own case when
// that case held nothing else. All mutations run inside one transaction so a failed
// insert never leaves findingID orphaned from all cases.
func (d *DB) attachDuplicateCase(ctx context.Context, findingID, canonicalID int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck

	caseID, _, err := linkFindingCase(ctx, tx, canonicalID)
	if err != nil {
		return err
	}
	if caseID == 0 {
		return nil
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_case_members m
WHERE m.finding_id=$1 AND m.case_id <> $2
  AND (SELECT count(*) FROM finding_case_members x WHERE x.case_id=m.case_id) = 1`, findingID, caseID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO finding_case_members(case_id, finding_id, role)
VALUES($1,$2,'duplicate') ON CONFLICT (case_id, finding_id) DO UPDATE SET role='duplicate'`, caseID, findingID); err != nil {
		return err
	}
	// Remove cases that lost their last member in the move.
	if _, err := tx.ExecContext(ctx, `DELETE FROM finding_cases c WHERE c.task_id=(SELECT task_id FROM findings WHERE id=$1)
  AND NOT EXISTS (SELECT 1 FROM finding_case_members m WHERE m.case_id=c.id)`, findingID); err != nil {
		return err
	}
	return tx.Commit()
}

// LinkFindingCaseIfPossible is the best-effort hook finding creation uses: a
// consolidation failure must never lose the finding itself.
func (d *DB) LinkFindingCaseIfPossible(findingID int64) {
	if _, _, err := d.LinkFindingCase(context.Background(), findingID); err != nil {
		logDiscarded(fmt.Sprintf("LinkFindingCaseIfPossible finding_id=%d", findingID), err)
	}
}

// endpointTokens extracts normalised endpoint paths mentioned in free text, e.g.
// "POST /forgot-password" -> "/forgot-password". Used only by the conservative
// backfill fallback.
var endpointRE = regexp.MustCompile(`/[a-z0-9_{}./-]+`)

func endpointTokens(text string) map[string]bool {
	out := map[string]bool{}
	for _, raw := range endpointRE.FindAllString(strings.ToLower(text), -1) {
		e := strings.TrimRight(raw, ".,;:)]")
		e = regexp.MustCompile(`/v\d+`).ReplaceAllString(e, "")
		e = regexp.MustCompile(`/\{[a-z_]+\}`).ReplaceAllString(e, "/{id}")
		e = regexp.MustCompile(`/\d+`).ReplaceAllString(e, "/{id}")
		e = strings.TrimPrefix(e, "/api")
		if e == "" {
			continue
		}
		out[e] = true
	}
	return out
}

// BackfillFindingCases repairs a task written before duplicate_of was persisted and
// before the worker path linked cases. It recovers the canonical id from the triage
// prose ("Duplicate of finding N.") and consolidates exact repeats.
func (d *DB) BackfillFindingCases(ctx context.Context, taskID int64) (int, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, COALESCE(acceptance_reason,'') FROM findings
WHERE task_id=$1 AND status='duplicate' AND duplicate_of IS NULL`, taskID)
	if err != nil {
		return 0, err
	}
	type pair struct {
		id        int64
		canonical int64
	}
	var todo []pair
	for rows.Next() {
		var id int64
		var reason string
		if err := rows.Scan(&id, &reason); err != nil {
			rows.Close()
			return 0, err
		}
		if m := duplicateOfRE.FindStringSubmatch(reason); m != nil {
			var canonical int64
			if _, err := fmt.Sscan(m[1], &canonical); err == nil && canonical > 0 && canonical != id {
				todo = append(todo, pair{id: id, canonical: canonical})
			}
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, p := range todo {
		if _, err := d.Exec(`UPDATE findings SET duplicate_of=$1 WHERE id=$2`, p.canonical, p.id); err != nil {
			return 0, err
		}
		if err := d.attachDuplicateCase(ctx, p.id, p.canonical); err != nil {
			return 0, err
		}
	}
	// Legacy duplicates whose prose never named the canonical: link only when exactly
	// one same-class finding in the task covers the same endpoint. Never guess between
	// multiple candidates.
	type cand struct {
		id    int64
		class string
		text  string
	}
	var candidates []cand
	crows, err := d.QueryContext(ctx, `SELECT id, vulnclass, COALESCE(name,'')||' '||COALESCE(summary,'') FROM findings
WHERE task_id=$1 AND status<>'duplicate'`, taskID)
	if err != nil {
		return 0, err
	}
	for crows.Next() {
		var c cand
		if err := crows.Scan(&c.id, &c.class, &c.text); err != nil {
			crows.Close()
			return 0, err
		}
		candidates = append(candidates, c)
	}
	crows.Close()
	if err := crows.Err(); err != nil {
		return 0, err
	}
	var leftovers []int64
	lrows, err := d.QueryContext(ctx, `SELECT id FROM findings WHERE task_id=$1 AND status='duplicate' AND duplicate_of IS NULL`, taskID)
	if err != nil {
		return 0, err
	}
	for lrows.Next() {
		var id int64
		if err := lrows.Scan(&id); err != nil {
			lrows.Close()
			return 0, err
		}
		leftovers = append(leftovers, id)
	}
	lrows.Close()
	repaired := 0
	for _, dupID := range leftovers {
		var class, name, summary, reason string
		if err := d.QueryRow(`SELECT vulnclass, COALESCE(name,''), COALESCE(summary,''), COALESCE(acceptance_reason,'') FROM findings WHERE id=$1`, dupID).
			Scan(&class, &name, &summary, &reason); err != nil {
			continue
		}
		eps := endpointTokens(name + " " + summary)
		if len(eps) == 0 {
			continue
		}
		var match cand
		matches := 0
		for _, c := range candidates {
			if c.id == dupID || c.class != class {
				continue
			}
			ct := endpointTokens(c.text)
			shared := false
			for e := range eps {
				if ct[e] {
					shared = true
					break
				}
			}
			if shared {
				matches++
				match = c
			}
		}
		if matches != 1 {
			continue
		}
		note := strings.TrimSpace(reason)
		if note != "" {
			note += "\n\n"
		}
		note += fmt.Sprintf("Backfilled duplicate link: finding %d is the only same-endpoint candidate.", match.id)
		if _, err := d.SetFindingTriageWithDuplicate(dupID, FindingDuplicate, note, match.id); err != nil {
			continue
		}
		repaired++
	}

	// Exact repeats that never reached triage still deserve a case.
	frows, err := d.QueryContext(ctx, `SELECT id FROM findings WHERE task_id=$1 AND duplicate_of IS NULL`, taskID)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for frows.Next() {
		var id int64
		if err := frows.Scan(&id); err != nil {
			frows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	frows.Close()
	for _, id := range ids {
		d.LinkFindingCaseIfPossible(id)
	}
	return len(todo) + repaired, nil
}
