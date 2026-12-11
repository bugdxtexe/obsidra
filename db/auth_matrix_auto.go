package db

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"log"
	"strings"
)

// ObservedIDInput is the DB-layer input for one extracted object ID.
type ObservedIDInput struct {
	ObjectType string
	Identifier string
}

// AuthMatrixSummary is the compact cross-worker auth & object ledger surfaced in
// graph_overview so the planner and sibling workers immediately see active principals,
// discovered object IDs, and untested cross-principal authorization cells.
type AuthMatrixSummary struct {
	PrincipalsCount      int                   `json:"principals_count"`
	ObservedObjectsCount int                   `json:"observed_objects_count"`
	TotalCells           int                   `json:"total_cells"`
	UntestedCells        int                   `json:"untested_cells"`
	AnomalyCells         int                   `json:"anomaly_cells"`
	Principals           []AuthPrincipalDigest `json:"principals,omitempty"`
	TopObservedObjects   []ObservedObjectItem  `json:"top_observed_objects,omitempty"`
}

type AuthPrincipalDigest struct {
	ID          int64  `json:"id"`
	RoleLabel   string `json:"role_label"`
	TenantLabel string `json:"tenant_label"`
	Fingerprint string `json:"fingerprint"`
	Status      string `json:"status"`
}

type ObservedObjectItem struct {
	ObjectType string `json:"object_type"`
	Identifier string `json:"identifier"`
	Tenant     string `json:"tenant_label"`
	ExchangeID string `json:"source_exchange_id,omitempty"`
}

// genericPrincipalCap is the maximum number of unnamed (generic-label)
// active principals per (task, role) before new fingerprints reuse an
// existing principal instead of minting another row (DB-10).
const genericPrincipalCap = 8

// genericPrincipalLockKey derives the advisory-lock key serializing generic
// principal mints for one (task, role). Collisions only cost concurrency.
func genericPrincipalLockKey(taskID int64, roleLabel string) int64 {
	h := fnv.New64a()
	_, _ = h.Write([]byte(strings.ToLower(roleLabel)))
	key := int64(h.Sum64() ^ uint64(taskID)*0x9e3779b97f4a7c15)
	if key == 0 {
		key = 7337741012
	}
	return key
}

func tailFP(fp string) string {
	if len(fp) > 6 {
		return fp[len(fp)-6:]
	}
	return fp
}

// upsertGenericPrincipal atomically (one tx + advisory xact lock) enforces
// the generic-principal cap: at/over the cap it reuses the exact fingerprint
// row if present, else the most recent active generic principal; under the
// cap it inserts (ON CONFLICT touch) as before. Returns (id, isNew, reused).
func (d *DB) upsertGenericPrincipal(ctx context.Context, taskID int64, authFP, roleLabel, principalLabel, authScheme, host string, rank int) (int64, bool, bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, false, false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, genericPrincipalLockKey(taskID, roleLabel)); err != nil {
		return 0, false, false, err
	}
	role := utf8Clean(roleLabel)
	var genericCount int
	var existingID int64
	if err := tx.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(MAX(id), 0)
FROM test_principals
WHERE task_id = $1 AND role_label = $2 AND tenant_label LIKE 'principal_%' AND session_status = 'active'`,
		taskID, role).Scan(&genericCount, &existingID); err != nil {
		return 0, false, false, err
	}
	if genericCount >= genericPrincipalCap && existingID > 0 {
		var exactID int64
		if err := tx.QueryRowContext(ctx, `SELECT id FROM test_principals WHERE task_id=$1 AND vault_account_id=$2 LIMIT 1`, taskID, authFP).Scan(&exactID); err == nil && exactID > 0 {
			if err := tx.Commit(); err != nil {
				return 0, false, false, err
			}
			return exactID, false, true, nil
		}
		if err := tx.Commit(); err != nil {
			return 0, false, false, err
		}
		return existingID, false, true, nil
	}
	metaBytes, _ := json.Marshal(map[string]string{
		"auth_scheme": authScheme,
		"fingerprint": authFP,
		"host":        host,
	})
	var pid int64
	var isNew bool
	if err := tx.QueryRowContext(ctx, `
INSERT INTO test_principals (task_id, vault_account_id, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'active', now())
ON CONFLICT (task_id, tenant_label, role_label, vault_account_id)
DO UPDATE SET last_verified_at = now(), session_status = 'active'
RETURNING id, (xmax = 0)`,
		taskID, authFP, role, utf8Clean(principalLabel), rank, string(metaBytes)).Scan(&pid, &isNew); err != nil {
		return 0, false, false, err
	}
	if err := tx.Commit(); err != nil {
		return 0, false, false, err
	}
	return pid, isNew, false, nil
}

// RecordTrafficAuthArtifact idempotently upserts a traffic-observed principal and its
// observed object IDs into test_principals and observed_objects, and plans cross-principal
// auth_matrix_cells for object-ID routes on that task when >= 1 principal exists.
func (d *DB) RecordTrafficAuthArtifact(
	ctx context.Context,
	taskID int64,
	host, exchangeID, authFP, authScheme, principalLabel, roleLabel string,
	ids []ObservedIDInput,
) (principalsAdded, objectsAdded, cellsPlanned int, err error) {
	if d == nil || taskID <= 0 {
		return 0, 0, 0, nil
	}
	var principalID *int64
	if authFP != "" {
		if roleLabel == "" {
			roleLabel = "member"
		}
		isGenericLabel := false
		if principalLabel == "" {
			principalLabel = "principal_" + authFP
			isGenericLabel = true
		}
		rank := 10
		switch strings.ToLower(roleLabel) {
		case "admin", "owner", "superadmin":
			rank = 90
		case "dispatcher", "staff", "operator":
			rank = 60
		case "handset", "service":
			rank = 40
		}
		// Prevent session/CSRF cookie rotation from minting 200+ duplicate generic
		// principal rows on one task: once 8 unnamed fingerprints exist for a role,
		// reuse the most recent active generic principal instead of exploding the table.
		//
		// DB-10: the cap check + insert now run in ONE transaction under a
		// per-(task,role) pg_advisory_xact_lock. The old count-then-insert on
		// separate statements raced: N concurrent workers each saw count<8 and
		// all minted, blowing past the cap. The advisory lock serializes the
		// generic-principal decision per task+role across processes.
		if isGenericLabel {
			pid, isNew, reused, capErr := d.upsertGenericPrincipal(ctx, taskID, authFP, roleLabel, principalLabel, authScheme, host, rank)
			if capErr != nil {
				return 0, 0, 0, capErr
			}
			principalID = &pid
			if isNew {
				principalsAdded++
			}
			if reused {
				log.Printf("[auth-matrix] generic principal cap reached for task=%d role=%s: reusing principal %d (dropped mint for fingerprint …%s)", taskID, roleLabel, pid, tailFP(authFP))
			}
		}
		if principalID == nil {
			metaBytes, _ := json.Marshal(map[string]string{
				"auth_scheme": authScheme,
				"fingerprint": authFP,
				"host":        host,
			})
			var pid int64
			var isNew bool
			qerr := d.QueryRowContext(ctx, `
INSERT INTO test_principals (task_id, vault_account_id, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1, $2, $3, $4, $5, $6::jsonb, 'active', now())
ON CONFLICT (task_id, tenant_label, role_label, vault_account_id)
DO UPDATE SET last_verified_at = now(), session_status = 'active'
RETURNING id, (xmax = 0)`,
				taskID, authFP, utf8Clean(roleLabel), utf8Clean(principalLabel), rank, string(metaBytes)).Scan(&pid, &isNew)
			if qerr != nil {
				return 0, 0, 0, qerr
			}
			principalID = &pid
			if isNew {
				principalsAdded++
			}
		}
	}

	tenant := principalLabel
	if tenant == "" {
		tenant = "anonymous"
	}
	var newObjIDs []int64
	for _, ref := range ids {
		if strings.TrimSpace(ref.ObjectType) == "" || strings.TrimSpace(ref.Identifier) == "" {
			continue
		}
		var oid int64
		var isNew bool
		qerr := d.QueryRowContext(ctx, `
INSERT INTO observed_objects (task_id, object_type, object_identifier, owner_principal_id, tenant_label, source_exchange_id)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, object_type, object_identifier)
DO UPDATE SET owner_principal_id = COALESCE(observed_objects.owner_principal_id, EXCLUDED.owner_principal_id)
RETURNING id, (xmax = 0)`,
			taskID, utf8Clean(ref.ObjectType), utf8Clean(ref.Identifier), principalID, utf8Clean(tenant), utf8Clean(exchangeID)).Scan(&oid, &isNew)
		if qerr != nil {
			continue
		}
		if isNew {
			objectsAdded++
			newObjIDs = append(newObjIDs, oid)
		}
	}

	// Plan auth_matrix_cells for newly observed objects (or existing objects when a new principal arrives).
	if host != "" && (len(newObjIDs) > 0 || principalsAdded > 0) {
		targetObjIDs := newObjIDs
		if len(targetObjIDs) == 0 {
			if oRows, oerr := d.QueryContext(ctx, `SELECT id FROM observed_objects WHERE task_id=$1 ORDER BY id DESC LIMIT 15`, taskID); oerr == nil {
				for oRows.Next() {
					var oid int64
					if oRows.Scan(&oid) == nil {
						targetObjIDs = append(targetObjIDs, oid)
					}
				}
				oRows.Close()
			}
		}
		if len(targetObjIDs) > 0 {
			cellsPlanned = d.planMatrixCellsForHost(ctx, taskID, host, targetObjIDs)
		}
	}
	return principalsAdded, objectsAdded, cellsPlanned, nil
}

func (d *DB) planMatrixCellsForHost(ctx context.Context, taskID int64, host string, objectIDs []int64) int {
	// Load active principals for this task.
	// DB-10: privilege-diverse + recency-ordered selection instead of the
	// oldest 12 forever (which permanently froze out any principal minted
	// after the first dozen). Highest privilege first, then most recently
	// verified, so every planned matrix spans the roles that matter.
	pRows, err := d.QueryContext(ctx, `
SELECT id, task_id, vault_account_id, role_label, tenant_label, privilege_rank, session_status
FROM test_principals WHERE task_id = $1 AND session_status = 'active'
ORDER BY privilege_rank DESC, last_verified_at DESC NULLS LAST, id DESC LIMIT 12`, taskID)
	if err != nil {
		return 0
	}
	var principals []TestPrincipal
	for pRows.Next() {
		var p TestPrincipal
		if pRows.Scan(&p.ID, &p.TaskID, &p.VaultAccountID, &p.RoleLabel, &p.TenantLabel, &p.PrivilegeRank, &p.SessionStatus) == nil {
			principals = append(principals, p)
		}
	}
	pRows.Close()
	if len(principals) == 0 {
		return 0
	}

	// Load up to 20 object-ID or parameterized-path routes for this host (tolerating host:port).
	rRows, err := d.QueryContext(ctx, `
SELECT DISTINCT r.id, r.task_id, r.authority, r.method, r.path_template
FROM canonical_routes r
LEFT JOIN canonical_inputs i ON i.route_id = r.id
WHERE r.task_id = $1
  AND SPLIT_PART(LOWER(r.authority), ':', 1) = LOWER($2)
  AND (i.is_object_id = true OR r.path_template LIKE '%{%')
ORDER BY r.id DESC LIMIT 20`, taskID, stripHostPort(host))
	if err != nil {
		return 0
	}
	var routes []CanonicalRoute
	for rRows.Next() {
		var r CanonicalRoute
		if rRows.Scan(&r.ID, &r.TaskID, &r.Authority, &r.Method, &r.PathTemplate) == nil {
			routes = append(routes, r)
		}
	}
	rRows.Close()
	if len(routes) == 0 {
		return 0
	}

	planned := 0
	dropped := 0 // DB-10: surface aggregate drop count instead of per-cell log spam
	for _, oid := range objectIDs {
		var obj ObservedObject
		if d.QueryRowContext(ctx, `SELECT id, task_id, object_type, object_identifier, owner_principal_id, tenant_label FROM observed_objects WHERE id=$1`, oid).
			Scan(&obj.ID, &obj.TaskID, &obj.ObjectType, &obj.ObjectIdentifier, &obj.OwnerPrincipalID, &obj.TenantLabel) != nil {
			continue
		}
		for _, r := range routes {
			cells := PlanAuthMatrixCells(r, &obj, principals)
			for _, cell := range cells {
				if cell.Relation == "owner" {
					continue // only queue cross-principal / unauthenticated authorization tests
				}
				// DB-10: ON CONFLICT DO NOTHING against the identity unique
				// index is race-free; the old NOT EXISTS check let two
				// concurrent planners both insert and collide on the index.
				res, ierr := d.ExecContext(ctx, `
INSERT INTO auth_matrix_cells (task_id, route_id, object_id, actor_principal_id, relation, verdict)
VALUES ($1::bigint, $2::bigint, $3::bigint, $4::bigint, $5::text, 'untested')
ON CONFLICT (route_id, COALESCE(object_id, 0), COALESCE(actor_principal_id, 0), relation) DO NOTHING`,
					taskID, cell.RouteID, cell.ObjectID, cell.ActorPrincipalID, cell.Relation)
				if ierr != nil {
					dropped++
					log.Printf("[auth-matrix] insert cell task=%d route=%d relation=%s failed: %v", taskID, cell.RouteID, cell.Relation, ierr)
				} else if n, _ := res.RowsAffected(); n > 0 {
					planned++
				}
			}
		}
	}
	if dropped > 0 {
		log.Printf("[auth-matrix] task=%d: planned %d cell(s), dropped %d cell insert(s) on error", taskID, planned, dropped)
	}
	return planned
}

// AuthMatrixSummaryForTask returns counts and top entries for the task's principals,
// observed objects, and auth matrix cells so the planner can dispatch targeted BOLA/BFLA.
func (d *DB) AuthMatrixSummaryForTask(ctx context.Context, taskID int64) (AuthMatrixSummary, error) {
	var out AuthMatrixSummary
	if d == nil || taskID <= 0 {
		return out, nil
	}
	logDiscarded(fmt.Sprintf("AuthMatrixSummaryForTask principals count task_id=%d", taskID), d.QueryRowContext(ctx, `SELECT COUNT(*) FROM test_principals WHERE task_id=$1`, taskID).Scan(&out.PrincipalsCount))
	logDiscarded(fmt.Sprintf("AuthMatrixSummaryForTask observed objects count task_id=%d", taskID), d.QueryRowContext(ctx, `SELECT COUNT(*) FROM observed_objects WHERE task_id=$1`, taskID).Scan(&out.ObservedObjectsCount))
	logDiscarded(fmt.Sprintf("AuthMatrixSummaryForTask matrix cells count task_id=%d", taskID), d.QueryRowContext(ctx, `
SELECT COUNT(*),
       COUNT(*) FILTER (WHERE verdict = 'untested'),
       COUNT(*) FILTER (WHERE verdict = 'anomaly_candidate')
FROM auth_matrix_cells WHERE task_id=$1`, taskID).Scan(&out.TotalCells, &out.UntestedCells, &out.AnomalyCells))

	if pRows, err := d.QueryContext(ctx, `
SELECT id, role_label, tenant_label, vault_account_id, session_status
FROM test_principals WHERE task_id=$1 ORDER BY privilege_rank DESC, id DESC LIMIT 12`, taskID); err == nil {
		for pRows.Next() {
			var p AuthPrincipalDigest
			if pRows.Scan(&p.ID, &p.RoleLabel, &p.TenantLabel, &p.Fingerprint, &p.Status) == nil {
				out.Principals = append(out.Principals, p)
			}
		}
		pRows.Close()
	}

	if oRows, err := d.QueryContext(ctx, `
SELECT object_type, object_identifier, tenant_label, source_exchange_id
FROM observed_objects WHERE task_id=$1 ORDER BY id DESC LIMIT 20`, taskID); err == nil {
		for oRows.Next() {
			var o ObservedObjectItem
			if oRows.Scan(&o.ObjectType, &o.Identifier, &o.Tenant, &o.ExchangeID) == nil {
				out.TopObservedObjects = append(out.TopObservedObjects, o)
			}
		}
		oRows.Close()
	}
	return out, nil
}
