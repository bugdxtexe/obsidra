package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log"
	"math"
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
	ID              int64  `json:"id"`
	RoleLabel       string `json:"role_label"`
	TenantLabel     string `json:"tenant_label"`
	Fingerprint     string `json:"fingerprint"`
	VaultAccountRef string `json:"vault_account_ref,omitempty"`
	Status          string `json:"status"`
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
		cellsPlanned += d.planRouteMatrixCellsForHost(ctx, taskID, host)
	}
	return principalsAdded, objectsAdded, cellsPlanned, nil
}

// planRouteMatrixCellsForHost plans role-only cells for state-changing and
// privileged routes that do not carry an object id. Object-backed planning
// alone leaves BFLA/collection/export/report routes invisible to the matrix.
func (d *DB) planRouteMatrixCellsForHost(ctx context.Context, taskID int64, host string) int {
	existing, cerr := d.authMatrixTaskCellCount(ctx, taskID)
	if cerr != nil {
		log.Printf("[auth-matrix] task cell count failed for task=%d (planning skipped): %v", taskID, cerr)
		return 0
	}
	if existing >= authMatrixTaskCellCap {
		return 0
	}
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
	rRows, err := d.QueryContext(ctx, `
SELECT DISTINCT r.id, r.task_id, r.authority, r.method, r.path_template
FROM canonical_routes r
WHERE r.task_id = $1
  AND split_part(lower(r.authority), ':', 1) = lower($2)
  AND (
    upper(r.method) IN ('POST','PUT','PATCH','DELETE')
    OR r.path_template ~* '(admin|internal|private|billing|payment|export|report|search|invite|role|account|graphql)'
  )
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
	planned := 0
	for _, r := range routes {
		for _, cell := range PlanAuthMatrixCells(r, nil, principals) {
			if existing+planned >= authMatrixTaskCellCap {
				return planned
			}
			if cell.Relation == "owner" {
				continue
			}
			res, ierr := d.ExecContext(ctx, `
INSERT INTO auth_matrix_cells (task_id, route_id, object_id, actor_principal_id, relation, verdict)
VALUES ($1::bigint, $2::bigint, NULL, $3::bigint, $4::text, 'untested')
ON CONFLICT (route_id, COALESCE(object_id, 0), COALESCE(actor_principal_id, 0), relation) DO NOTHING`,
				taskID, cell.RouteID, cell.ActorPrincipalID, cell.Relation)
			if ierr == nil {
				if n, _ := res.RowsAffected(); n > 0 {
					planned++
				}
			}
		}
	}
	return planned
}

func (d *DB) planMatrixCellsForHost(ctx context.Context, taskID int64, host string, objectIDs []int64) int {
	existing, cerr := d.authMatrixTaskCellCount(ctx, taskID)
	if cerr != nil {
		log.Printf("[auth-matrix] task cell count failed for task=%d (planning skipped): %v", taskID, cerr)
		return 0
	}
	if existing >= authMatrixTaskCellCap {
		return 0
	}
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
				if existing+planned >= authMatrixTaskCellCap {
					return planned
				}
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

// authMatrixTaskCellCap bounds the combinatorial authorization matrix per task.
// Without a cap, route x object x principal planning can create hundreds of
// thousands of untested cells that no worker can ever drain.
const authMatrixTaskCellCap = 5000

func (d *DB) authMatrixTaskCellCount(ctx context.Context, taskID int64) (int, error) {
	var n int
	// Count only still-untested cells: a long-lived task that resolved 5000
	// historical cells must still be able to plan a new host/object.
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM auth_matrix_cells WHERE task_id=$1 AND verdict='untested'`, taskID).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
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
SELECT id, role_label, tenant_label, vault_account_id, vault_account_ref, session_status
FROM test_principals WHERE task_id=$1 ORDER BY privilege_rank DESC, id DESC LIMIT 12`, taskID); err == nil {
		for pRows.Next() {
			var p AuthPrincipalDigest
			if pRows.Scan(&p.ID, &p.RoleLabel, &p.TenantLabel, &p.Fingerprint, &p.VaultAccountRef, &p.Status) == nil {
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

// AuthMatrixProbeInput records the outcome of one authorization-matrix probe.
// The row is the same (route, optional object, optional actor, relation) cell
// the passive planner creates; recording the probe updates that cell in place
// instead of duplicating it under a second outcome row.
type AuthMatrixProbeInput struct {
	TaskID           int64
	RouteID          int64
	ObjectID         *int64
	ActorPrincipalID *int64
	IntentID         *int64
	Relation         string
	ProbeExchangeID  string
	ProbeStatus      int
	SimilarityScore  *float64
	Verdict          string
}

func validAuthMatrixRelation(relation string) bool {
	switch relation {
	case "owner", "same_tenant_peer", "cross_tenant", "lower_role", "higher_role", "unauthenticated":
		return true
	}
	return false
}

func validAuthMatrixProbeVerdict(verdict string) bool {
	switch verdict {
	case "enforced", "anomaly_candidate", "confirmed_bypass", "blocked_env":
		return true
	}
	return false
}

// validateAuthMatrixCoordinates checks that every referenced row belongs to the
// supplied task. Foreign keys alone check existence, not ownership: a cell must
// never point at another task's route/object/principal.
func (d *DB) validateAuthMatrixCoordinates(ctx context.Context, taskID, routeID int64, objectID, actorID, intentID *int64) error {
	if d == nil || taskID <= 0 || routeID <= 0 {
		return fmt.Errorf("auth matrix probe requires task_id and route_id")
	}
	var owner int64
	if err := d.QueryRowContext(ctx, `SELECT task_id FROM canonical_routes WHERE id=$1`, routeID).Scan(&owner); err != nil {
		return fmt.Errorf("auth matrix route %d: %w", routeID, err)
	}
	if owner != taskID {
		return fmt.Errorf("auth matrix route %d belongs to task %d, not %d", routeID, owner, taskID)
	}
	check := func(label, query string, id *int64) error {
		if id == nil {
			return nil
		}
		if *id <= 0 {
			return fmt.Errorf("auth matrix %s id must be positive", label)
		}
		var rowTask int64
		if err := d.QueryRowContext(ctx, query, *id).Scan(&rowTask); err != nil {
			return fmt.Errorf("auth matrix %s %d: %w", label, *id, err)
		}
		if rowTask != taskID {
			return fmt.Errorf("auth matrix %s %d belongs to task %d, not %d", label, *id, rowTask, taskID)
		}
		return nil
	}
	if err := check("object", `SELECT task_id FROM observed_objects WHERE id=$1`, objectID); err != nil {
		return err
	}
	if err := check("principal", `SELECT task_id FROM test_principals WHERE id=$1`, actorID); err != nil {
		return err
	}
	if err := check("intent", `SELECT t.id FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE n.id=$1 AND n.kind='intent'`, intentID); err != nil {
		return err
	}
	return nil
}

// EnsureAuthMatrixCell plans (or reuses) one untested authorization cell. It is
// the write path campaign workers use for routes that lack the object IDs the
// passive traffic planner needs. ON CONFLICT keeps the same identity as
// planMatrixCellsForHost, including NULL object/actor coordinates.
func (d *DB) EnsureAuthMatrixCell(ctx context.Context, taskID, routeID int64, relation string, objectID, actorPrincipalID *int64) (int64, error) {
	if !validAuthMatrixRelation(relation) {
		return 0, fmt.Errorf("invalid auth matrix relation %q", relation)
	}
	if err := d.validateAuthMatrixCoordinates(ctx, taskID, routeID, objectID, actorPrincipalID, nil); err != nil {
		return 0, err
	}
	var objArg, actorArg any
	if objectID != nil {
		objArg = *objectID
	}
	if actorPrincipalID != nil {
		actorArg = *actorPrincipalID
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO auth_matrix_cells(task_id, route_id, object_id, actor_principal_id, relation, verdict)
VALUES ($1, $2, $3, $4, $5, 'untested')
ON CONFLICT (route_id, COALESCE(object_id, 0), COALESCE(actor_principal_id, 0), relation) DO NOTHING
RETURNING id`, taskID, routeID, objArg, actorArg, relation).Scan(&id)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("ensure auth matrix cell: %w", err)
	}
	// DO NOTHING returns no row when the planner already owns this cell.
	// Resolve that existing row under the same expression-index identity.
	if qerr := d.QueryRowContext(ctx, `
SELECT id FROM auth_matrix_cells
WHERE route_id=$1
  AND COALESCE(object_id,0)=COALESCE($2::bigint,0)
  AND COALESCE(actor_principal_id,0)=COALESCE($3::bigint,0)
  AND relation=$4`, routeID, objArg, actorArg, relation).Scan(&id); qerr != nil {
		return 0, fmt.Errorf("ensure auth matrix cell: %w (insert: %v)", qerr, err)
	}
	return id, nil
}

// RecordAuthMatrixProbe atomically records one real probe result on its cell.
// Retention semantics are additive with the passive planner: an existing
// untested cell keeps its id, the probe status/similarity/verdict are replaced
// only by this explicit write, and a foreign task's coordinates are refused.
//
// ProbeExchangeID is durable evidence provenance. Traffic-backed callers pass
// the recorded exchange id; the local campaign runner records its observation
// reference here because its capture store is PostgreSQL, not the SQLite proxy.
func (d *DB) RecordAuthMatrixProbe(ctx context.Context, in AuthMatrixProbeInput) (int64, error) {
	if !validAuthMatrixRelation(in.Relation) {
		return 0, fmt.Errorf("invalid auth matrix relation %q", in.Relation)
	}
	if !validAuthMatrixProbeVerdict(in.Verdict) {
		return 0, fmt.Errorf("invalid auth matrix probe verdict %q", in.Verdict)
	}
	if in.ProbeStatus < 0 || in.ProbeStatus > 599 {
		return 0, fmt.Errorf("invalid auth matrix probe status %d", in.ProbeStatus)
	}
	if in.SimilarityScore != nil && (math.IsNaN(*in.SimilarityScore) || math.IsInf(*in.SimilarityScore, 0) || *in.SimilarityScore < 0 || *in.SimilarityScore > 1) {
		return 0, fmt.Errorf("auth matrix similarity score must be in [0,1]")
	}
	ref := strings.TrimSpace(in.ProbeExchangeID)
	if ref == "" || len(ref) > 512 || strings.ContainsAny(ref, "\r\n\x00") {
		return 0, fmt.Errorf("auth matrix probe requires a bounded, single-line probe exchange reference")
	}
	if err := d.validateAuthMatrixCoordinates(ctx, in.TaskID, in.RouteID, in.ObjectID, in.ActorPrincipalID, in.IntentID); err != nil {
		return 0, err
	}
	var objArg, actorArg, intentArg, scoreArg any
	if in.ObjectID != nil {
		objArg = *in.ObjectID
	}
	if in.ActorPrincipalID != nil {
		actorArg = *in.ActorPrincipalID
	}
	if in.IntentID != nil {
		intentArg = *in.IntentID
	}
	if in.SimilarityScore != nil {
		scoreArg = *in.SimilarityScore
	}
	var id int64
	err := d.QueryRowContext(ctx, `
INSERT INTO auth_matrix_cells(task_id, route_id, object_id, actor_principal_id, relation,
                            probe_exchange_id, probe_status, similarity_score, verdict, intent_id, updated_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now())
ON CONFLICT (route_id, COALESCE(object_id, 0), COALESCE(actor_principal_id, 0), relation) DO UPDATE
SET probe_exchange_id = EXCLUDED.probe_exchange_id,
    probe_status = EXCLUDED.probe_status,
    similarity_score = EXCLUDED.similarity_score,
    verdict = EXCLUDED.verdict,
    intent_id = COALESCE(EXCLUDED.intent_id, auth_matrix_cells.intent_id),
    updated_at = now()
WHERE auth_matrix_cells.task_id = EXCLUDED.task_id
RETURNING id`, in.TaskID, in.RouteID, objArg, actorArg, in.Relation, ref, in.ProbeStatus, scoreArg, in.Verdict, intentArg).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("record auth matrix probe: %w", err)
	}
	return id, nil
}
