package db

import (
	"context"
	"database/sql"
	"strings"
)

// AuthMatrixUntestedCell is one planned-but-untested authorization cell joined
// with the route, observed object and actor principal context a worker needs to
// execute the sweep. The auth matrix is planned passively from captured
// traffic (PlanAuthMatrixCells); this read is the deterministic backlog those
// cells become when nobody has executed them yet.
type AuthMatrixUntestedCell struct {
	CellID           int64  `json:"cell_id"`
	RouteID          int64  `json:"route_id"`
	Method           string `json:"method"`
	Authority        string `json:"authority"`
	PathTemplate     string `json:"path_template"`
	OwnerExchangeID  string `json:"owner_exchange_id,omitempty"`
	ObjectID         *int64 `json:"object_id,omitempty"`
	ObjectType       string `json:"object_type,omitempty"`
	ObjectIdentifier string `json:"object_identifier,omitempty"`
	ActorPrincipalID *int64 `json:"actor_principal_id,omitempty"`
	ActorRole        string `json:"actor_role,omitempty"`
	ActorTenant      string `json:"actor_tenant,omitempty"`
	Relation         string `json:"relation"`
	Verdict          string `json:"verdict"`
}

// ListUntestedAuthMatrixCells returns the task's planned authorization matrix
// cells whose verdict is still 'untested', ordered so object-backed cells come
// before route-only cells. Rows that reference a route outside the task, or a
// principal/object that no longer exists, are dropped by the joins / task
// predicate: a stale row must never tell a worker to replay another task's
// route.
func (d *DB) ListUntestedAuthMatrixCells(ctx context.Context, taskID int64, limit int) ([]AuthMatrixUntestedCell, error) {
	return d.ListUntestedAuthMatrixCellsForHost(ctx, taskID, "", limit)
}

// ListUntestedAuthMatrixCellsForHost is the host-filtered form: the predicate
// runs in SQL before LIMIT, so ?host=B cannot be starved by 12 cells belonging
// to other hosts.
func (d *DB) ListUntestedAuthMatrixCellsForHost(ctx context.Context, taskID int64, host string, limit int) ([]AuthMatrixUntestedCell, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 25
	}
	if limit > 200 {
		limit = 200
	}
	rows, err := d.QueryContext(ctx, `
SELECT c.id, c.route_id, r.method, r.authority, r.path_template,
       CASE WHEN o.owner_principal_id IS NOT NULL AND o.source_route_id = c.route_id
            THEN COALESCE(NULLIF(o.source_exchange_id, ''), '')
            ELSE '' END,
       c.object_id, COALESCE(o.object_type, ''), COALESCE(o.object_identifier, ''),
       c.actor_principal_id, COALESCE(p.role_label, ''), COALESCE(p.tenant_label, ''),
       c.relation, c.verdict
FROM auth_matrix_cells c
JOIN canonical_routes r ON r.id = c.route_id AND r.task_id = c.task_id
LEFT JOIN observed_objects o ON o.id = c.object_id AND o.task_id = c.task_id
LEFT JOIN test_principals p ON p.id = c.actor_principal_id AND p.task_id = c.task_id
WHERE c.task_id = $1 AND c.verdict = 'untested'
  AND ($3 = '' OR lower(r.authority) = lower($3))
ORDER BY (c.object_id IS NULL), c.id
LIMIT $2`, taskID, limit, strings.TrimSpace(host))
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]AuthMatrixUntestedCell, 0, limit)
	for rows.Next() {
		var (
			cell    AuthMatrixUntestedCell
			object  sql.NullInt64
			actor   sql.NullInt64
			objType sql.NullString
			objID   sql.NullString
			role    sql.NullString
			tenant  sql.NullString
		)
		if err := rows.Scan(&cell.CellID, &cell.RouteID, &cell.Method, &cell.Authority, &cell.PathTemplate, &cell.OwnerExchangeID,
			&object, &objType, &objID, &actor, &role, &tenant, &cell.Relation, &cell.Verdict); err != nil {
			return nil, err
		}
		if object.Valid {
			v := object.Int64
			cell.ObjectID = &v
		}
		if actor.Valid {
			v := actor.Int64
			cell.ActorPrincipalID = &v
		}
		cell.ObjectType = objType.String
		cell.ObjectIdentifier = objID.String
		cell.ActorRole = role.String
		cell.ActorTenant = tenant.String
		out = append(out, cell)
	}
	return out, rows.Err()
}
