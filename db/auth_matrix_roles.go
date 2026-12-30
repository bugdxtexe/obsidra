package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// authPrincipalRank mirrors the rank bands used by passive traffic discovery.
func authPrincipalRank(role string) int {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "admin", "owner", "superadmin":
		return 90
	case "dispatcher", "staff", "operator":
		return 60
	case "handset", "service":
		return 40
	case "guest", "viewer", "readonly", "read_only":
		return 5
	default:
		return 10
	}
}

// BindVaultPrincipal links a protected test-account vault record to the
// traffic-observed principal carrying its live session. The credential
// fingerprint remains in vault_account_id for replay/principal matching;
// vault_account_ref is the explicit link to the vault account id.
func (d *DB) BindVaultPrincipal(ctx context.Context, taskID int64, host, vaultRef, role, authFP, principalLabel, authScheme string) (int64, error) {
	if d == nil || taskID <= 0 {
		return 0, fmt.Errorf("bind vault principal: task_id is required")
	}
	vaultRef = strings.TrimSpace(vaultRef)
	authFP = strings.TrimSpace(authFP)
	if vaultRef == "" || authFP == "" {
		return 0, fmt.Errorf("bind vault principal: vault_account_ref and credential fingerprint are required")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	role = strings.TrimSpace(role)
	if role == "" {
		role = "member"
	}
	principalLabel = strings.TrimSpace(principalLabel)
	if principalLabel == "" {
		principalLabel = "vault_" + vaultRef
	}
	meta, _ := json.Marshal(map[string]string{
		"auth_scheme":       strings.TrimSpace(authScheme),
		"fingerprint":       authFP,
		"host":              host,
		"vault_account_ref": vaultRef,
	})
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("bind vault principal: %w", err)
	}
	defer tx.Rollback() //nolint:errcheck

	var id int64
	err = tx.QueryRowContext(ctx, `
UPDATE test_principals
SET vault_account_ref=$3,
    auth_headers = auth_headers || $4::jsonb,
    role_label = $5,
    tenant_label = $6,
    privilege_rank = $7,
    session_status='active',
    last_verified_at=now()
WHERE id = (
    SELECT id FROM test_principals
    WHERE task_id=$1 AND vault_account_id=$2
    ORDER BY id
    LIMIT 1
)
RETURNING id`, taskID, authFP, vaultRef, string(meta), role, principalLabel, authPrincipalRank(role)).Scan(&id)
	if err == sql.ErrNoRows {
		err = tx.QueryRowContext(ctx, `
INSERT INTO test_principals
    (task_id, vault_account_id, vault_account_ref, role_label, tenant_label, privilege_rank, auth_headers, session_status, last_verified_at)
VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, 'active', now())
ON CONFLICT (task_id, tenant_label, role_label, vault_account_id)
DO UPDATE SET vault_account_ref=EXCLUDED.vault_account_ref,
              auth_headers=test_principals.auth_headers || EXCLUDED.auth_headers,
              session_status='active',
              last_verified_at=now()
RETURNING id`, taskID, authFP, vaultRef, role, principalLabel, authPrincipalRank(role), string(meta)).Scan(&id)
	}
	if err != nil {
		return 0, fmt.Errorf("bind vault principal: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("bind vault principal: %w", err)
	}
	return id, nil
}

// RoleCoverageForTask returns the observed principals and matrix counts for a
// task, optionally narrowed to one host. Vault roles are merged by the account
// tool, which owns the vault; this method supplies the observed side.
func (d *DB) RoleCoverageForTask(ctx context.Context, taskID int64, host string) (map[string]any, error) {
	if d == nil || taskID <= 0 {
		return nil, fmt.Errorf("role coverage: task_id is required")
	}
	host = strings.ToLower(strings.TrimSpace(host))
	principals := make([]map[string]any, 0, 12)
	args := []any{taskID}
	filter := ""
	if host != "" {
		filter = " AND lower(COALESCE(auth_headers->>'host',''))=$2"
		args = append(args, host)
	}
	rows, err := d.QueryContext(ctx, `
SELECT id, role_label, tenant_label, privilege_rank, session_status,
       COALESCE(vault_account_id,''), COALESCE(vault_account_ref,''),
       COALESCE(auth_headers->>'host','')
FROM test_principals
WHERE task_id=$1`+filter+`
ORDER BY privilege_rank DESC, id`, args...)
	if err != nil {
		return nil, fmt.Errorf("role coverage principals: %w", err)
	}
	for rows.Next() {
		var id int64
		var role, tenant, status, fingerprint, vaultRef, principalHost string
		var rank int
		if err := rows.Scan(&id, &role, &tenant, &rank, &status, &fingerprint, &vaultRef, &principalHost); err != nil {
			rows.Close()
			return nil, fmt.Errorf("role coverage principals: %w", err)
		}
		principals = append(principals, map[string]any{
			"id": id, "role_label": role, "tenant_label": tenant,
			"privilege_rank": rank, "session_status": status,
			"fingerprint": fingerprint, "vault_account_ref": vaultRef,
			"host": principalHost,
		})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	matrix := map[string]any{
		"total": 0, "untested": 0, "enforced": 0,
		"anomaly_candidate": 0, "confirmed_bypass": 0, "blocked_env": 0,
		"by_relation": map[string]int{},
	}
	mArgs := []any{taskID}
	mFilter := ""
	if host != "" {
		mFilter = " AND split_part(lower(r.authority),':',1)=$2"
		mArgs = append(mArgs, host)
	}
	mRows, err := d.QueryContext(ctx, `
SELECT c.verdict, c.relation, count(*)
FROM auth_matrix_cells c
JOIN canonical_routes r ON r.id=c.route_id
WHERE c.task_id=$1`+mFilter+`
GROUP BY c.verdict, c.relation`, mArgs...)
	if err != nil {
		return nil, fmt.Errorf("role coverage matrix: %w", err)
	}
	byVerdict := map[string]int{}
	byRelation := map[string]int{}
	total := 0
	for mRows.Next() {
		var verdict, relation string
		var count int
		if err := mRows.Scan(&verdict, &relation, &count); err != nil {
			mRows.Close()
			return nil, fmt.Errorf("role coverage matrix: %w", err)
		}
		byVerdict[verdict] += count
		byRelation[relation] += count
		total += count
	}
	if err := mRows.Err(); err != nil {
		mRows.Close()
		return nil, err
	}
	mRows.Close()
	matrix["total"] = total
	matrix["by_verdict"] = byVerdict
	matrix["by_relation"] = byRelation
	for _, key := range []string{"untested", "enforced", "anomaly_candidate", "confirmed_bypass", "blocked_env"} {
		matrix[key] = byVerdict[key]
	}
	// Distinct dimensions behind the cell count, so the UI can explain why the
	// queue is large (routes x observed objects x traffic principals).
	var routesN, objectsN, actorsN int
	logDiscarded("RoleCoverageForTask matrix dimensions task_id="+strconv.FormatInt(taskID, 10), d.QueryRowContext(ctx, `
SELECT count(DISTINCT c.route_id), count(DISTINCT c.object_id), count(DISTINCT c.actor_principal_id)
FROM auth_matrix_cells c
JOIN canonical_routes r ON r.id=c.route_id
WHERE c.task_id=$1`+mFilter, mArgs...).Scan(&routesN, &objectsN, &actorsN))
	matrix["routes"] = routesN
	matrix["objects"] = objectsN
	matrix["actors"] = actorsN
	// task_hosts lets task-scoped callers (the agent's role_coverage tool) scope
	// unscoped (task_id 0) global vault records to the task's hosts, exactly as
	// the HTTP handler does with TaskVaultHosts.
	taskHosts, herr := d.TaskVaultHosts(ctx, taskID)
	if herr != nil {
		taskHosts = nil
	}
	return map[string]any{
		"host":                host,
		"observed_principals": principals,
		"matrix":              matrix,
		"task_hosts":          taskHosts,
	}, nil
}

// TaskVaultHosts returns the lower-case hostnames (and root domains, matched as
// suffixes) that a task's vault accounts may legitimately belong to: declared
// task_scope domains, in-scope asset domains, canonical route authorities and
// observed traffic hosts. Used to scope global (task_id 0) vault records to the
// task on surfaces that do not pass an explicit host filter.
func (d *DB) TaskVaultHosts(ctx context.Context, taskID int64) ([]string, error) {
	if d == nil || taskID <= 0 {
		return nil, nil
	}
	rows, err := d.QueryContext(ctx, `
SELECT lower(domain) FROM task_scope WHERE task_id=$1 AND COALESCE(domain,'')<>''
UNION
SELECT lower(a.domain) FROM assets a JOIN task_scope ts ON ts.task_id=$1 AND (
     (ts.kind='root_domain' AND a.root_domain=ts.domain)
  OR (ts.kind='subdomain' AND a.domain=ts.domain)
  OR (ts.kind='company' AND a.company_id=ts.company_id))
WHERE COALESCE(a.domain,'')<>''
UNION
SELECT lower(split_part(authority, ':', 1)) FROM canonical_routes WHERE task_id=$1 AND COALESCE(authority,'')<>''
UNION
SELECT lower(host) FROM observations WHERE exploration_id=(SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1) AND COALESCE(host,'')<>''`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]string, 0, 8)
	seen := map[string]bool{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out, rows.Err()
}

// AuthMatrixProbeResolution is the resolved cell coordinate for one AuthMatrix
// replay result. OK=false means the result could not be attributed to a
// canonical route/principal in this task and must not be persisted.
type AuthMatrixProbeResolution struct {
	OK               bool
	RouteID          int64
	ObjectID         *int64
	ActorPrincipalID *int64
	Relation         string
}

type authMatrixPrincipalRef struct {
	ID     int64
	Role   string
	Tenant string
	Rank   int
}

func (d *DB) loadAuthMatrixPrincipal(ctx context.Context, taskID int64, fingerprint string) (*authMatrixPrincipalRef, error) {
	fingerprint = strings.TrimSpace(fingerprint)
	if fingerprint == "" {
		return nil, nil
	}
	var p authMatrixPrincipalRef
	err := d.QueryRowContext(ctx, `
SELECT id, role_label, tenant_label, privilege_rank
FROM test_principals
WHERE task_id=$1 AND vault_account_id=$2 AND session_status='active'
ORDER BY id DESC LIMIT 1`, taskID, fingerprint).Scan(&p.ID, &p.Role, &p.Tenant, &p.Rank)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ResolveAuthMatrixProbe maps one replayed endpoint/identity result back to the
// canonical route/object/principal coordinates. Only recorded, task-owned
// coordinates resolve; unmatched probes stay unpersisted rather than guessing.
func (d *DB) ResolveAuthMatrixProbe(ctx context.Context, taskID int64, sourceExchangeID, method, rawURL, ownerFP, actorFP string) (AuthMatrixProbeResolution, error) {
	var out AuthMatrixProbeResolution
	if d == nil || taskID <= 0 {
		return out, fmt.Errorf("resolve auth matrix probe: task_id is required")
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" {
		return out, nil
	}
	host := u.Hostname()
	path := TemplatePath(u.EscapedPath())
	if host == "" || path == "" || strings.TrimSpace(method) == "" {
		return out, nil
	}
	var routeID int64
	err = d.QueryRowContext(ctx, `
SELECT id FROM canonical_routes
WHERE task_id=$1
  AND upper(method)=upper($2)
  AND split_part(lower(authority),':',1)=lower($3)
  AND path_template=$4
ORDER BY id DESC LIMIT 1`, taskID, method, host, path).Scan(&routeID)
	if err == sql.ErrNoRows {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	out.RouteID = routeID

	// Prefer the object recorded from the same source exchange; fall back to a
	// path-segment identifier when the discovery row predates the exchange id.
	var objectID int64
	if strings.TrimSpace(sourceExchangeID) != "" {
		err = d.QueryRowContext(ctx, `
SELECT id FROM observed_objects
WHERE task_id=$1 AND source_exchange_id=$2
ORDER BY id DESC LIMIT 1`, taskID, sourceExchangeID).Scan(&objectID)
		if err == nil {
			out.ObjectID = &objectID
		} else if err != sql.ErrNoRows {
			return out, err
		}
	}
	if out.ObjectID == nil {
		for _, seg := range strings.Split(u.EscapedPath(), "/") {
			seg = strings.TrimSpace(seg)
			if seg == "" {
				continue
			}
			if err := d.QueryRowContext(ctx, `
SELECT id FROM observed_objects
WHERE task_id=$1 AND object_identifier=$2
ORDER BY id DESC LIMIT 1`, taskID, seg).Scan(&objectID); err == nil {
				out.ObjectID = &objectID
				break
			} else if err != sql.ErrNoRows {
				return out, err
			}
		}
	}

	owner, err := d.loadAuthMatrixPrincipal(ctx, taskID, ownerFP)
	if err != nil {
		return out, err
	}
	actor, err := d.loadAuthMatrixPrincipal(ctx, taskID, actorFP)
	if err != nil {
		return out, err
	}
	if actorFP == "" {
		out.Relation = "unauthenticated"
		out.OK = true
		return out, nil
	}
	if owner == nil || actor == nil || owner.ID == actor.ID {
		return out, nil
	}
	id := actor.ID
	out.ActorPrincipalID = &id
	switch {
	case actor.Tenant != owner.Tenant:
		out.Relation = "cross_tenant"
	case actor.Rank < owner.Rank:
		out.Relation = "lower_role"
	case actor.Rank > owner.Rank:
		out.Relation = "higher_role"
	default:
		out.Relation = "same_tenant_peer"
	}
	out.OK = true
	return out, nil
}
