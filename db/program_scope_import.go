package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// programScopeToTaskScope maps one declared program asset to a task_scope row.
// Scope semantics: "*.domain" authorizes every subdomain (root_domain kind matches
// the whole tree); any other declaration authorizes exactly that host (subdomain
// kind matches the exact domain). The task scope model has no path granularity, so a
// declared URL scopes its host.
func programScopeToTaskScope(assetType, identifier string) (kind, domain string, ok bool) {
	id := strings.TrimSpace(identifier)
	if id == "" {
		return "", "", false
	}
	var host string
	if strings.Contains(id, "://") {
		u, err := url.Parse(id)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		host = DomainKey(stripHostPort(u.Hostname()))
	} else {
		if strings.ContainsAny(id, " ") {
			return "", "", false
		}
		host = DomainKey(stripHostPort(id))
	}
	wildcard := strings.HasPrefix(host, "*.")
	host = strings.TrimPrefix(host, "*.")
	// CIDR/ip declarations are network scope, not host scope; the importer does not
	// silently turn 10.0.0.0/24 into a subdomain.
	if host == "" || strings.Contains(host, "/") || net.ParseIP(host) != nil {
		return "", "", false
	}
	if wildcard {
		root, _ := RootDomain(host)
		if root == "" {
			root = host
		}
		return "root_domain", root, true
	}
	return "subdomain", host, true
}

// programScopeToTaskScopeNet maps IP literal and CIDR program scope declarations
// (including URLs whose host is an IPv4/IPv6 literal, such as http://172.24.192.55:2021)
// to task_scope (kind='ip' or kind='cidr', net=<cidr>) rows.
func programScopeToTaskScopeNet(assetType, identifier string) (kind, netCIDR string, ok bool) {
	id := strings.TrimSpace(identifier)
	if id == "" {
		return "", "", false
	}
	candidate := id
	if strings.Contains(id, "://") {
		u, err := url.Parse(id)
		if err != nil || u.Hostname() == "" {
			return "", "", false
		}
		candidate = u.Hostname()
	} else if !strings.Contains(id, "/") {
		candidate = stripHostPort(id)
	}
	if strings.Contains(candidate, "/") {
		ip, ipNet, err := net.ParseCIDR(candidate)
		if err != nil || ip == nil || ipNet == nil {
			return "", "", false
		}
		ones, bits := ipNet.Mask.Size()
		if ones == bits {
			return "ip", ipNet.String(), true
		}
		return "cidr", ipNet.String(), true
	}
	ip := net.ParseIP(candidate)
	if ip == nil {
		return "", "", false
	}
	if v4 := ip.To4(); v4 != nil {
		return "ip", v4.String() + "/32", true
	}
	return "ip", ip.String() + "/128", true
}

// ImportProgramScope copies a program's declared assets into one task's scope with
// source='program'. Idempotent: an already present (kind, domain) row is skipped, so
// re-running after a program scope refresh only adds the delta. When the program is
// open-scope, the owning company is added as a company scope row instead of guessing
// subdomains.
func (d *DB) ImportProgramScope(taskID, programID int64) (int, error) {
	if taskID <= 0 || programID <= 0 {
		return 0, fmt.Errorf("task and program ids are required")
	}
	tx, err := d.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck

	var companyID int64
	var openScope bool
	if err := tx.QueryRow(`SELECT cp.company_id, bp.open_scope
FROM company_programs cp JOIN bounty_programs bp ON bp.id = cp.program_id WHERE cp.id=$1`, programID).
		Scan(&companyID, &openScope); err != nil {
		return 0, fmt.Errorf("read program %d: %w", programID, err)
	}

	inserted := 0
	insert := func(kind, domain string, compID *int64, reason string) error {
		res, err := tx.Exec(`INSERT INTO task_scope (task_id, kind, domain, company_id, source, reason)
SELECT $1,$2,$3,$4,'program',$5
WHERE NOT EXISTS (
  SELECT 1 FROM task_scope WHERE task_id=$1 AND kind=$2
    AND domain IS NOT DISTINCT FROM $3 AND company_id IS NOT DISTINCT FROM $4)`,
			taskID, kind, nullIfEmpty(domain), compID, reason)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n > 0 {
			inserted++
		}
		return nil
	}
	if openScope && companyID > 0 {
		if err := insert("company", "", &companyID, fmt.Sprintf("declared open-scope program %d", programID)); err != nil {
			return 0, err
		}
	}
	rows, err := tx.Query(`SELECT asset_type, identifier, eligible_for_submission FROM company_program_scope
WHERE company_program_id=$1 ORDER BY id`, programID)
	if err != nil {
		return 0, err
	}
	type asset struct {
		typ, identifier string
		eligible        bool
	}
	var assets []asset
	for rows.Next() {
		var a asset
		if err := rows.Scan(&a.typ, &a.identifier, &a.eligible); err != nil {
			rows.Close()
			return 0, err
		}
		assets = append(assets, a)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	for _, a := range assets {
		kind, domain, ok := programScopeToTaskScope(a.typ, a.identifier)
		if !ok {
			if netKind, netCIDR, netOK := programScopeToTaskScopeNet(a.typ, a.identifier); netOK && a.eligible {
				res, err := tx.Exec(`INSERT INTO task_scope (task_id, kind, net, source, reason)
SELECT $1, $2, $3::cidr, 'program', $4
WHERE NOT EXISTS (
  SELECT 1 FROM task_scope WHERE task_id=$1 AND kind=$2 AND net = $3::cidr)`,
					taskID, netKind, netCIDR, fmt.Sprintf("declared program asset %s", a.identifier))
				if err != nil {
					return 0, err
				}
				if n, _ := res.RowsAffected(); n > 0 {
					inserted++
				}
			}
			continue
		}
		if !a.eligible {
			// Always record explicit program exclusions (not just for open-scope
			// programs): a wildcard rule like *.cursor.sh + excluded host
			// authenticator.cursor.sh would otherwise allow the excluded host!
			exclusionDomain := programScopeExclusionDomain(a.identifier, domain)
			if _, err := tx.Exec(`INSERT INTO task_scope_exclusion (task_id, domain, reason, source)
VALUES ($1,$2,$3,'program')
ON CONFLICT (task_id, lower(domain)) DO NOTHING`,
				taskID, exclusionDomain, fmt.Sprintf("program exclusion %s", a.identifier)); err != nil {
				return 0, err
			}
			continue
		}
		if err := insert(kind, domain, nil, fmt.Sprintf("declared program asset %s", a.identifier)); err != nil {
			return 0, err
		}
	}
	return inserted, tx.Commit()
}

// programScopeExclusionDomain keeps a path-scoped program exclusion as
// host/path (the task_scope_exclusion convention) instead of flattening it to a
// host-wide block. Bare hosts/package-ish identifiers keep the scope parser's
// domain fallback.
func programScopeExclusionDomain(identifier, fallbackHost string) string {
	raw := strings.TrimSpace(identifier)
	low := strings.ToLower(raw)
	switch {
	case strings.HasPrefix(low, "https://"):
		raw = raw[len("https://"):]
	case strings.HasPrefix(low, "http://"):
		raw = raw[len("http://"):]
	}
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if slash := strings.IndexByte(raw, '/'); slash > 0 {
		host := strings.ToLower(strings.TrimSuffix(raw[:slash], "."))
		p := raw[slash:]
		if host != "" && p != "" && p != "/" {
			return host + p
		}
		if host != "" {
			return host
		}
	}
	return fallbackHost
}
