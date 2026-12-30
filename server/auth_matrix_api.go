package server

import (
	"net/http"
	"sort"
	"strconv"
	"strings"
)

// taskAuthMatrix returns the operator-facing role coverage and authorization
// matrix for one task. Vault roles are requested identities; observed
// principals and matrix cells are host-discovered evidence. It never returns
// credentials.
func (s *Server) taskAuthMatrix(w http.ResponseWriter, r *http.Request) {
	taskID, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("id")), 10, 64)
	if err != nil || taskID <= 0 {
		writeErr(w, http.StatusBadRequest, "invalid task id")
		return
	}
	if _, ok := s.m.Task(strconv.FormatInt(taskID, 10)); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	host := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("host")))
	if host != "" {
		if normalized, ok := vaultHost(host); ok {
			host = normalized
		}
	}
	coverage, err := s.m.pg.RoleCoverageForTask(r.Context(), taskID, host)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to read authorization matrix")
		return
	}

	roles := map[string][]map[string]any{}
	note := ""
	vault, verr := serverAccountVault()
	if verr != nil {
		note = "test-account vault is unavailable; showing observed principals and matrix cells only"
	} else if records, lerr := vault.List(); lerr != nil {
		note = "test-account vault could not be read; showing observed principals and matrix cells only"
	} else {
		for _, rec := range records {
			if rec.TaskID != 0 && rec.TaskID != taskID {
				continue
			}
			recHost, ok := vaultHost(rec.Host)
			if host != "" && (!ok || recHost != host) {
				continue
			}
			role := strings.TrimSpace(rec.Role)
			if role == "" {
				role = "unassigned"
			}
			roles[role] = append(roles[role], map[string]any{
				"id": rec.ID, "host": rec.Host, "email": rec.Email,
				"status": rec.Status, "has_live_session": rec.HasLiveSession,
				"lease_owner": rec.LeaseOwner,
			})
		}
	}
	roleNames := make([]string, 0, len(roles))
	for role := range roles {
		roleNames = append(roleNames, role)
	}
	sort.Strings(roleNames)
	requested := make([]map[string]any, 0, len(roleNames))
	for _, role := range roleNames {
		requested = append(requested, map[string]any{
			"role": role, "count": len(roles[role]), "accounts": roles[role],
		})
	}
	var principals []map[string]any
	if ps, ok := coverage["observed_principals"].([]map[string]any); ok {
		principals = ps
	}
	missing := missingVaultRoles(roleNames, principals)
	cells, cerr := s.m.pg.ListUntestedAuthMatrixCellsForHost(r.Context(), taskID, host, 12)
	if cerr != nil {
		cells = nil
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":             taskID,
		"host":                host,
		"requested_roles":     requested,
		"observed_principals": coverage["observed_principals"],
		"matrix":              coverage["matrix"],
		"missing_roles":       missing,
		"untested_cells":      cells,
		"note":                note,
	})
}

// missingVaultRoles reports which vault roles have no traffic principal linked
// to a vault account. Only principals carrying a vault_account_ref count: the
// role_label of an unlinked traffic principal is a heuristic (member, device)
// and comparing it with vault role names (user, zota1...) marked every vault
// role as "missing" even when hundreds of principals were observed.
func missingVaultRoles(roleNames []string, principals []map[string]any) []string {
	linked := map[string]bool{}
	for _, p := range principals {
		ref, _ := p["vault_account_ref"].(string)
		if strings.TrimSpace(ref) == "" {
			continue
		}
		if role, _ := p["role_label"].(string); strings.TrimSpace(role) != "" {
			linked[strings.ToLower(strings.TrimSpace(role))] = true
		}
	}
	missing := make([]string, 0)
	for _, role := range roleNames {
		if !linked[strings.ToLower(strings.TrimSpace(role))] {
			missing = append(missing, role)
		}
	}
	return missing
}
