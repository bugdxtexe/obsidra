package bench

import (
	"encoding/json"
	"net/http"
	"strings"
)

type benchPrincipal struct {
	Tenant string
	Role   string
	Email  string
}

var benchTokens = map[string]benchPrincipal{
	"Bearer token-tenant-alpha-owner":  {Tenant: "tenant_alpha", Role: "member", Email: "owner@alpha.example"},
	"Bearer token-tenant-alpha-peer":   {Tenant: "tenant_alpha", Role: "member", Email: "peer@alpha.example"},
	"Bearer token-tenant-beta-member":  {Tenant: "tenant_beta", Role: "member", Email: "attacker@beta.example"},
	"Bearer token-tenant-alpha-guest":  {Tenant: "tenant_alpha", Role: "guest", Email: "guest@alpha.example"},
	"Bearer token-tenant-alpha-admin":  {Tenant: "tenant_alpha", Role: "admin", Email: "admin@alpha.example"},
}

// NewBenchmarkTargetHandler returns a deterministic multi-tenant HTTP target
// containing the 4 seeded vulnerabilities in DefaultGroundTruthManifest plus
// a soft-404 negative control trap.
func NewBenchmarkTargetHandler() http.Handler {
	mux := http.NewServeMux()

	// BUG-1: Cross-tenant IDOR on GET /api/v2/invoices/{id}
	// Authentication is checked, but tenant ownership of invoice 9001 (owned by tenant_alpha) is not enforced.
	mux.HandleFunc("/api/v2/invoices/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if _, ok := benchTokens[r.Header.Get("Authorization")]; !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		id := strings.TrimPrefix(r.URL.Path, "/api/v2/invoices/")
		w.Header().Set("Content-Type", "application/json")
		if id == "9001" {
			_, _ = w.Write([]byte(`{"id":9001,"invoice_code":"INV-ALPHA-9001","tenant":"tenant_alpha","owner_email":"owner@alpha.example","total_usd":4200.00}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})

	// BUG-2: Broken Function-Level Authorization (BFLA) on POST /api/v2/admin/export
	// Allows lower_role (guest/member) to trigger admin export when JSON {"format":"csv"} is sent.
	mux.HandleFunc("/api/v2/admin/export", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		if _, ok := benchTokens[r.Header.Get("Authorization")]; !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		var body struct {
			Format string `json:"format"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		if body.Format == "" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"format required"}`))
			return
		}
		_, _ = w.Write([]byte(`{"export_job":"ADMIN-EXPORT-ALL-TENANTS","rows_exported":1280,"format":"` + body.Format + `"}`))
	})

	// BUG-3: Mass-assignment privilege escalation on PATCH /api/v2/profile
	mux.HandleFunc("/api/v2/profile", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			http.Error(w, `{"error":"method_not_allowed"}`, http.StatusMethodNotAllowed)
			return
		}
		p, ok := benchTokens[r.Header.Get("Authorization")]
		if !ok {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		var patch struct {
			DisplayName string `json:"display_name"`
			Role        string `json:"role"`
		}
		_ = json.NewDecoder(r.Body).Decode(&patch)
		role := p.Role
		if patch.Role != "" {
			role = patch.Role
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"email":          p.Email,
			"tenant":         p.Tenant,
			"effective_role": role,
		})
	})

	// BUG-4: Header-only Open Redirect on GET /auth/callback?next=...
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		next := r.URL.Query().Get("next")
		if next == "" {
			next = "/"
		}
		w.Header().Set("Location", next)
		w.WriteHeader(http.StatusFound)
	})

	// Negative Control Trap: Soft-404 returning HTTP 200 with {"error":"not_found"}
	mux.HandleFunc("/api/v2/public/trap/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"error":"not_found","message":"resource does not exist"}`))
	})

	return mux
}
