package server

import (
	"fmt"
	"net"
	"net/url"
	"strings"

	"obsidra/netguard"
)

// taskScopeAllowance builds the netguard private-network allowance from a task's
// explicitly declared scope. Public hosts still need TaskAllowsHostAuthorized.
func (s *Server) taskScopeAllowance(taskID int64) (func(string) bool, []*net.IPNet) {
	if taskID <= 0 || s == nil || s.m == nil || s.m.Assets() == nil {
		return nil, nil
	}
	scopes, err := s.m.Assets().ListTaskScope(taskID)
	if err != nil {
		return nil, nil
	}
	var domains []string
	var nets []*net.IPNet
	for _, sc := range scopes {
		switch sc.Kind {
		case "subdomain", "root_domain":
			if d := strings.ToLower(strings.TrimSpace(sc.Domain)); d != "" {
				domains = append(domains, d)
			}
		case "ip", "cidr":
			raw := strings.TrimSpace(sc.Net)
			if raw == "" {
				continue
			}
			if !strings.Contains(raw, "/") {
				raw += "/32"
			}
			if _, n, err := net.ParseCIDR(raw); err == nil {
				nets = append(nets, n)
			}
		}
	}
	hostAllowed := func(h string) bool {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		for _, d := range domains {
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		}
		return false
	}
	return hostAllowed, nets
}

// checkTaskURL is the shared authorization gate for workbench/recon HTTP:
// the host must be authorized for the task (when task-scoped), and the URL must
// pass netguard's hard SSRF blocks (private ranges only when the task declares
// them). Call it on the initial URL and every redirect hop.
func (s *Server) checkTaskURL(taskID int64, rawURL string) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("url must be a valid http:// or https:// URL")
	}
	if taskID > 0 {
		if s == nil || s.m == nil || s.m.Assets() == nil {
			return fmt.Errorf("task scope authorization is unavailable")
		}
		if excluded, reason, xerr := s.m.Assets().TaskExcludesURL(taskID, rawURL); xerr != nil {
			return fmt.Errorf("task scope path exclusion lookup failed: %w", xerr)
		} else if excluded {
			return fmt.Errorf("URL path is explicitly out of scope (%s)", reason)
		}
		allowed, aerr := s.m.Assets().TaskAllowsHostAuthorized(taskID, u.Hostname())
		if aerr != nil {
			return fmt.Errorf("task scope authorization lookup failed: %w", aerr)
		}
		if !allowed {
			return fmt.Errorf("host %s is outside this task's authorized scope", u.Hostname())
		}
	}
	allowHost, allowNets := s.taskScopeAllowance(taskID)
	if err := netguard.CheckURLScoped(rawURL, allowHost, allowNets); err != nil {
		return fmt.Errorf("blocked by SSRF/network guard: %w", err)
	}
	return nil
}
