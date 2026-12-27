package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"obsidra/account"
)

const (
	settingH1Gateways       = "h1_gateways_v1"
	settingH1GatewaysSeeded = "h1_gateways_seeded_v1"
	settingH1GatewayEmail   = "h1_gateway_email"
	warpSidecarImage        = "obsidra-warp:local"
	warpProxyPort           = 1080
)

// H1Gateway represents one HackerOne Gateway (Cloudflare Zero Trust WARP) team
// managed as an isolated persistent SOCKS5 sidecar container on the compose network.
type H1Gateway struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	TeamName       string   `json:"team_name"`
	ProgramHandles []string `json:"program_handles,omitempty"`
	MatchDomains   []string `json:"match_domains,omitempty"`
	ContainerName  string   `json:"container_name"`
	ProxyURL       string   `json:"proxy_url"`
	Status         string   `json:"status"` // online | stopped | auth_needed | error
	WarpTrace      string   `json:"warp_trace,omitempty"`
	LastError      string   `json:"last_error,omitempty"`
	LastCheckedAt  int64    `json:"last_checked_at,omitempty"`
}

var defaultH1Gateways = []H1Gateway{
	{
		ID:             "mtbank",
		Name:           "M&T Bank Bug Bounty",
		TeamName:       "efe31939ac434102b36c",
		ProgramHandles: []string{"mtbank", "m-t-bank"},
		MatchDomains:   []string{"mtb.com", "mandtbank.com"},
	},
	{
		ID:             "self-financial",
		Name:           "Self Financial",
		TeamName:       "1780f1276191974fd97f",
		ProgramHandles: []string{"self_financial", "self-financial", "selffinancial"},
		MatchDomains:   []string{"self.inc", "selffinancial.com"},
	},
	{
		ID:             "mount-sinai",
		Name:           "Mount Sinai Health Bounty",
		TeamName:       "99296abc7cbb9357188b",
		ProgramHandles: []string{"mount_sinai", "mount-sinai", "mountsinai"},
		MatchDomains:   []string{"mountsinai.org", "mssm.edu"},
	},
	{
		ID:             "sas",
		Name:           "SAS",
		TeamName:       "8efefa6715f48941ec01",
		ProgramHandles: []string{"sas"},
		MatchDomains:   []string{"sas.com"},
	},
	{
		ID:             "ebay",
		Name:           "eBay",
		TeamName:       "3804c15d803e609727ba",
		ProgramHandles: []string{"ebay"},
		MatchDomains:   []string{"ebay.com", "ebayinc.com", "ebaystatic.com"},
	},
	{
		ID:             "care",
		Name:           "Care.com",
		TeamName:       "1e524aaf36dc4c46c3db",
		ProgramHandles: []string{"care", "care_com", "care-com"},
		MatchDomains:   []string{"care.com"},
	},
	{
		ID:             "justworks",
		Name:           "Justworks, Inc. BBP",
		TeamName:       "e2a96f611c86abb9bf6f",
		ProgramHandles: []string{"justworks"},
		MatchDomains:   []string{"justworks.com"},
	},
	{
		ID:             "upgrade",
		Name:           "Upgrade Inc",
		TeamName:       "65658b97fe08caa60249",
		ProgramHandles: []string{"upgrade", "upgrade_inc"},
		MatchDomains:   []string{"upgrade.com"},
	},
	{
		ID:             "lguplus",
		Name:           "LG UPlus Bug Bounty",
		TeamName:       "7c124200eed1c11a499c",
		ProgramHandles: []string{"lguplus", "lg_uplus", "lg-uplus"},
		MatchDomains:   []string{"lguplus.com", "uplus.co.kr"},
	},
	{
		ID:             "arrive",
		Name:           "Arrive Bug Bounty",
		TeamName:       "7feb6a95933f7b58abe7",
		ProgramHandles: []string{"arrive"},
		MatchDomains:   []string{"arrive.com", "parkwhiz.com"},
	},
}

var (
	h1GatewayMu     sync.Mutex
	reGatewaySlug   = regexp.MustCompile(`[^a-z0-9-]+`)
	reTeamNameSafe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,80}$`)
	reSixDigitPIN   = regexp.MustCompile(`\b([0-9]{6})\b`)
	reWarpTokenLine = regexp.MustCompile(`com\.cloudflare\.warp://[^\s"'<>]+`)
)

func sanitizeGatewayID(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = reGatewaySlug.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if len(s) > 36 {
		s = strings.Trim(s[:36], "-")
	}
	return s
}

func hydrateGatewayComputedFields(g *H1Gateway) {
	if g.ID == "" {
		g.ID = sanitizeGatewayID(g.Name)
	}
	if g.ID == "" {
		g.ID = sanitizeGatewayID(g.TeamName)
	}
	g.TeamName = strings.TrimSpace(g.TeamName)
	g.ContainerName = "obsidra-warp-" + g.ID
	g.ProxyURL = fmt.Sprintf("socks5://%s:%d", g.ContainerName, warpProxyPort)
	if g.Status == "" {
		g.Status = "stopped"
	}
}

func (s *Server) registerH1GatewayRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/gateways", s.listH1GatewaysHandler)
	mux.HandleFunc("POST /api/gateways", s.upsertH1GatewayHandler)
	mux.HandleFunc("PUT /api/gateways/email", s.setH1GatewayEmailHandler)
	mux.HandleFunc("DELETE /api/gateways/{id}", s.deleteH1GatewayHandler)
	mux.HandleFunc("POST /api/gateways/{id}/connect", s.connectH1GatewayHandler)
	mux.HandleFunc("POST /api/gateways/{id}/token", s.tokenH1GatewayHandler)
	mux.HandleFunc("POST /api/gateways/{id}/disconnect", s.disconnectH1GatewayHandler)
}

func (s *Server) seedDefaultH1Gateways() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if v, _, _ := s.m.pg.GetSetting(settingH1GatewaysSeeded); v == "done" {
		return
	}
	existing, _ := s.loadH1Gateways()
	if len(existing) == 0 {
		list := make([]H1Gateway, len(defaultH1Gateways))
		for i, g := range defaultH1Gateways {
			hydrateGatewayComputedFields(&g)
			list[i] = g
		}
		_ = s.saveH1Gateways(list)
	}
	_ = s.m.pg.SetSetting(settingH1GatewaysSeeded, "done")
}

func (s *Server) loadH1Gateways() ([]H1Gateway, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, nil
	}
	raw, ok, err := s.m.pg.GetSetting(settingH1Gateways)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return nil, err
	}
	var list []H1Gateway
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil, err
	}
	for i := range list {
		hydrateGatewayComputedFields(&list[i])
	}
	return list, nil
}

func (s *Server) saveH1Gateways(list []H1Gateway) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	sort.Slice(list, func(i, j int) bool { return strings.ToLower(list[i].Name) < strings.ToLower(list[j].Name) })
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(settingH1Gateways, string(b))
}

func (s *Server) h1GatewayEmailAndIMAP() (email string, cfg account.Config, imapReady bool) {
	if s == nil || s.m == nil {
		return "", account.Config{}, false
	}
	cfg, _, _ = s.m.effectiveAccountConfig()
	imapReady = strings.TrimSpace(cfg.IMAPHost) != "" && strings.TrimSpace(cfg.IMAPUser) != "" && strings.TrimSpace(cfg.IMAPPassword) != ""
	if s.m.pg != nil {
		if raw, ok, _ := s.m.pg.GetSetting(settingH1GatewayEmail); ok && strings.TrimSpace(raw) != "" {
			email = strings.TrimSpace(raw)
		}
	}
	// HackerOne Gateway whitelists your @wearehackerone.com researcher alias
	// (which forwards to your IMAP inbox), NOT your raw Gmail address.
	if email == "" && s.m.pg != nil {
		if alias, ok, _ := s.m.pg.GetSetting(settingTestEmailResearcherAlias); ok && strings.TrimSpace(alias) != "" {
			email = strings.TrimSpace(alias)
		}
	}
	if email == "" {
		email = strings.TrimSpace(cfg.IMAPUser)
	}
	return email, cfg, imapReady
}

// MatchH1GatewayForTask deterministically selects a configured HackerOne Gateway
// matching the task's description/goal/program text (either an explicit domain
// match like "ebay.com" / "*.ebay.com" or an explicit program handle reference).
func MatchH1GatewayForTask(gateways []H1Gateway, text string) *H1Gateway {
	low := strings.ToLower(text)
	if strings.TrimSpace(low) == "" || len(gateways) == 0 {
		return nil
	}
	// Extract host-like tokens from text (URLs, bare domains, wildcard domains).
	hosts := extractCandidateDomainsFromText(low)
	for i := range gateways {
		g := &gateways[i]
		for _, dom := range g.MatchDomains {
			d := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(dom), "*."))
			if d == "" {
				continue
			}
			for _, h := range hosts {
				if h == d || strings.HasSuffix(h, "."+d) {
					cp := *g
					return &cp
				}
			}
		}
	}
	// Fallback: check explicit "Program: <name>" or HackerOne handle token.
	for i := range gateways {
		g := &gateways[i]
		for _, handle := range g.ProgramHandles {
			h := strings.ToLower(strings.TrimSpace(handle))
			if len(h) < 3 {
				continue
			}
			if strings.Contains(low, "hackerone.com/"+h) || strings.Contains(low, "program: "+strings.ToLower(g.Name)) {
				cp := *g
				return &cp
			}
		}
	}
	return nil
}

var reDomainToken = regexp.MustCompile(`(?i)\b(?:https?://)?(?:\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)`)

func extractCandidateDomainsFromText(text string) []string {
	matches := reDomainToken.FindAllStringSubmatch(text, -1)
	seen := map[string]bool{}
	var out []string
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(m[1]))
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// --- Docker & WARP runtime helpers ------------------------------------------

func detectObsidraDockerNetwork(ctx context.Context) string {
	host, _ := os.Hostname()
	if host != "" {
		out, err := exec.CommandContext(ctx, "docker", "inspect", host,
			"--format", `{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}`).Output()
		if err == nil {
			if fields := strings.Fields(string(out)); len(fields) > 0 {
				return fields[0]
			}
		}
	}
	return "obsidra_default"
}

func warpImageAvailable(ctx context.Context) bool {
	return exec.CommandContext(ctx, "docker", "image", "inspect", warpSidecarImage).Run() == nil
}

func ensureGatewayContainer(ctx context.Context, gw H1Gateway) error {
	if !warpImageAvailable(ctx) {
		return fmt.Errorf("docker image %s is not built on this host yet", warpSidecarImage)
	}
	// Check if container already exists.
	out, err := exec.CommandContext(ctx, "docker", "inspect", "-f", "{{.State.Running}}", gw.ContainerName).Output()
	if err == nil {
		if strings.TrimSpace(string(out)) == "true" {
			return nil
		}
		// Stopped container exists -> start it.
		if serr := exec.CommandContext(ctx, "docker", "start", gw.ContainerName).Run(); serr != nil {
			return fmt.Errorf("start %s: %w", gw.ContainerName, serr)
		}
		time.Sleep(2 * time.Second)
		return nil
	}
	network := detectObsidraDockerNetwork(ctx)
	volName := "obsidra-warp-data-" + gw.ID
	args := []string{
		"run", "-d",
		"--name", gw.ContainerName,
		"--restart", "unless-stopped",
		"--network", network,
		"--cap-add", "NET_ADMIN",
		"--device", "/dev/net/tun:/dev/net/tun",
		"--sysctl", "net.ipv6.conf.all.disable_ipv6=0",
		"-v", volName + ":/var/lib/cloudflare-warp",
		warpSidecarImage,
	}
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("docker run %s: %w (%s)", gw.ContainerName, err, strings.TrimSpace(stderr.String()))
	}
	// Give warp-svc ~2.5s to initialize socket & proxy mode.
	time.Sleep(2500 * time.Millisecond)
	return nil
}

func probeGatewayLive(ctx context.Context, gw H1Gateway) (status, trace, lastErr string) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(cctx, "docker", "inspect", "-f", "{{.State.Running}}", gw.ContainerName).Output()
	if err != nil || strings.TrimSpace(string(out)) != "true" {
		return "stopped", "", ""
	}
	stOut, _ := exec.CommandContext(cctx, "docker", "exec", gw.ContainerName, "warp-cli", "--accept-tos", "status").CombinedOutput()
	stStr := strings.TrimSpace(string(stOut))
	if !strings.Contains(stStr, "Status update: Connected") {
		return "auth_needed", "", stStr
	}
	// Verify local SOCKS5 -> WireGuard TUN egress (ifconfig.me is in HackerOne Gateway split-tunnel include list).
	ipOut, ierr := exec.CommandContext(cctx, "docker", "exec", gw.ContainerName,
		"curl", "-fsS", "--max-time", "6", "-x", "socks5h://127.0.0.1:1080", "https://ifconfig.me").Output()
	ipStr := strings.TrimSpace(string(ipOut))
	if ierr == nil && ipStr != "" {
		return "online", "warp=on ip=" + ipStr, ""
	}
	return "online", "warp=on", ""
}

func enrollGatewayWithToken(ctx context.Context, gw H1Gateway, tokenURL string) (string, error) {
	tokenURL = strings.TrimSpace(tokenURL)
	if !strings.HasPrefix(tokenURL, "com.cloudflare.warp://") {
		return "", errors.New("invalid callback token: must start with com.cloudflare.warp://")
	}
	if err := ensureGatewayContainer(ctx, gw); err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "docker", "exec", gw.ContainerName, "/usr/local/bin/warp-enroll", tokenURL)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("warp-enroll failed: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	status, trace, perr := probeGatewayLive(ctx, gw)
	if status != "online" {
		return trace, fmt.Errorf("enrolled but trace check failed: %s", perr)
	}
	return trace, nil
}

// --- Playwright + IMAP Zero-Touch Auto-Enrollment ---------------------------

const warpAutoEnrollJS = `
const readline = require("readline");
let pw;
for (const p of ["/usr/lib/node_modules/playwright", "/usr/local/lib/node_modules/playwright", "playwright"]) {
  try { pw = require(p); break; } catch {}
}
if (!pw) { console.error("ERROR:playwright not found"); process.exit(2); }

const team = process.argv[2];
const email = process.argv[3];
const authURL = "https://" + team + ".cloudflareaccess.com/warp";

async function readLineFromStdin() {
  const rl = readline.createInterface({ input: process.stdin });
  for await (const line of rl) {
    rl.close();
    return line.trim();
  }
  return "";
}

(async () => {
  const browser = await pw.chromium.launch({
    executablePath: process.env.OBSIDRA_CHROME_BIN || "/opt/google/chrome/chrome",
    headless: true,
    args: ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
  });
  let tokenUrl = "";
  const captureToken = (s) => {
    if (!s || tokenUrl) return;
    const m = String(s).match(/com\.cloudflare\.warp:\/\/[^\s"'<>]+/);
    if (m) tokenUrl = m[0];
  };
  try {
    const context = await browser.newContext({
      userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
    });
    const page = await context.newPage();
    page.on("request", (req) => captureToken(req.url()));
    page.on("requestfailed", (req) => captureToken(req.url()));
    page.on("response", async (res) => {
      captureToken(res.url());
      captureToken(res.headers()["location"]);
      try {
        const ct = (res.headers()["content-type"] || "").toLowerCase();
        if (ct.includes("html") || ct.includes("json") || ct.includes("text")) {
          const txt = await res.text();
          captureToken(txt);
        }
      } catch {}
    });

    await page.goto(authURL, { waitUntil: "domcontentloaded", timeout: 30000 });
    await page.waitForTimeout(1500);

    // Fill email input and submit to request Cloudflare one-time PIN.
    const emailInput = page.locator('input[type="email"], input[name="email"], input[autocomplete="email"]').first();
    await emailInput.waitFor({ state: "visible", timeout: 20000 });
    await emailInput.fill(email);
    const submitBtn = page.locator('button[type="submit"], input[type="submit"], button:has-text("Send me a code"), button:has-text("Sign in")').first();
    await submitBtn.click();

    // Wait for PIN input to appear (exclude Cloudflare's hidden client_id/connector_id/redirect_url fields).
    const pinInput = page.locator('input[name="code"], input[name="pin"], input[inputmode="numeric"], input[autocomplete="one-time-code"], input[type="number"]').first();
    await pinInput.waitFor({ state: "visible", timeout: 25000 });

    console.log("READY_FOR_PIN");

    const pin = await readLineFromStdin();
    if (!pin) throw new Error("empty PIN received from IMAP poller");

    await pinInput.fill(pin);
    const pinSubmit = page.locator('button[type="submit"], input[type="submit"], button:has-text("Sign in"), button:has-text("Verify")').first();
    await pinSubmit.click();

    // Wait up to 20s for com.cloudflare.warp:// callback token.
    for (let i = 0; i < 40 && !tokenUrl; i++) {
      try {
        const html = await page.content();
        captureToken(html);
        const hrefs = await page.evaluate(() => Array.from(document.querySelectorAll("a[href]")).map(a => a.href));
        for (const h of hrefs) captureToken(h);
      } catch {}
      if (tokenUrl) break;
      await page.waitForTimeout(500);
    }
    if (!tokenUrl) {
      throw new Error("did not receive com.cloudflare.warp:// callback token after PIN submit (page url: " + page.url() + ")");
    }
    console.log("TOKEN:" + tokenUrl);
  } finally {
    await browser.close();
  }
})().catch((err) => {
  console.error("ERROR:" + (err && err.message ? err.message : String(err)));
  process.exit(1);
});
`

func extractCloudflarePIN(msg account.Message) (string, error) {
	// Cloudflare frequently puts the 6-digit PIN directly in the subject or body.
	if m := reSixDigitPIN.FindStringSubmatch(msg.Subject); len(m) == 2 {
		return m[1], nil
	}
	v, err := account.ExtractVerificationSelected(msg, "", `\b[0-9]{6}\b`)
	if err == nil && v.Kind == account.VerificationKindOTP && v.Value != "" {
		return v.Value, nil
	}
	if m := reSixDigitPIN.FindStringSubmatch(msg.Text); len(m) == 2 {
		return m[1], nil
	}
	if m := reSixDigitPIN.FindStringSubmatch(msg.HTML); len(m) == 2 {
		return m[1], nil
	}
	return "", errors.New("could not find 6-digit Cloudflare PIN in email")
}

func (s *Server) autoEnrollH1Gateway(ctx context.Context, gw H1Gateway, emailOverride string) (string, error) {
	if !reTeamNameSafe.MatchString(gw.TeamName) {
		return "", fmt.Errorf("invalid Cloudflare team name %q", gw.TeamName)
	}
	if err := ensureGatewayContainer(ctx, gw); err != nil {
		return "", err
	}
	// Fast path: already connected and warp=on!
	if status, trace, _ := probeGatewayLive(ctx, gw); status == "online" {
		return trace, nil
	}

	email, cfg, imapReady := s.h1GatewayEmailAndIMAP()
	if strings.TrimSpace(emailOverride) != "" {
		email = strings.TrimSpace(emailOverride)
	}
	if email == "" {
		return "", errors.New("no HackerOne Gateway email configured; set your email in Settings -> HackerOne Gateways (or Test Email IMAP)")
	}
	if !imapReady {
		return "", errors.New("IMAP is not configured for auto-enrollment; configure IMAP in Settings or paste the com.cloudflare.warp:// token manually")
	}

	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return "", errors.New("node binary not found for Playwright auto-enrollment")
	}

	tmpScript, err := os.CreateTemp("", "obsidra-warp-enroll-*.js")
	if err != nil {
		return "", err
	}
	scriptPath := tmpScript.Name()
	defer os.Remove(scriptPath)
	if _, err := tmpScript.WriteString(warpAutoEnrollJS); err != nil {
		tmpScript.Close()
		return "", err
	}
	tmpScript.Close()

	runCtx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()

	startedAt := time.Now()
	cmd := exec.CommandContext(runCtx, nodeBin, scriptPath, gw.TeamName, email)
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		return "", err
	}
	stdoutPipe, err := cmd.StdoutPipe()
	if err != nil {
		return "", err
	}
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf

	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("start playwright auto-enroll: %w", err)
	}

	scanner := bufio.NewScanner(stdoutPipe)
	ready := false
	var tokenURL string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "READY_FOR_PIN" {
			ready = true
			// Poll IMAP for Cloudflare's 6-digit PIN right now while Playwright waits.
			// Use SubjectCarries (server-side IMAP SEARCH SUBJECT) instead of SubjectContains
			// so Gmail returns only the exact "<team>.cloudflareaccess.com" message in <300ms
			// instead of downloading every message received today. Works for both
			// mail-forwarder@wearehackerone.com and direct Cloudflare delivery.
			mb := account.NewIMAP(cfg, nil)
			msg, pollErr := mb.Poll(runCtx, account.Account{}, account.MatchRule{
				SubjectCarries: gw.TeamName + ".cloudflareaccess.com",
				Since:          startedAt.Add(-30 * time.Second),
				Timeout:        70 * time.Second,
				PollInterval:   2500 * time.Millisecond,
			})
			if pollErr != nil {
				_ = stdinPipe.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return "", fmt.Errorf("waiting for Cloudflare PIN email via IMAP: %w", pollErr)
			}
			pin, pinErr := extractCloudflarePIN(msg)
			if pinErr != nil {
				_ = stdinPipe.Close()
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
				return "", pinErr
			}
			_, _ = io.WriteString(stdinPipe, pin+"\n")
			_ = stdinPipe.Close()
			continue
		}
		if strings.HasPrefix(line, "TOKEN:") {
			tokenURL = strings.TrimSpace(strings.TrimPrefix(line, "TOKEN:"))
			break
		}
	}
	waitErr := cmd.Wait()
	if tokenURL == "" {
		errTxt := strings.TrimSpace(stderrBuf.String())
		if !ready && errTxt == "" && waitErr != nil {
			errTxt = waitErr.Error()
		}
		return "", fmt.Errorf("Cloudflare WARP auto-login did not produce a token: %s", errTxt)
	}
	if m := reWarpTokenLine.FindString(tokenURL); m != "" {
		tokenURL = m
	}
	return enrollGatewayWithToken(ctx, gw, tokenURL)
}

// resolveAndEnsureGatewayForTask handles automatic Gateway selection & auto-connect
// during POST /api/tasks. When gatewayID == "none", auto-matching is skipped.
func (s *Server) resolveAndEnsureGatewayForTask(ctx context.Context, gatewayID, desc, goal string) (proxyURL, gwName string, err error) {
	gatewayID = strings.ToLower(strings.TrimSpace(gatewayID))
	if gatewayID == "none" || gatewayID == "off" {
		return "", "", nil
	}
	gateways, lerr := s.loadH1Gateways()
	if lerr != nil || len(gateways) == 0 {
		return "", "", nil
	}
	var chosen *H1Gateway
	if gatewayID != "" && gatewayID != "auto" {
		for i := range gateways {
			if gateways[i].ID == gatewayID {
				cp := gateways[i]
				chosen = &cp
				break
			}
		}
		if chosen == nil {
			return "", "", fmt.Errorf("unknown gateway_id %q", gatewayID)
		}
	} else {
		chosen = MatchH1GatewayForTask(gateways, desc+"\n"+goal)
	}
	if chosen == nil {
		return "", "", nil
	}
	trace, err := s.connectOrEnrollGateway(ctx, chosen.ID, "")
	if err != nil {
		// If auto-matched (not explicitly requested), log warning so non-gateway or offline tasks
		// fail cleanly only when explicitly requested, or return actionable error for explicit picks.
		if gatewayID != "" && gatewayID != "auto" {
			return "", chosen.Name, fmt.Errorf("gateway %s failed to connect: %w", chosen.Name, err)
		}
		log.Printf("[h1-gateway] auto-matched %s (%s) but auto-connect failed: %v", chosen.Name, chosen.TeamName, err)
		return "", "", nil
	}
	log.Printf("[h1-gateway] auto-attached %s (%s) -> %s (%s)", chosen.Name, chosen.TeamName, chosen.ProxyURL, trace)
	return chosen.ProxyURL, chosen.Name, nil
}

func (s *Server) connectOrEnrollGateway(ctx context.Context, id, emailOverride string) (string, error) {
	h1GatewayMu.Lock()
	defer h1GatewayMu.Unlock()

	list, err := s.loadH1Gateways()
	if err != nil {
		return "", err
	}
	idx := -1
	for i := range list {
		if list[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return "", fmt.Errorf("gateway %q not found", id)
	}
	gw := list[idx]
	trace, eerr := s.autoEnrollH1Gateway(ctx, gw, emailOverride)
	now := time.Now().Unix()
	gw.LastCheckedAt = now
	if eerr != nil {
		gw.Status = "auth_needed"
		gw.LastError = eerr.Error()
		list[idx] = gw
		_ = s.saveH1Gateways(list)
		return "", eerr
	}
	gw.Status = "online"
	gw.WarpTrace = trace
	gw.LastError = ""
	list[idx] = gw
	_ = s.saveH1Gateways(list)
	return trace, nil
}

// --- HTTP Handlers ----------------------------------------------------------

func (s *Server) listH1GatewaysHandler(w http.ResponseWriter, r *http.Request) {
	list, err := s.loadH1Gateways()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	imgReady := warpImageAvailable(r.Context())
	if imgReady && (refresh || len(list) > 0) {
		var wg sync.WaitGroup
		for i := range list {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				st, tr, le := probeGatewayLive(r.Context(), list[idx])
				list[idx].Status = st
				if tr != "" {
					list[idx].WarpTrace = tr
				}
				if st == "online" {
					list[idx].LastError = ""
				} else if le != "" {
					list[idx].LastError = le
				}
				list[idx].LastCheckedAt = time.Now().Unix()
			}(i)
		}
		wg.Wait()
	}
	email, _, imapReady := s.h1GatewayEmailAndIMAP()
	writeJSON(w, 200, map[string]any{
		"gateways":    list,
		"email":       email,
		"imap_ready":  imapReady,
		"image_ready": imgReady,
	})
}

func (s *Server) upsertH1GatewayHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ID             string   `json:"id"`
		Name           string   `json:"name"`
		TeamName       string   `json:"team_name"`
		ProgramHandles []string `json:"program_handles"`
		MatchDomains   []string `json:"match_domains"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	in.TeamName = strings.TrimSpace(in.TeamName)
	if in.Name == "" || !reTeamNameSafe.MatchString(in.TeamName) {
		writeErr(w, 400, "name and valid Cloudflare team_name are required")
		return
	}
	h1GatewayMu.Lock()
	defer h1GatewayMu.Unlock()
	list, err := s.loadH1Gateways()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	gw := H1Gateway{
		ID:             sanitizeGatewayID(in.ID),
		Name:           in.Name,
		TeamName:       in.TeamName,
		ProgramHandles: in.ProgramHandles,
		MatchDomains:   in.MatchDomains,
	}
	hydrateGatewayComputedFields(&gw)
	replaced := false
	for i := range list {
		if list[i].ID == gw.ID {
			gw.Status = list[i].Status
			gw.WarpTrace = list[i].WarpTrace
			list[i] = gw
			replaced = true
			break
		}
	}
	if !replaced {
		list = append(list, gw)
	}
	if err := s.saveH1Gateways(list); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, gw)
}

func (s *Server) setH1GatewayEmailHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email string `json:"email"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in); err != nil {
		writeErr(w, 400, "invalid json body")
		return
	}
	email := strings.TrimSpace(in.Email)
	if err := s.m.pg.SetSetting(settingH1GatewayEmail, email); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resolved, _, imapReady := s.h1GatewayEmailAndIMAP()
	writeJSON(w, 200, map[string]any{"email": resolved, "imap_ready": imapReady})
}

func (s *Server) deleteH1GatewayHandler(w http.ResponseWriter, r *http.Request) {
	id := sanitizeGatewayID(r.PathValue("id"))
	if id == "" {
		writeErr(w, 400, "invalid gateway id")
		return
	}
	h1GatewayMu.Lock()
	defer h1GatewayMu.Unlock()
	list, err := s.loadH1Gateways()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	next := make([]H1Gateway, 0, len(list))
	var removed *H1Gateway
	for _, g := range list {
		if g.ID == id {
			cp := g
			removed = &cp
			continue
		}
		next = append(next, g)
	}
	if removed == nil {
		writeErr(w, 404, "gateway not found")
		return
	}
	_ = exec.CommandContext(r.Context(), "docker", "rm", "-f", removed.ContainerName).Run()
	if err := s.saveH1Gateways(next); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) connectH1GatewayHandler(w http.ResponseWriter, r *http.Request) {
	id := sanitizeGatewayID(r.PathValue("id"))
	var in struct {
		Email string `json:"email"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10)).Decode(&in)
	}
	trace, err := s.connectOrEnrollGateway(r.Context(), id, in.Email)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "status": "online", "warp_trace": trace})
}

func (s *Server) tokenH1GatewayHandler(w http.ResponseWriter, r *http.Request) {
	id := sanitizeGatewayID(r.PathValue("id"))
	var in struct {
		TokenURL string `json:"token_url"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32<<10)).Decode(&in); err != nil || strings.TrimSpace(in.TokenURL) == "" {
		writeErr(w, 400, "token_url (com.cloudflare.warp://...) is required")
		return
	}
	h1GatewayMu.Lock()
	defer h1GatewayMu.Unlock()
	list, err := s.loadH1Gateways()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	idx := -1
	for i := range list {
		if list[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(w, 404, "gateway not found")
		return
	}
	trace, eerr := enrollGatewayWithToken(r.Context(), list[idx], in.TokenURL)
	list[idx].LastCheckedAt = time.Now().Unix()
	if eerr != nil {
		list[idx].Status = "error"
		list[idx].LastError = eerr.Error()
		_ = s.saveH1Gateways(list)
		writeErr(w, 502, eerr.Error())
		return
	}
	list[idx].Status = "online"
	list[idx].WarpTrace = trace
	list[idx].LastError = ""
	_ = s.saveH1Gateways(list)
	writeJSON(w, 200, map[string]any{"ok": true, "gateway": list[idx]})
}

func (s *Server) disconnectH1GatewayHandler(w http.ResponseWriter, r *http.Request) {
	id := sanitizeGatewayID(r.PathValue("id"))
	h1GatewayMu.Lock()
	defer h1GatewayMu.Unlock()
	list, err := s.loadH1Gateways()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	idx := -1
	for i := range list {
		if list[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		writeErr(w, 404, "gateway not found")
		return
	}
	_ = exec.CommandContext(r.Context(), "docker", "stop", list[idx].ContainerName).Run()
	list[idx].Status = "stopped"
	list[idx].LastError = ""
	list[idx].LastCheckedAt = time.Now().Unix()
	_ = s.saveH1Gateways(list)
	writeJSON(w, 200, map[string]any{"ok": true, "gateway": list[idx]})
}
