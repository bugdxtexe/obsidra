package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "obsidra-sdk/tool"
	"obsidra/agent"
	"obsidra/runctx"
)

const androidStealthToolName = "android_stealth_browse"

// AndroidStealthBrowseRequest drives real Chrome on a VSPhone cloud Android device
// over ADB's localabstract:chrome_devtools_remote socket via Playwright CDP.
type AndroidStealthBrowseRequest struct {
	TaskID        string `json:"task_id,omitempty"`
	URL           string `json:"url"`
	DeviceID      string `json:"device_id,omitempty"`
	Region        string `json:"region,omitempty"`
	WaitMs        int    `json:"wait_ms,omitempty"`
	EvalJS        string `json:"eval_js,omitempty"`
	DesktopMode   bool   `json:"desktop_mode,omitempty"`
	Screenshot    bool   `json:"screenshot,omitempty"`
	ClearCookies  bool   `json:"clear_cookies,omitempty"`
	KeepConnected bool   `json:"keep_connected,omitempty"`
}

type AndroidStealthBrowseResult struct {
	OK             bool              `json:"ok"`
	DeviceID       string            `json:"device_id"`
	Serial         string            `json:"serial"`
	Model          string            `json:"model,omitempty"`
	AndroidVersion string            `json:"android_version,omitempty"`
	Region         string            `json:"region,omitempty"`
	PublicIP       string            `json:"public_ip,omitempty"`
	FinalURL       string            `json:"final_url"`
	Title          string            `json:"title"`
	Status         int               `json:"status"`
	CookieHeader   string            `json:"cookie_header,omitempty"`
	Cookies        []map[string]any  `json:"cookies,omitempty"`
	LocalStorage   map[string]string `json:"local_storage,omitempty"`
	EvalResult     any               `json:"eval_result,omitempty"`
	TextExcerpt    string            `json:"text_excerpt,omitempty"`
	NetworkURLs    []string          `json:"network_urls,omitempty"`
	ScreenshotPath string            `json:"screenshot_path,omitempty"`
	Error          string            `json:"error,omitempty"`
}

// --- Pure-Go ADB wire protocol bridge to localabstract:<socket> --------------

func parseADBServerAddr() string {
	raw := strings.TrimPrefix(effectiveADBServerSocket(), "tcp:")
	if raw == "" {
		return "host.docker.internal:5037"
	}
	return raw
}

func sendADBCommand(conn net.Conn, cmd string) error {
	payload := fmt.Sprintf("%04x%s", len(cmd), cmd)
	if _, err := io.WriteString(conn, payload); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return err
	}
	switch string(hdr) {
	case "OKAY":
		return nil
	case "FAIL":
		lenHex := make([]byte, 4)
		if _, err := io.ReadFull(conn, lenHex); err != nil {
			return errors.New("adb FAIL")
		}
		n, _ := strconv.ParseInt(string(lenHex), 16, 32)
		if n > 0 && n < 4096 {
			msg := make([]byte, n)
			_, _ = io.ReadFull(conn, msg)
			return fmt.Errorf("adb FAIL: %s", strings.TrimSpace(string(msg)))
		}
		return errors.New("adb FAIL")
	default:
		return fmt.Errorf("unexpected adb status %q", string(hdr))
	}
}

func dialADBLocalAbstract(ctx context.Context, adbAddr, serial, abstractName string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", adbAddr)
	if err != nil {
		return nil, fmt.Errorf("dial adb server %s: %w", adbAddr, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	}
	if err := sendADBCommand(conn, "host:transport:"+serial); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("adb transport %s: %w", serial, err)
	}
	if err := sendADBCommand(conn, "localabstract:"+abstractName); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("adb localabstract:%s: %w", abstractName, err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// adbAbstractBridge exposes a remote device's Unix abstract socket (such as
// Chrome's `chrome_devtools_remote`) on an ephemeral 127.0.0.1 TCP port inside
// the Obsidra container so Playwright can call `connectOverCDP` directly.
type adbAbstractBridge struct {
	ln           net.Listener
	adbAddr      string
	serial       string
	abstractName string
	cancel       context.CancelFunc
}

func startADBAbstractBridge(parent context.Context, adbAddr, serial, abstractName string) (*adbAbstractBridge, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	b := &adbAbstractBridge{
		ln:           ln,
		adbAddr:      adbAddr,
		serial:       serial,
		abstractName: abstractName,
		cancel:       cancel,
	}
	go b.serve(ctx)
	return b, nil
}

func (b *adbAbstractBridge) Addr() string { return b.ln.Addr().String() }

func (b *adbAbstractBridge) Close() {
	b.cancel()
	_ = b.ln.Close()
}

func (b *adbAbstractBridge) serve(ctx context.Context) {
	for {
		client, err := b.ln.Accept()
		if err != nil {
			return
		}
		go func(c net.Conn) {
			defer c.Close()
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			remote, err := dialADBLocalAbstract(dctx, b.adbAddr, b.serial, b.abstractName)
			cancel()
			if err != nil {
				return
			}
			defer remote.Close()
			done := make(chan struct{}, 2)
			go func() {
				_, _ = io.Copy(remote, c)
				done <- struct{}{}
			}()
			go func() {
				_, _ = io.Copy(c, remote)
				done <- struct{}{}
			}()
			select {
			case <-done:
			case <-ctx.Done():
			}
		}(client)
	}
}

// --- Playwright CDP runner on real Android Chrome ---------------------------

// androidStealthRunTimeout bounds one CDP runner subprocess. The JS phase
// budgets sum to ~135s worst case (2x25s connect attempts + 35s goto + 25s
// wait + 6s interstitial settle + 15s screenshot); the previous 75s cap
// SIGKILLed slow-but-healthy browses mid-flight, discarding partial results.
const androidStealthRunTimeout = 150 * time.Second

const androidStealthCDPJS = `
let pw;
for (const p of ["/usr/lib/node_modules/playwright", "/usr/local/lib/node_modules/playwright", "playwright"]) {
  try { pw = require(p); break; } catch {}
}
if (!pw) { console.error("playwright module not found"); process.exit(2); }

const cfg = JSON.parse(process.argv[2]);

(async () => {
  const networkUrls = new Set();
  let browser = null;
  let context = null;
  let client = null;
  let page = null;
  let createdPage = false;
  // One retry on a fresh CDP connection: transient attach failures (newPage
  // on a dropped context, connect timeouts on a wedged socket) otherwise
  // fail the whole browse even though Chrome itself is healthy.
  let lastErr = null;
  for (let attempt = 0; attempt < 2 && page === null; attempt++) {
    try {
      browser = await pw.chromium.connectOverCDP(cfg.cdp_url, { timeout: 25000 });
      context = browser.contexts()[0];
      if (!context) {
        throw new Error("no default browser context exposed by Android Chrome CDP");
      }
      if (cfg.clear_cookies) {
        try { await context.clearCookies(); } catch {}
      }
      page = await context.newPage();
      createdPage = true;
      client = await context.newCDPSession(page);
    } catch (e) {
      lastErr = e;
      try { if (browser) await browser.close(); } catch {}
      browser = null;
      context = null;
      client = null;
      page = null;
      createdPage = false;
      if (attempt === 0) await new Promise(r => setTimeout(r, 700));
    }
  }
  if (page === null) throw lastErr || new Error("android chrome CDP connect failed");
  try {
    if (cfg.desktop_mode) {
      try {
        await client.send("Emulation.setDeviceMetricsOverride", {
          width: 1366, height: 860, deviceScaleFactor: 1, mobile: false
        });
      } catch {}
    }
    page.on("response", (res) => {
      if (networkUrls.size < 80) networkUrls.add(res.status() + " " + res.url());
    });

    let navStatus = 0;
    try {
      const resp = await page.goto(cfg.url, { waitUntil: "domcontentloaded", timeout: 35000 });
      if (resp) navStatus = resp.status();
    } catch (e) {
      // Some WAF/JS challenges redirect mid-navigation; wait and inspect page state.
    }

    const waitMs = Math.min(Math.max(Number(cfg.wait_ms) || 5000, 1000), 25000);
    await page.waitForTimeout(waitMs);

    // If a Cloudflare / Vercel interstitial is still resolving, give it one extra settle window.
    let title = await page.title().catch(() => "");
    if (/just a moment|attention required|checking your browser|vercel security checkpoint/i.test(title)) {
      await page.waitForTimeout(6000);
      title = await page.title().catch(() => "");
    }

    const finalUrl = page.url();
    const textExcerpt = await page.evaluate(() => {
      const txt = (document.body && document.body.innerText) ? document.body.innerText : "";
      return txt.replace(/\s+/g, " ").trim().slice(0, 4000);
    }).catch(() => "");

    const localStorageData = await page.evaluate(() => {
      const out = {};
      try {
        for (let i = 0; i < Math.min(localStorage.length, 40); i++) {
          const k = localStorage.key(i);
          if (k) out[k] = String(localStorage.getItem(k) || "").slice(0, 500);
        }
      } catch {}
      return out;
    }).catch(() => ({}));

    let evalResult = null;
    if (cfg.eval_js) {
      evalResult = await page.evaluate((code) => {
        // eslint-disable-next-line no-eval
        return eval(code);
      }, cfg.eval_js).catch((e) => ({ eval_error: String(e && e.message || e) }));
    }

    let screenshotPath = "";
    if (cfg.screenshot_path) {
      try {
        await page.screenshot({ path: cfg.screenshot_path, fullPage: false, timeout: 15000 });
        screenshotPath = cfg.screenshot_path;
      } catch {}
    }

    // Read full cookies including HttpOnly via CDP Network.getCookies.
    let cookies = [];
    try {
      const cdpCookies = await client.send("Network.getCookies", { urls: [finalUrl, cfg.url] });
      cookies = (cdpCookies && cdpCookies.cookies) ? cdpCookies.cookies : [];
    } catch {
      try { cookies = await context.cookies([finalUrl]); } catch {}
    }
    const cookieHeader = cookies.map((c) => c.name + "=" + c.value).join("; ");

    console.log(JSON.stringify({
      ok: true,
      final_url: finalUrl,
      title,
      status: navStatus,
      cookie_header: cookieHeader,
      cookies,
      local_storage: localStorageData,
      eval_result: evalResult,
      text_excerpt: textExcerpt,
      network_urls: Array.from(networkUrls),
      screenshot_path: screenshotPath,
    }));
  } finally {
    if (createdPage && page) {
      try { await page.close(); } catch {}
    }
    try { await browser.close(); } catch {}
  }
})().catch((err) => {
  console.log(JSON.stringify({ ok: false, error: String(err && err.message || err) }));
  process.exit(1);
});
`

func stealthLeaseOwner(taskRef string) string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return "stealth-" + taskRef + "-" + hex.EncodeToString(b[:])
}

// stealthLeaseOwnerBase extracts the exact task ref embedded in one of this
// server's stealth owners ("stealth-<taskRef>-<hex>"). The task ref can itself
// contain hyphens, so the generated hex suffix is split from the RIGHT: an
// owner generated for taskRef "abc-def" yields base "abc-def", never "abc".
func stealthLeaseOwnerBase(leasedBy string) (string, bool) {
	const prefix = "stealth-"
	if !strings.HasPrefix(leasedBy, prefix) {
		return "", false
	}
	rest := leasedBy[len(prefix):]
	i := strings.LastIndexByte(rest, '-')
	if i <= 0 || i == len(rest)-1 {
		return "", false
	}
	base, suffix := rest[:i], rest[i+1:]
	for _, r := range suffix {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f')) {
			return "", false
		}
	}
	return base, true
}

// stealthLeaseBelongsToTask matches both a plain task lease owner and the
// per-run stealth owner "stealth-<taskRef>-<hex>", so a task reuses its own
// connected pad instead of being refused by the task-scoped conflict check.
// Matching compares the exact base task ref parsed from the right, so a short
// task ref "abc" can never match another task's owner "stealth-abc-def-<hex>".
func stealthLeaseBelongsToTask(leasedBy, taskRef string) bool {
	leasedBy, taskRef = strings.TrimSpace(leasedBy), strings.TrimSpace(taskRef)
	if leasedBy == "" || taskRef == "" {
		return false
	}
	if leasedBy == taskRef {
		return true
	}
	base, ok := stealthLeaseOwnerBase(leasedBy)
	return ok && base == taskRef
}

func validateStealthBrowseURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", errors.New("url must be a valid http:// or https:// URL")
	}
	return u.String(), nil
}

func runADBOnSerial(ctx context.Context, serial string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	full := append([]string{"-s", serial}, args...)
	cmd := exec.CommandContext(cctx, "adb", full...)
	cmd.Env = append(os.Environ(), "ADB_SERVER_SOCKET=tcp:"+parseADBServerAddr())
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func waitForAndroidChromeDevToolsSocket(ctx context.Context, serial string) (string, error) {
	// Launch real Android Chrome so `@chrome_devtools_remote` is listening.
	// Use grep -m1 on-device so we transfer ~90 bytes instead of 200KB+ of /proc/net/unix
	// across remote SSH->ADB tunnels on every poll.
	findChromeDevToolsSocket := func() string {
		out, err := runADBOnSerial(ctx, serial, "shell", "grep -m1 chrome_devtools_remote /proc/net/unix 2>/dev/null || true")
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "chrome_devtools_remote") {
				fields := strings.Fields(line)
				if len(fields) > 0 {
					if sock := strings.TrimPrefix(fields[len(fields)-1], "@"); sock != "" {
						return sock
					}
				}
			}
		}
		return ""
	}
	// Fast path: if Chrome already exposes @chrome_devtools_remote, reuse it immediately.
	if sock := findChromeDevToolsSocket(); sock != "" {
		return sock, nil
	}
	// Fail fast with an actionable diagnosis when the pad lacks Chrome instead of
	// waiting 45s for a socket that can never appear (live task 83 work#8).
	pkgOut, pkgErr := runADBOnSerial(ctx, serial, "shell", "pm list packages com.android.chrome")
	if pkgErr != nil {
		return "", fmt.Errorf("ADB shell failed on %s while checking Chrome: %v (%s)", serial, pkgErr, missedClip(pkgOut, 160))
	}
	if !strings.Contains(pkgOut, "package:com.android.chrome") {
		return "", fmt.Errorf("Android Chrome (com.android.chrome) is not installed on %s; use another cloud pad, or drive the app through mobile_pentest/ADB instead", serial)
	}
	// Ensure Chrome is launched cleanly and wake the screen.
	_, _ = runADBOnSerial(ctx, serial, "shell", "input keyevent KEYCODE_WAKEUP")
	_, _ = runADBOnSerial(ctx, serial, "shell", "wm dismiss-keyguard")
	_, _ = runADBOnSerial(ctx, serial, "shell", "input keyevent 82")
	// A stale Chrome process can hold a broken command-line/debug state; stop it
	// once before relaunching with the debuggable command-line flags.
	_, _ = runADBOnSerial(ctx, serial, "shell", "am force-stop com.android.chrome")
	// Write chrome-command-line + set-debug-app as separate adb shell calls (never
	// nested `sh -c`, which adb strips quotes from) for userdebug/older Chrome builds.
	_, _ = runADBOnSerial(ctx, serial, "shell", `echo "chrome --disable-fre --no-first-run --no-default-browser-check" > /data/local/tmp/chrome-command-line`)
	_, _ = runADBOnSerial(ctx, serial, "shell", "chmod 644 /data/local/tmp/chrome-command-line")
	_, _ = runADBOnSerial(ctx, serial, "shell", "am set-debug-app --persistent com.android.chrome")
	_, _ = runADBOnSerial(ctx, serial, "shell", "am start -n com.android.chrome/com.google.android.apps.chrome.Main -d about:blank")

	// Poll up to 45s; if Chrome is stuck on its First-Run Experience (FirstRunActivity:
	// "Stay signed out" / "Use without an account" -> "No thanks" / "Accept & continue"),
	// automatically dismiss FRE via uiautomator + input tap so every fresh cloud pad
	// exposes @chrome_devtools_remote permanently on first use.
	freAttempts := 0
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if sock := findChromeDevToolsSocket(); sock != "" {
			return sock, nil
		}
		if freAttempts < 6 {
			freAttempts++
			if tapped := dismissAndroidChromeFREStep(ctx, serial); tapped {
				select {
				case <-ctx.Done():
					return "", ctx.Err()
				case <-time.After(2 * time.Second):
				}
				continue
			}
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(1 * time.Second):
		}
	}
	focus, _ := runADBOnSerial(ctx, serial, "shell", "dumpsys window 2>/dev/null | grep -E 'mCurrentFocus|mFocusedApp' | head -2")
	sockOut, _ := runADBOnSerial(ctx, serial, "shell", "grep -m3 chrome_devtools_remote /proc/net/unix 2>/dev/null || true")
	return "", fmt.Errorf("Android Chrome did not expose @chrome_devtools_remote within 60s on %s (Chrome is installed; unlock/launch attempted; foreground=%s; socket=%s)",
		serial, missedClip(focus, 180), missedClip(sockOut, 180))
}

type uiDumpNode struct {
	ResourceID string       `xml:"resource-id,attr"`
	Text       string       `xml:"text,attr"`
	Clickable  string       `xml:"clickable,attr"`
	Bounds     string       `xml:"bounds,attr"`
	Children   []uiDumpNode `xml:"node"`
}

type uiDumpHierarchy struct {
	Nodes []uiDumpNode `xml:"node"`
}

var uiBoundsRe = regexp.MustCompile(`\[(\d+),(\d+)\]\[(\d+),(\d+)\]`)

// parseChromeFREButtonCenter finds the highest-priority Chrome First-Run Experience
// dismissal button ("Stay signed out", "Use without an account", "No thanks",
// "Accept & continue", "Got it") in a uiautomator XML dump and returns its tap center.
func parseChromeFREButtonCenter(xmlData string) (x, y int, label string, ok bool) {
	idx := strings.Index(xmlData, "<hierarchy")
	if idx < 0 {
		return 0, 0, "", false
	}
	var h uiDumpHierarchy
	if err := xml.Unmarshal([]byte(xmlData[idx:]), &h); err != nil {
		return 0, 0, "", false
	}
	var clickables []uiDumpNode
	var walk func([]uiDumpNode)
	walk = func(nodes []uiDumpNode) {
		for _, n := range nodes {
			if strings.EqualFold(n.Clickable, "true") && n.Bounds != "" && (n.ResourceID != "" || n.Text != "") {
				clickables = append(clickables, n)
			}
			if len(n.Children) > 0 {
				walk(n.Children)
			}
		}
	}
	walk(h.Nodes)
	if len(clickables) == 0 {
		return 0, 0, "", false
	}
	priorities := []string{
		"signin_fre_dismiss_button",
		"terms_accept",
		"negative_button",
		"more_button",
		"ack_button",
		"button_secondary",
		"stay signed out",
		"use without an account",
		"no thanks",
		"accept & continue",
		"accept and continue",
		"got it",
		"skip",
		"dismiss",
	}
	for _, want := range priorities {
		for _, n := range clickables {
			ridLow := strings.ToLower(n.ResourceID)
			txtLow := strings.ToLower(n.Text)
			if strings.Contains(ridLow, want) || strings.Contains(txtLow, want) {
				m := uiBoundsRe.FindStringSubmatch(n.Bounds)
				if len(m) == 5 {
					x1, _ := strconv.Atoi(m[1])
					y1, _ := strconv.Atoi(m[2])
					x2, _ := strconv.Atoi(m[3])
					y2, _ := strconv.Atoi(m[4])
					return (x1 + x2) / 2, (y1 + y2) / 2, n.Text, true
				}
			}
		}
	}
	return 0, 0, "", false
}

func dismissAndroidChromeFREStep(ctx context.Context, serial string) bool {
	_, _ = runADBOnSerial(ctx, serial, "shell", "uiautomator dump /data/local/tmp/obsidra_fre.xml")
	xmlOut, err := runADBOnSerial(ctx, serial, "shell", "cat /data/local/tmp/obsidra_fre.xml")
	if err != nil || xmlOut == "" {
		return false
	}
	cx, cy, _, ok := parseChromeFREButtonCenter(xmlOut)
	if !ok {
		return false
	}
	_, _ = runADBOnSerial(ctx, serial, "shell", fmt.Sprintf("input tap %d %d", cx, cy))
	return true
}

// normalizeCloudRegion maps ISO-2/ISO-3 country codes, cities, and common aliases
// to the canonical region names reported by VSPhone / device_agent (e.g. "UK" -> "United Kingdom").
func normalizeCloudRegion(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	switch s {
	case "uk", "gb", "gbr", "united kingdom", "britain", "great britain", "england", "london", "eu", "europe":
		return "United Kingdom"
	case "kr", "kor", "south korea", "korea", "seoul":
		return "South Korea"
	case "hk", "hkg", "hong kong", "hongkong":
		return "Hong Kong"
	case "vn", "vnm", "vietnam", "viet nam", "hanoi", "hcmc", "ho chi minh":
		return "Vietnam"
	case "us", "usa", "united states", "america":
		return "United States"
	case "sg", "sgp", "singapore":
		return "Singapore"
	case "jp", "jpn", "japan", "tokyo":
		return "Japan"
	case "de", "deu", "germany", "frankfurt":
		return "Germany"
	case "fr", "fra", "france", "paris":
		return "France"
	case "ca", "can", "canada":
		return "Canada"
	case "au", "aus", "australia":
		return "Australia"
	case "nl", "nld", "netherlands":
		return "Netherlands"
	case "tw", "twn", "taiwan":
		return "Taiwan"
	default:
		return strings.TrimSpace(raw)
	}
}

type cloudRegionSummary struct {
	Region    string   `json:"region"`
	Total     int      `json:"total"`
	Idle      int      `json:"idle"`
	Cooling   int      `json:"cooling"`
	DeviceIDs []string `json:"device_ids"`
}

// fetchCloudFleetRegions reads the device-agent's authenticated inventory and
// returns (regions, errorText). A mismatched device-agent token used to look
// identical to an empty fleet (nil regions), so agents wrote "the cloud fleet is
// empty" and abandoned viable mobile routes. The minimal /health body without
// cloud_devices means the agent rejected the token.
func fetchCloudFleetRegions(ctx context.Context, base, token string) ([]cloudRegionSummary, string) {
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, strings.TrimRight(base, "/")+"/health", nil)
	if err != nil {
		return nil, err.Error()
	}
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return nil, "device agent unreachable: " + err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Sprintf("device agent HTTP %d", resp.StatusCode)
	}
	var h struct {
		ADBServerSocket string `json:"adb_server_socket"`
		CloudDevices    []struct {
			ID              string `json:"id"`
			Region          string `json:"region"`
			LeasedBy        string `json:"leased_by"`
			Available       *bool  `json:"available"`
			CooldownSeconds int    `json:"cooldown_seconds"`
		} `json:"cloud_devices"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return nil, "device agent returned an unreadable inventory"
	}
	noteDeviceAgentADBServerSocket(h.ADBServerSocket)
	if h.CloudDevices == nil {
		return nil, "device-agent rejected the auth token (unauthenticated minimal /health): the --token passed to obsidra-device-agent must equal the plaintext mobile_device_agent_token setting"
	}
	byReg := map[string]*cloudRegionSummary{}
	for _, d := range h.CloudDevices {
		r := strings.TrimSpace(d.Region)
		if r == "" {
			r = "Unknown"
		}
		cur := byReg[r]
		if cur == nil {
			cur = &cloudRegionSummary{Region: r}
			byReg[r] = cur
		}
		cur.Total++
		available := strings.TrimSpace(d.LeasedBy) == "" && d.CooldownSeconds <= 0
		if d.Available != nil {
			available = *d.Available && strings.TrimSpace(d.LeasedBy) == ""
		}
		if available {
			cur.Idle++
		} else if d.CooldownSeconds > 0 {
			cur.Cooling++
		}
		cur.DeviceIDs = append(cur.DeviceIDs, d.ID)
	}
	out := make([]cloudRegionSummary, 0, len(byReg))
	for _, v := range byReg {
		out = append(out, *v)
	}
	return out, ""
}

func formatCloudRegionSummary(regs []cloudRegionSummary) string {
	if len(regs) == 0 {
		return "none"
	}
	parts := make([]string, 0, len(regs))
	for _, r := range regs {
		if r.Cooling > 0 {
			parts = append(parts, fmt.Sprintf("%s (%d/%d available, %d cooling)", r.Region, r.Idle, r.Total, r.Cooling))
			continue
		}
		parts = append(parts, fmt.Sprintf("%s (%d/%d available)", r.Region, r.Idle, r.Total))
	}
	return strings.Join(parts, ", ")
}

// stealthEnsureError turns a non-OK cloud ensure response into an accurate
// error. The old code replaced EVERY failed regional ensure with "no idle cloud
// phone in region ...", hiding the device agent's real provisioning error
// (task 83 saw "no idle ... Hong Kong (9/15 idle)" — a contradiction).
func stealthEnsureError(region string, status int, out mobileDeviceResponse, raw []byte, regs []cloudRegionSummary, regionErr string) error {
	msg := strings.TrimSpace(out.Error)
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if len([]rune(msg)) > 400 {
		msg = string([]rune(msg)[:400]) + "…"
	}
	if region != "" {
		fleet := ""
		if regionErr != "" {
			fleet = " (fleet inventory unavailable: " + regionErr + ")"
		} else if len(regs) > 0 {
			fleet = " (fleet right now: " + formatCloudRegionSummary(regs) + ")"
		}
		lower := strings.ToLower(msg)
		if msg == "" || strings.Contains(lower, "no available cloud device") {
			return fmt.Errorf("no available cloud phone in region %q%s — pass an available region or omit region", region, fleet)
		}
		return fmt.Errorf("cloud phone provisioning failed in region %q (HTTP %d): %s%s", region, status, msg, fleet)
	}
	return fmt.Errorf("failed to lease VSPhone cloud device (HTTP %d): %s", status, msg)
}

// callDeviceAgentEnsureRetry retries once on a transient HTTP 5xx (the live
// device agent returns 500 while its ADB server restarts or a tunnel heals).
// A 4xx / explicit conflict is not retried.
func callDeviceAgentEnsureRetry(ctx context.Context, base, token string, req mobileDeviceRequest) (mobileDeviceResponse, int, []byte, error) {
	out, status, raw, err := callDeviceAgentEnsure(ctx, base, token, req)
	if err != nil {
		return out, status, raw, err
	}
	if status < 500 || (status == http.StatusOK && out.OK && strings.TrimSpace(out.Serial) != "") {
		return out, status, raw, nil
	}
	select {
	case <-ctx.Done():
		return out, status, raw, nil
	case <-time.After(750 * time.Millisecond):
	}
	return callDeviceAgentEnsure(ctx, base, token, req)
}

// waitForCDPVersionReady verifies that Chrome's DevTools HTTP endpoint over the
// local ADB bridge actually responds HTTP 200 to /json/version before spawning
// Playwright connectOverCDP (preventing 25s hangs when Chrome is wedged in the
// background), and extracts the exact browser WebSocket path when present.
func waitForCDPVersionReady(ctx context.Context, bridgeAddr string, maxWait time.Duration) (wsPath string, ready bool) {
	deadline := time.Now().Add(maxWait)
	client := &http.Client{Timeout: 3 * time.Second}
	urlStr := "http://" + bridgeAddr + "/json/version"
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return "", false
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
		if err != nil {
			return "", false
		}
		resp, err := client.Do(req)
		if err == nil {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && len(body) > 0 {
				var ver struct {
					WebSocketDebuggerURL string `json:"webSocketDebuggerUrl"`
				}
				if json.Unmarshal(body, &ver) == nil && ver.WebSocketDebuggerURL != "" {
					if u, uerr := url.Parse(ver.WebSocketDebuggerURL); uerr == nil && strings.HasPrefix(u.Path, "/devtools/") {
						return u.Path, true
					}
				}
				return "/devtools/browser", true
			}
		}
		select {
		case <-ctx.Done():
			return "", false
		case <-time.After(600 * time.Millisecond):
		}
	}
	return "", false
}

type cloudDeviceLeaseInfo struct {
	ID             string
	Serial         string
	LeasedBy       string
	TunnelAlive    bool
	Region         string
	AndroidVersion string
	PublicIP       string
}

func fetchCloudDeviceLease(ctx context.Context, base, token, devID string) (cloudDeviceLeaseInfo, bool) {
	devID = strings.TrimSpace(devID)
	if devID == "" {
		return cloudDeviceLeaseInfo{}, false
	}
	cctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, strings.TrimRight(base, "/")+"/health", nil)
	if err != nil {
		return cloudDeviceLeaseInfo{}, false
	}
	if token != "" {
		req.Header.Set("X-Obsidra-Device-Token", token)
	}
	resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
	if err != nil {
		return cloudDeviceLeaseInfo{}, false
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 512<<10))
	var h struct {
		ADBServerSocket string `json:"adb_server_socket"`
		CloudDevices    []struct {
			ID             string `json:"id"`
			PadCode        string `json:"pad_code"`
			Serial         string `json:"serial"`
			LeasedBy       string `json:"leased_by"`
			TunnelAlive    bool   `json:"tunnel_alive"`
			Region         string `json:"region"`
			AndroidVersion string `json:"android_version"`
			Meta           struct {
				PublicIP string `json:"public_ip"`
			} `json:"meta"`
		} `json:"cloud_devices"`
	}
	if json.Unmarshal(raw, &h) != nil {
		return cloudDeviceLeaseInfo{}, false
	}
	noteDeviceAgentADBServerSocket(h.ADBServerSocket)
	for _, d := range h.CloudDevices {
		if strings.EqualFold(strings.TrimSpace(d.ID), devID) || strings.EqualFold(strings.TrimSpace(d.PadCode), devID) {
			return cloudDeviceLeaseInfo{
				ID:             strings.TrimSpace(d.ID),
				Serial:         strings.TrimSpace(d.Serial),
				LeasedBy:       strings.TrimSpace(d.LeasedBy),
				TunnelAlive:    d.TunnelAlive,
				Region:         strings.TrimSpace(d.Region),
				AndroidVersion: strings.TrimSpace(d.AndroidVersion),
				PublicIP:       strings.TrimSpace(d.Meta.PublicIP),
			}, true
		}
	}
	return cloudDeviceLeaseInfo{}, false
}

// stealthDeviceLocks serializes concurrent android_stealth_browse calls that
// target the same explicit cloud device_id so sibling workers on the same task
// queue cleanly instead of hitting HTTP 500 "(in-flight)" lease collisions.
var (
	stealthDevLockMu sync.Mutex
	stealthDevLocks  = map[string]chan struct{}{}
)

func acquireStealthDeviceLock(ctx context.Context, devID string) (func(), error) {
	key := strings.ToUpper(strings.TrimSpace(devID))
	if key == "" {
		return func() {}, nil
	}
	stealthDevLockMu.Lock()
	sem, ok := stealthDevLocks[key]
	if !ok {
		sem = make(chan struct{}, 1)
		stealthDevLocks[key] = sem
	}
	stealthDevLockMu.Unlock()
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// RunAndroidStealthBrowse leases an idle VSPhone cloud device (using its clean
// mobile/ISP IP — NO datacenter proxy!), bridges @chrome_devtools_remote over
// ADB, drives real Android Chrome via Playwright CDP, and returns rendered DOM,
// HttpOnly cookies (cf_clearance/_vcrcs/session), localStorage, and optional screenshot.
func (s *Server) RunAndroidStealthBrowse(ctx context.Context, req AndroidStealthBrowseRequest) (*AndroidStealthBrowseResult, error) {
	targetURL, err := validateStealthBrowseURL(req.URL)
	if err != nil {
		return nil, err
	}
	taskRef := strings.TrimSpace(req.TaskID)
	if taskRef == "" {
		taskRef = "stealth-browse"
	}
	if runTask := runctx.From(ctx).TaskID; runTask > 0 {
		if err := s.checkTaskURL(runTask, targetURL); err != nil {
			return nil, fmt.Errorf("android_stealth_browse target refused: %w", err)
		}
	} else if n, perr := strconv.ParseInt(taskRef, 10, 64); perr == nil && n > 0 {
		if err := s.checkTaskURL(n, targetURL); err != nil {
			return nil, fmt.Errorf("android_stealth_browse target refused: %w", err)
		}
	}

	// Lease a real cloud phone directly via device_agent WITHOUT ProxyPort so
	// outbound web traffic uses the pad's own clean mobile/ISP IP.
	base, token := s.mobileDeviceAgentConfig()
	if base == "" {
		return nil, errors.New("host device agent is not configured for VSPhone cloud devices")
	}

	explicitDevID := strings.TrimSpace(req.DeviceID)
	if explicitDevID != "" {
		unlock, lerr := acquireStealthDeviceLock(ctx, explicitDevID)
		if lerr != nil {
			return nil, fmt.Errorf("waiting for cloud device %s: %w", explicitDevID, lerr)
		}
		defer unlock()
	}

	// If the caller explicitly targeted a device_id that is ALREADY leased by
	// THIS SAME task (e.g. a pad holding an active logged-in Chrome session from
	// mobile_ensure_device or a prior keep_connected browse), reuse its live ADB
	// tunnel directly and NEVER disconnect/release it on exit.
	var (
		serial                string
		devID                 string
		borrowedExistingLease bool
		leaseOwnerUsed        string // stealth owner created by this call; released when !KeepConnected
		out                   mobileDeviceResponse
	)
	if explicitDevID != "" && strings.TrimSpace(req.TaskID) != "" {
		if info, ok := fetchCloudDeviceLease(ctx, base, token, explicitDevID); ok &&
			info.TunnelAlive && info.Serial != "" && stealthLeaseBelongsToTask(info.LeasedBy, taskRef) {
			serial = info.Serial
			devID = info.ID
			borrowedExistingLease = true
			out.Meta = map[string]any{
				"region":          info.Region,
				"android_version": info.AndroidVersion,
				"public_ip":       info.PublicIP,
			}
		}
	}

	if !borrowedExistingLease {
		// Lease an ISOLATED idle cloud phone using a unique stealth lease ID so
		// android_stealth_browse NEVER steals or disconnects a pad currently leased
		// by another task or by mobile_pentest without an explicit same-task target.
		leaseOwner := stealthLeaseOwner(taskRef)
		leaseOwnerUsed = leaseOwner
		normRegion := normalizeCloudRegion(req.Region)
		devReq := mobileDeviceRequest{
			TaskID:   leaseOwner,
			Prefer:   "cloud",
			DeviceID: explicitDevID,
			Region:   normRegion,
		}
		var statusCode int
		var raw []byte
		out, statusCode, raw, err = callDeviceAgentEnsureRetry(ctx, base, token, devReq)
		if err != nil {
			return nil, err
		}
		if statusCode != http.StatusOK || !out.OK || strings.TrimSpace(out.Serial) == "" {
			// If the caller asked for a specific country/region to bypass a geo-block and no
			// pad matched, NEVER silently fall back to a different country (e.g. Hong Kong).
			// Keep the device-agent error verbatim; only a true no-candidate answer may be
			// reported as "no available cloud phone", together with accurate availability.
			var regs []cloudRegionSummary
			var regionErr string
			if devReq.Region != "" && devReq.DeviceID == "" {
				regs, regionErr = fetchCloudFleetRegions(ctx, base, token)
			}
			return nil, stealthEnsureError(devReq.Region, statusCode, out, raw, regs, regionErr)
		}
		serial = strings.TrimSpace(out.Serial)
		devID = strings.TrimSpace(out.DeviceID)
		if !req.KeepConnected {
			ownedByThisCall := leaseOwnerUsed
			defer func() {
				dctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if ownedByThisCall != "" {
					// Release the stealth lease itself: /cloud/disconnect only closes the
					// tunnel, leaving the pad leased until the 2h TTL blocks the fleet.
					_, _, _ = s.forwardDeviceAgentJSON(dctx, http.MethodPost, "/cloud/lease/release", map[string]any{
						"task_id": ownedByThisCall,
					}, 15*time.Second)
					return
				}
				_, _, _ = s.forwardDeviceAgentJSON(dctx, http.MethodPost, "/cloud/disconnect", map[string]any{
					"id":     devID,
					"serial": serial,
				}, 15*time.Second)
			}()
		}
	}

	sockName, err := waitForAndroidChromeDevToolsSocket(ctx, serial)
	if err != nil {
		return nil, err
	}
	bridge, err := startADBAbstractBridge(ctx, parseADBServerAddr(), serial, sockName)
	if err != nil {
		return nil, fmt.Errorf("start adb cdp bridge: %w", err)
	}
	defer bridge.Close()

	// Verify /json/version responds HTTP 200 before calling Playwright connectOverCDP.
	// If Chrome's DevTools server is wedged/backgrounded, force-restart Chrome once
	// and re-bridge so connectOverCDP never hangs for 25s.
	cdpWSPath, cdpReady := waitForCDPVersionReady(ctx, bridge.Addr(), 7*time.Second)
	if !cdpReady {
		bridge.Close()
		_, _ = runADBOnSerial(ctx, serial, "shell", "am force-stop com.android.chrome")
		sockName, err = waitForAndroidChromeDevToolsSocket(ctx, serial)
		if err != nil {
			return nil, fmt.Errorf("restarting wedged Android Chrome: %w", err)
		}
		bridge, err = startADBAbstractBridge(ctx, parseADBServerAddr(), serial, sockName)
		if err != nil {
			return nil, fmt.Errorf("restart adb cdp bridge: %w", err)
		}
		defer bridge.Close()
		cdpWSPath, cdpReady = waitForCDPVersionReady(ctx, bridge.Addr(), 8*time.Second)
		if !cdpReady {
			return nil, errors.New("Android Chrome DevTools /json/version did not respond after restart")
		}
	}
	if cdpWSPath == "" {
		cdpWSPath = "/devtools/browser"
	}

	nodeBin, err := exec.LookPath("node")
	if err != nil {
		return nil, errors.New("node binary not found for Playwright CDP bridge")
	}
	tmpScript, err := os.CreateTemp("", "obsidra-android-cdp-*.js")
	if err != nil {
		return nil, err
	}
	scriptPath := tmpScript.Name()
	defer os.Remove(scriptPath)
	if _, err := tmpScript.WriteString(androidStealthCDPJS); err != nil {
		tmpScript.Close()
		return nil, err
	}
	tmpScript.Close()

	shotPath := ""
	if req.Screenshot && s.m != nil && s.m.dir != "" {
		shotDir := filepath.Join(s.m.dir, "evidence", "screenshots")
		_ = os.MkdirAll(shotDir, 0o755)
		shotPath = filepath.Join(shotDir, fmt.Sprintf("android-stealth-%s-%d.png", taskRef, time.Now().UnixMilli()))
	}

	cfgPayload, _ := json.Marshal(map[string]any{
		// Connect directly to the verified browser WebSocket path over our ADB wire bridge.
		"cdp_url":         "ws://" + bridge.Addr() + cdpWSPath,
		"url":             targetURL,
		"wait_ms":         req.WaitMs,
		"eval_js":         req.EvalJS,
		"desktop_mode":    req.DesktopMode,
		"clear_cookies":   req.ClearCookies,
		"screenshot_path": shotPath,
	})
	runCtx, cancel := context.WithTimeout(ctx, androidStealthRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, nodeBin, scriptPath, string(cfgPayload))
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	runErr := cmd.Run()

	var parsed AndroidStealthBrowseResult
	if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &parsed); err != nil {
		return nil, fmt.Errorf("android chrome CDP runner failed (%v): %s %s", runErr, strings.TrimSpace(stdout.String()), strings.TrimSpace(stderr.String()))
	}
	parsed.DeviceID = devID
	parsed.Serial = serial
	if out.Meta != nil {
		parsed.Model, _ = out.Meta["model"].(string)
		parsed.AndroidVersion, _ = out.Meta["android_version"].(string)
		parsed.Region, _ = out.Meta["region"].(string)
		parsed.PublicIP, _ = out.Meta["public_ip"].(string)
	}
	if err := finalizeAndroidStealthResult(&parsed, targetURL); err != nil {
		return &parsed, err
	}
	if strings.TrimSpace(parsed.TextExcerpt) != "" {
		parsed.TextExcerpt = agent.WrapUntrustedTargetData("android_stealth_browse:"+parsed.FinalURL, parsed.TextExcerpt)
	}
	return &parsed, nil
}

func finalizeAndroidStealthResult(res *AndroidStealthBrowseResult, requestedURL string) error {
	if res == nil {
		return errors.New("empty android chrome CDP response")
	}
	if !res.OK {
		return fmt.Errorf("android chrome CDP error: %s", res.Error)
	}
	finalLow := strings.ToLower(strings.TrimSpace(res.FinalURL))
	if strings.HasPrefix(finalLow, "chrome-error://") || (res.Status == 0 && (finalLow == "" || finalLow == "about:blank")) {
		res.OK = false
		res.Error = fmt.Sprintf("Android Chrome failed to load %s (landed on %s, status=0: DNS/TLS/network unreachable)", requestedURL, res.FinalURL)
		return errors.New(res.Error)
	}
	return nil
}

// --- REST API & Agent Tool Registration -------------------------------------

func (s *Server) mobileStealthBrowseHandler(w http.ResponseWriter, r *http.Request) {
	var req AndroidStealthBrowseRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	res, err := s.RunAndroidStealthBrowse(r.Context(), req)
	if err != nil {
		if res != nil {
			writeJSON(w, http.StatusBadGateway, res)
			return
		}
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) toolAndroidStealthBrowse() actool.CoreTool {
	return wrTool(androidStealthToolName,
		"Tier-2 Anti-WAF & Geo-Switch Stealth Browser: open a URL inside REAL Android Chrome on a VSPhone ARM cloud phone (clean mobile/ISP IP, real hardware WebGL/TLS fingerprint, zero navigator.webdriver) via ADB Chrome DevTools Protocol. Use this whenever headless Chromium/curl hits Cloudflare Turnstile, Vercel Security Checkpoint (_vcrcs), DataDome, Akamai, or a country/geo-block! Pass list_regions=true first to discover all available cloud phone countries & idle device IDs in the fleet (e.g. United Kingdom/UK, South Korea/KR, Vietnam/VN, Hong Kong/HK), then pass region='UK' (or 'United Kingdom', 'KR', 'VN', 'HK', 'EU') or device_id to exit from that exact country without falling back to a blocked country.",
		objSchema(map[string]any{
			"url":           strParam("target http:// or https:// URL to open in real Android Chrome (omit when list_regions=true)"),
			"list_regions":  map[string]any{"type": "boolean", "description": "if true, returns all available cloud phone countries/regions and idle device IDs without opening a URL"},
			"region":        strParam("optional cloud device country/region to exit from (accepts ISO codes or full names: UK/United Kingdom, KR/South Korea, VN/Vietnam, HK/Hong Kong, EU, US, SG, JP)"),
			"device_id":     strParam("optional exact VSPhone cloud device ID from list_regions"),
			"wait_ms":       map[string]any{"type": "integer", "description": "milliseconds to wait after load for JS/WAF challenges to settle (default 5000, max 25000)"},
			"eval_js":       strParam("optional JavaScript expression to evaluate inside the real Android Chrome page after load"),
			"desktop_mode":  map[string]any{"type": "boolean", "description": "emulate 1366x860 desktop viewport inside real Android Chrome (useful for B2B dashboards)"},
			"clear_cookies": map[string]any{"type": "boolean", "description": "clear existing Android Chrome cookies before navigating"},
			"screenshot":    map[string]any{"type": "boolean", "description": "capture a PNG screenshot of the loaded page into data/evidence/screenshots/"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var req struct {
				AndroidStealthBrowseRequest
				ListRegions bool `json:"list_regions"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return actool.Errorf(fmt.Sprintf("invalid input: %v", err)), nil
			}
			if req.ListRegions {
				base, token := s.mobileDeviceAgentConfig()
				if base == "" {
					return actool.Errorf("host device agent is not configured for VSPhone cloud devices"), nil
				}
				regs, regionErr := fetchCloudFleetRegions(ctx, base, token)
				if regionErr != "" {
					return actool.Errorf("list_regions failed: " + regionErr), nil
				}
				b, _ := json.Marshal(map[string]any{"available_regions": regs})
				return actool.Text(string(b)), nil
			}
			if strings.TrimSpace(req.URL) == "" {
				return actool.Errorf("url is required unless list_regions=true"), nil
			}
			if rc := runctx.From(ctx); rc.TaskID > 0 {
				req.TaskID = strconv.FormatInt(rc.TaskID, 10)
			}
			res, err := s.RunAndroidStealthBrowse(ctx, req.AndroidStealthBrowseRequest)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("android_stealth_browse failed: %v", err)), nil
			}
			b, _ := json.Marshal(res)
			return actool.Text(string(b)), nil
		})
}

func (s *Server) seedAndroidStealthBrowserTool() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	tool := s.toolAndroidStealthBrowse()
	schema, _ := json.Marshal(tool.InputSchema())
	agents := json.RawMessage(`["auto","worker","planner","triager","pentest","mobile_pentest"]`)
	if err := s.m.pg.SeedTool(tool.Name(), tool.Description(), schema, agents); err != nil {
		log.Printf("[mobile] seed %s failed: %v", androidStealthToolName, err)
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE tools SET description=$2, schema=$3, deferred=false WHERE key=$1 AND system=true`, tool.Name(), tool.Description(), schema); err != nil {
		log.Printf("[mobile] un-defer %s failed: %v", tool.Name(), err)
	}
	const flag = "android_stealth_browse_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v != "true" {
		for _, k := range []string{"auto", "worker", "planner", "triager", "pentest", mobilePentestAgentKey} {
			_ = s.m.pg.AddAgentToToolBinding(k, []string{androidStealthToolName})
		}
		_ = s.m.pg.SetSetting(flag, "true")
	}
	_ = agent.DefaultHuntGoal // keep package reference clean if needed
}
