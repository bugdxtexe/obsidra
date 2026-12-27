package server

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestADBAbstractBridgeSpeaksWireProtocolAndTunnelsHTTP(t *testing.T) {
	// Fake ADB server accepting host:transport:<serial> then localabstract:chrome_devtools_remote
	// and speaking HTTP/1.1 CDP /json/version on the tunneled stream.
	adbLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer adbLn.Close()

	readADBCmd := func(r io.Reader) (string, error) {
		hdr := make([]byte, 4)
		if _, err := io.ReadFull(r, hdr); err != nil {
			return "", err
		}
		n, err := strconv.ParseInt(string(hdr), 16, 32)
		if err != nil {
			return "", err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	}

	go func() {
		for {
			c, err := adbLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				cmd1, err := readADBCmd(conn)
				if err != nil || cmd1 != "host:transport:localhost:51796" {
					_, _ = io.WriteString(conn, "FAIL0008bad-trsp")
					return
				}
				_, _ = io.WriteString(conn, "OKAY")

				cmd2, err := readADBCmd(conn)
				if err != nil || cmd2 != "localabstract:chrome_devtools_remote" {
					_, _ = io.WriteString(conn, "FAIL0008bad-sock")
					return
				}
				_, _ = io.WriteString(conn, "OKAY")

				// Serve one HTTP/1.1 CDP response over the raw ADB stream.
				req, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				body := fmt.Sprintf(`{"Browser":"Chrome/134.0","Path":%q}`, req.URL.Path)
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()

	bridge, err := startADBAbstractBridge(context.Background(), adbLn.Addr().String(), "localhost:51796", "chrome_devtools_remote")
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	resp, err := http.Get("http://" + bridge.Addr() + "/json/version")
	if err != nil {
		t.Fatalf("HTTP over ADB bridge failed: %v", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(raw), `"Browser":"Chrome/134.0"`) {
		t.Fatalf("unexpected tunneled response: status=%d body=%s", resp.StatusCode, string(raw))
	}
}

func TestValidateStealthBrowseURL(t *testing.T) {
	if u, err := validateStealthBrowseURL("https://plasmascan.to/"); err != nil || u != "https://plasmascan.to/" {
		t.Fatalf("valid URL failed: %q %v", u, err)
	}
	for _, bad := range []string{"", "file:///etc/passwd", "javascript:alert(1)", "ftp://example.com"} {
		if _, err := validateStealthBrowseURL(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestFinalizeAndroidStealthResultFlagsChromeErrorPages(t *testing.T) {
	r := AndroidStealthBrowseResult{
		OK:       true,
		FinalURL: "chrome-error://chromewebdata/",
		Title:    "one.plasma.to",
		Status:   0,
	}
	err := finalizeAndroidStealthResult(&r, "https://one.plasma.to/")
	if err == nil || r.OK {
		t.Fatalf("expected chrome-error page to fail, got ok=%v err=%v", r.OK, err)
	}
}

func TestStealthLeaseOwnerIsolatesFromMobilePentestTaskID(t *testing.T) {
	a := stealthLeaseOwner("3")
	b := stealthLeaseOwner("3")
	if a == "3" || !strings.HasPrefix(a, "stealth-3-") || a == b {
		t.Fatalf("stealthLeaseOwner must produce unique isolated lease owners, got a=%q b=%q", a, b)
	}
}

// TestStealthLeaseBelongsToTaskExactTaskRef covers the hyphenated/prefix
// collision: task ref "abc" must not match another task's owner
// "stealth-abc-def-<hex>", while each task still matches its own owner (with or
// without hyphens) and legacy plain TaskID leases.
func TestStealthLeaseBelongsToTaskExactTaskRef(t *testing.T) {
	abcOwner := stealthLeaseOwner("abc")
	abcDefOwner := stealthLeaseOwner("abc-def")
	cases := []struct {
		name     string
		leasedBy string
		taskRef  string
		want     bool
	}{
		{"own exact ref", abcOwner, "abc", true},
		{"own hyphenated ref", abcDefOwner, "abc-def", true},
		{"short ref must not match hyphenated sibling", abcDefOwner, "abc", false},
		{"long ref must not match short owner", abcOwner, "abc-def", false},
		{"different task", stealthLeaseOwner("xyz"), "abc", false},
		{"legacy plain task lease", "abc", "abc", true},
		{"plain other task", "abc-def", "abc", false},
		{"non-hex suffix rejected", "stealth-abc-def-zzzzzz", "abc-def", false},
		{"missing suffix rejected", "stealth-abc", "abc", false},
		{"empty task ref rejected", abcOwner, "", false},
	}
	for _, tc := range cases {
		if got := stealthLeaseBelongsToTask(tc.leasedBy, tc.taskRef); got != tc.want {
			t.Errorf("%s: stealthLeaseBelongsToTask(%q, %q) = %v, want %v", tc.name, tc.leasedBy, tc.taskRef, got, tc.want)
		}
	}
	// The base parser strips only the generated hex suffix from the right.
	if base, ok := stealthLeaseOwnerBase(abcDefOwner); !ok || base != "abc-def" {
		t.Fatalf("stealthLeaseOwnerBase(%q) = %q,%v, want abc-def,true", abcDefOwner, base, ok)
	}
}

func TestHostSharesOrgRootWithScopeBlocksThirdPartyVendors(t *testing.T) {
	scope := []string{"plasma.to", "lguplus.co.kr"}
	for _, allow := range []string{"api.plasma.to", "www.plasma.org", "pay-biz-bff.prod-use1.plasma-one.tech", "groot-gw.account.lguplus.com"} {
		if !hostSharesOrgRootWithScope(allow, scope) {
			t.Errorf("expected %q to match org scope %v", allow, scope)
		}
	}
	for _, deny := range []string{"js.stripe.com", "api.moonpay.com", "www.ruyabank.ae", "filscan.io", "aiot-rpc-usa.aqara.com", "plasma.evil.example", "foo.plasma.evil.example", "notplasma.io"} {
		if hostSharesOrgRootWithScope(deny, scope) {
			t.Errorf("expected third-party host %q to be blocked from auto-declaration", deny)
		}
	}
}

func TestParseChromeFREButtonCenterMatchesChrome158Steps(t *testing.T) {
	step0 := `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0"><node><node resource-id="com.android.chrome:id/signin_fre_continue_button" text="Add account to device" clickable="true" bounds="[72,1684][936,1828]" /><node resource-id="com.android.chrome:id/signin_fre_dismiss_button" text="Stay signed out" clickable="true" bounds="[72,1828][936,1972]" /></node></hierarchy>`
	x, y, label, ok := parseChromeFREButtonCenter(step0)
	if !ok || x != 504 || y != 1900 || label != "Stay signed out" {
		t.Fatalf("step0 got (%d,%d,%q,%v), want (504,1900,\"Stay signed out\",true)", x, y, label, ok)
	}

	step1 := `<hierarchy rotation="0"><node resource-id="com.android.chrome:id/negative_button" text="No thanks" clickable="true" bounds="[301,1719][565,1863]" /><node resource-id="com.android.chrome:id/positive_button" text="Continue" clickable="true" bounds="[589,1719][911,1863]" /></hierarchy>`
	x2, y2, label2, ok2 := parseChromeFREButtonCenter(step1)
	if !ok2 || x2 != 433 || y2 != 1791 || label2 != "No thanks" {
		t.Fatalf("step1 got (%d,%d,%q,%v), want (433,1791,\"No thanks\",true)", x2, y2, label2, ok2)
	}
}

func TestNormalizeCloudRegionMapsISOCodesToVSPhoneNames(t *testing.T) {
	cases := map[string]string{
		"UK":             "United Kingdom",
		"gb":             "United Kingdom",
		"EU":             "United Kingdom",
		"KR":             "South Korea",
		"korea":          "South Korea",
		"VN":             "Vietnam",
		"HK":             "Hong Kong",
		"US":             "United States",
		"United Kingdom": "United Kingdom",
		"":               "",
	}
	for in, want := range cases {
		if got := normalizeCloudRegion(in); got != want {
			t.Errorf("normalizeCloudRegion(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestStealthEnsureErrorPropagatesRealDeviceAgentFailure(t *testing.T) {
	regs := []cloudRegionSummary{{Region: "Hong Kong", Total: 15, Idle: 9, Cooling: 4}}
	out := mobileDeviceResponse{OK: false, Error: "cloud device provisioning failed: ACP1: adb transport broken; ACP2: permission denied"}
	err := stealthEnsureError("Hong Kong", 500, out, []byte(`{"ok":false}`), regs, "")
	msg := err.Error()
	if strings.Contains(msg, "no available cloud phone") {
		t.Fatalf("provisioning failure was misreported as no idle phone: %q", msg)
	}
	if !strings.Contains(msg, "adb transport broken") || !strings.Contains(msg, "Hong Kong (9/15 available, 4 cooling)") {
		t.Fatalf("real failure/fleet detail missing: %q", msg)
	}

	noCandidate := mobileDeviceResponse{OK: false, Error: "no available cloud device matching android_version='' region='Hong Kong'"}
	err = stealthEnsureError("Hong Kong", 500, noCandidate, nil, regs, "")
	if !strings.Contains(err.Error(), "no available cloud phone") || !strings.Contains(err.Error(), "Hong Kong (9/15 available, 4 cooling)") {
		t.Fatalf("true no-candidate error = %q", err.Error())
	}
}

func TestFetchCloudFleetRegionsCountsAvailableAndCooling(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"cloud_devices":[
			{"id":"A","region":"Hong Kong","leased_by":"","available":true,"cooldown_seconds":0},
			{"id":"B","region":"Hong Kong","leased_by":"","available":false,"cooldown_seconds":120},
			{"id":"C","region":"Hong Kong","leased_by":"task-9","available":false,"cooldown_seconds":0},
			{"id":"D","region":"South Korea","leased_by":"","cooldown_seconds":0}
		]}`)
	}))
	defer srv.Close()
	regs, errText := fetchCloudFleetRegions(context.Background(), srv.URL, "test-token")
	if errText != "" {
		t.Fatalf("fetch regions: %s", errText)
	}
	by := map[string]cloudRegionSummary{}
	for _, r := range regs {
		by[r.Region] = r
	}
	hk := by["Hong Kong"]
	if hk.Total != 3 || hk.Idle != 1 || hk.Cooling != 1 {
		t.Fatalf("Hong Kong summary = %+v, want total=3 available=1 cooling=1", hk)
	}
	summary := formatCloudRegionSummary([]cloudRegionSummary{hk})
	if !strings.Contains(summary, "1/3 available, 1 cooling") {
		t.Fatalf("summary = %q", summary)
	}
}

func TestCallDeviceAgentEnsureRetriesTransient5xx(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"ok":false,"error":"adb server is not listening on all interfaces; restarting it"}`)
			return
		}
		_, _ = io.WriteString(w, `{"ok":true,"serial":"localhost:5555","device_id":"ACP1","device_type":"cloud_real"}`)
	}))
	defer srv.Close()
	out, status, _, err := callDeviceAgentEnsureRetry(context.Background(), srv.URL, "tok", mobileDeviceRequest{Prefer: "cloud", Region: "Hong Kong", TaskID: "83"})
	if err != nil || status != http.StatusOK || !out.OK || out.Serial != "localhost:5555" || calls != 2 {
		t.Fatalf("retry result out=%+v status=%d err=%v calls=%d", out, status, err, calls)
	}
}

func TestWaitForCDPVersionReadyExtractsWSPath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/json/version" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"Browser":"Chrome/158.0","webSocketDebuggerUrl":"ws://localhost/devtools/browser/abc-123"}`))
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	wsPath, ok := waitForCDPVersionReady(context.Background(), addr, 2*time.Second)
	if !ok || wsPath != "/devtools/browser/abc-123" {
		t.Fatalf("waitForCDPVersionReady = (%q, %v), want (/devtools/browser/abc-123, true)", wsPath, ok)
	}
}

func TestFetchCloudDeviceLeaseMatchesSameTaskAndSerializesLock(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			w.WriteHeader(404)
			return
		}
		_, _ = w.Write([]byte(`{"cloud_devices":[{"id":"APP5BT4QV7NIUK9N","pad_code":"APP5BT4QV7NIUK9N","serial":"localhost:62529","leased_by":"8","tunnel_alive":true,"region":"Hong Kong","android_version":"14","meta":{"public_ip":"1.2.3.4"}}]}`))
	}))
	defer srv.Close()

	info, ok := fetchCloudDeviceLease(context.Background(), srv.URL, "", "APP5BT4QV7NIUK9N")
	if !ok || !info.TunnelAlive || info.Serial != "localhost:62529" || info.LeasedBy != "8" {
		t.Fatalf("unexpected lease info: %+v ok=%v", info, ok)
	}

	unlock1, err := acquireStealthDeviceLock(context.Background(), "APP5BT4QV7NIUK9N")
	if err != nil {
		t.Fatal(err)
	}
	ctxShort, cancel := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel()
	if _, err := acquireStealthDeviceLock(ctxShort, "APP5BT4QV7NIUK9N"); err == nil {
		t.Fatal("expected second concurrent lock on same device to wait until context expiry")
	}
	unlock1()
	unlock2, err := acquireStealthDeviceLock(context.Background(), "APP5BT4QV7NIUK9N")
	if err != nil {
		t.Fatalf("expected lock acquisition after release: %v", err)
	}
	unlock2()
}

// TestAndroidStealthCDPJSRetriesConnectAndNewPage: live VPS evidence showed
// transient CDP failures (browserContext.newPage: Cannot read properties of
// undefined (reading '_page'), connectOverCDP timeouts) failing the whole
// browse in one shot. The runner must retry the connect->newPage sequence
// once on a fresh connection before surfacing the error.
func TestAndroidStealthCDPJSRetriesConnectAndNewPage(t *testing.T) {
	js := androidStealthCDPJS
	if !strings.Contains(js, "attempt < 2") {
		t.Fatal("CDP runner JS must retry the connect/newPage sequence (attempt loop missing)")
	}
	if n := strings.Count(js, "connectOverCDP"); n != 1 {
		t.Fatalf("connectOverCDP must appear exactly once (inside the retry loop), got %d", n)
	}
	if n := strings.Count(js, "await browser.close()"); n < 2 {
		t.Fatalf("browser must be closed both between retries and in finally, got %d close sites", n)
	}
	if !strings.Contains(js, "throw lastErr") {
		t.Fatal("runner must rethrow the last CDP error after retries are exhausted")
	}
	// The JS phase budgets sum to ~135s worst case (2x25s connect + 35s goto
	// + 25s wait + 6s interstitial settle + 15s screenshot). A 75s runner
	// cap SIGKILLed slow-but-healthy browses mid-flight ("runner failed
	// (signal: killed)"), discarding all partial results.
	if androidStealthRunTimeout < 140*time.Second {
		t.Fatalf("androidStealthRunTimeout=%v must cover the JS worst-case phase sum (>=140s)", androidStealthRunTimeout)
	}
}

func TestMobileEnsureDeviceSchemaMakesTaskIDOptional(t *testing.T) {
	tool := (&Server{}).toolMobileEnsureDevice()
	schema := tool.InputSchema()
	if reqs, ok := schema["required"].([]string); ok {
		for _, r := range reqs {
			if r == "task_id" {
				t.Fatal("mobile_ensure_device schema must not require task_id (auto-filled from runctx)")
			}
		}
	}
	if reqs, ok := schema["required"].([]any); ok {
		for _, r := range reqs {
			if s, _ := r.(string); s == "task_id" {
				t.Fatal("mobile_ensure_device schema must not require task_id (auto-filled from runctx)")
			}
		}
	}
}
