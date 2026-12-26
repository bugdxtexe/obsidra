package traffic

import (
	"context"
	"database/sql"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"obsidra/egress"
)

func basicAuthValue(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestTaskAuthKeyPersistedOwnerOnly(t *testing.T) {
	tr, dir := openTraffic(t)
	if len(tr.taskAuthKey) != taskAuthKeyBytes {
		t.Fatalf("taskAuthKey length=%d, want %d", len(tr.taskAuthKey), taskAuthKeyBytes)
	}
	path := filepath.Join(dir, taskAuthKeyFile)
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat task auth key: %v", err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("task auth key mode=%o, want 600", info.Mode().Perm())
	}
	// A second instance over the same directory (main + per-task secondary
	// proxies, or a restart) must load the same key.
	again, err := loadOrCreateTaskAuthKey(dir)
	if err != nil {
		t.Fatalf("reload task auth key: %v", err)
	}
	if string(again) != string(tr.taskAuthKey) {
		t.Fatal("task auth key changed across loads; signed URLs would not verify")
	}
}

func TestTaskProxyURLCredentialRoundTrip(t *testing.T) {
	tr, _ := openTraffic(t)
	const proxy = "http://127.0.0.1:8788"

	for _, paced := range []bool{false, true} {
		signed := tr.TaskProxyURL(proxy, 42, paced)
		u, err := url.Parse(signed)
		if err != nil || u.User == nil {
			t.Fatalf("paced=%v: TaskProxyURL(%q) = %q (err=%v)", paced, proxy, signed, err)
		}
		user := u.User.Username()
		pass, _ := u.User.Password()
		wantUser := TaskMarkerUser
		if paced {
			wantUser = egress.PaceUser
		}
		if user != wantUser {
			t.Fatalf("paced=%v: user=%q, want %q", paced, user, wantUser)
		}
		auth := basicAuthValue(user, pass)
		if gotPaced := egress.IsPaceMarker(auth); gotPaced != paced {
			t.Fatalf("paced=%v: IsPaceMarker=%v", paced, gotPaced)
		}
		taskID, ok := tr.verifyTaskAttribution(auth)
		if !ok || taskID != 42 {
			t.Fatalf("paced=%v: verify=(%d,%v), want (42,true)", paced, taskID, ok)
		}
		// Any change to the signed task must invalidate the credential.
		parts := strings.SplitN(pass, ".", 2)
		forged := basicAuthValue(user, "43."+parts[1])
		if _, ok := tr.verifyTaskAttribution(forged); ok {
			t.Fatalf("paced=%v: credential for task 42 verified as task 43", paced)
		}
		if _, ok := tr.verifyTaskAttribution(basicAuthValue(user, "42."+strings.Repeat("0", len(parts[1])))); ok {
			t.Fatalf("paced=%v: zeroed signature verified", paced)
		}
	}

	// Legacy pace marker and malformed credentials stay unattributed.
	for _, auth := range []string{
		basicAuthValue(egress.PaceUser, egress.PaceUser),
		basicAuthValue(egress.PaceUser, ""),
		"Bearer xyz",
		"",
		basicAuthValue(TaskMarkerUser, "0."+tr.signTaskID(1)),
		basicAuthValue(TaskMarkerUser, "42."),
	} {
		if id, ok := tr.verifyTaskAttribution(auth); ok {
			t.Fatalf("credential %q verified as task %d", auth, id)
		}
	}

	// Non-positive task ids and URLs that already carry userinfo are left alone.
	for _, id := range []int64{0, -1} {
		if got := tr.TaskProxyURL(proxy, id, false); got != proxy {
			t.Fatalf("TaskProxyURL(task=%d) = %q, want unchanged", id, got)
		}
	}
	withUser := "http://someone:secret@127.0.0.1:8788"
	if got := tr.TaskProxyURL(withUser, 42, false); got != withUser {
		t.Fatalf("TaskProxyURL rewrote existing userinfo: %q", got)
	}
	if got := tr.TaskProxyURL("not a url", 42, false); got != "not a url" {
		t.Fatalf("TaskProxyURL rewrote unparseable URL: %q", got)
	}

	// A different traffic directory has a different key and must reject this one.
	other, _ := openTraffic(t)
	signed := tr.TaskProxyURL(proxy, 42, false)
	u, _ := url.Parse(signed)
	pass, _ := u.User.Password()
	if _, ok := other.verifyTaskAttribution(basicAuthValue(u.User.Username(), pass)); ok {
		t.Fatal("credential from another traffic directory verified")
	}
}

func TestTaskAttributionThroughProxy(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/plain-task-43" {
			time.Sleep(20 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok:" + r.URL.Path))
	}))
	defer target.Close()

	tr, _, addr := startProxy(t)
	do := func(proxyURL string, path string) {
		t.Helper()
		u, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatalf("parse proxy URL %q: %v", proxyURL, err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
		resp, err := client.Get(target.URL + path)
		if err != nil {
			t.Fatalf("GET %s through %s: %v", path, proxyURL, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}

	// 1. Signed paced credential (obsidra-pace) attributes task 42.
	do(tr.TaskProxyURL(addr, 42, true), "/paced-task-42")
	// 2. Signed unpaced credential (obsidra-task) attributes task 43.
	do(tr.TaskProxyURL(addr, 43, false), "/plain-task-43")
	// 3. Plain proxy URL: unattributed (task 0), recorded as before.
	do(addr, "/unattributed")

	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded exchanges=%d, want 3", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, tc := range []struct {
		path string
		want int64
	}{
		{"/paced-task-42", 42},
		{"/plain-task-43", 43},
		{"/unattributed", 0},
	} {
		var taskID, durationMs int64
		var status int
		err := tr.DB().QueryRow(`SELECT task_id,duration_ms,status FROM exchanges WHERE url LIKE ?`, "%"+tc.path).Scan(&taskID, &durationMs, &status)
		if err != nil {
			t.Fatalf("read exchange for %s: %v", tc.path, err)
		}
		if status != 200 {
			t.Fatalf("%s: status=%d, want 200", tc.path, status)
		}
		if taskID != tc.want {
			t.Fatalf("%s: task_id=%d, want %d", tc.path, taskID, tc.want)
		}
		if tc.path == "/plain-task-43" && durationMs < 10 {
			t.Fatalf("%s: duration_ms=%d, want >= 10 for a target that slept 20ms", tc.path, durationMs)
		}
	}

	// Task ownership queries see the attributed exchanges.
	ctx := context.Background()
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url LIKE ?`, "%/paced-task-42").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 42, id); err != nil || !ok {
		t.Fatalf("ExchangeExistsForTask(42)=%v,%v want true,nil", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 43, id); err != nil || ok {
		t.Fatalf("ExchangeExistsForTask(43)=%v,%v want false,nil", ok, err)
	}
	if owner, exists, err := tr.ExchangeOwnership(ctx, id); err != nil || !exists || owner != 42 {
		t.Fatalf("ExchangeOwnership=%d,%v,%v want 42,true,nil", owner, exists, err)
	}
}

func TestDedicatedTaskProxyAttributesWithoutCredential(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer target.Close()

	tr, _, addr := startProxy(t)
	// A per-task jump/pool instance is bound to its task before Start in
	// production; setting it before the request is enough for attribution.
	tr.SetPolicyTaskID(7)
	do := func(proxyURL, path string) {
		t.Helper()
		u, err := url.Parse(proxyURL)
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
		resp, err := client.Get(target.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	do(addr, "/dedicated")
	// A signed credential naming another task takes precedence over the
	// instance's task, so a shared proxy URL never silently misattributes.
	do(tr.TaskProxyURL(addr, 99, false), "/signed-overrides")

	deadline := time.Now().Add(5 * time.Second)
	for {
		var n int
		if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM exchanges`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("recorded exchanges=%d, want 2", n)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, tc := range []struct {
		path string
		want int64
	}{{"/dedicated", 7}, {"/signed-overrides", 99}} {
		var taskID int64
		if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE ?`, "%"+tc.path).Scan(&taskID); err != nil {
			t.Fatal(err)
		}
		if taskID != tc.want {
			t.Fatalf("%s: task_id=%d, want %d", tc.path, taskID, tc.want)
		}
	}
}

func TestExchangeOwnershipQueries(t *testing.T) {
	tr, _ := openTraffic(t)
	ctx := context.Background()

	attributed := newFlow("owned.example.test", "GET", "/owned", nil, []byte("ok"))
	tr.flowTasks.Store(attributed, int64(42))
	tr.record(attributed)

	unowned := newFlow("owned.example.test", "GET", "/unowned", nil, []byte("ok"))
	tr.record(unowned)

	var ownedID, unownedID string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url LIKE ?`, "%/owned").Scan(&ownedID); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url LIKE ?`, "%/unowned").Scan(&unownedID); err != nil {
		t.Fatal(err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 42, ownedID); err != nil || !ok {
		t.Fatalf("owned: exists for task 42 = %v,%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 41, ownedID); err != nil || ok {
		t.Fatalf("owned: exists for task 41 = %v,%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 42, unownedID); err != nil || ok {
		t.Fatalf("unowned: exists for task 42 = %v,%v", ok, err)
	}
	if ok, err := tr.ExchangeExistsForTask(ctx, 0, ownedID); err != nil || ok {
		t.Fatalf("task 0 must not own exchanges: %v,%v", ok, err)
	}
	if owner, exists, err := tr.ExchangeOwnership(ctx, unownedID); err != nil || !exists || owner != 0 {
		t.Fatalf("unowned ownership=%d,%v,%v", owner, exists, err)
	}
	if owner, exists, err := tr.ExchangeOwnership(ctx, "no-such-id"); err != nil || exists || owner != 0 {
		t.Fatalf("missing ownership=%d,%v,%v", owner, exists, err)
	}
}

// TestTaskColumnsMigrateLegacyIndex builds an index with the original
// exchanges columns (no task_id/duration_ms), reopens it with the new binary,
// and checks the columns are added with safe defaults for existing rows.
func TestTaskColumnsMigrateLegacyIndex(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "_index"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := sql.Open("sqlite", filepath.Join(dir, "_index", "index.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE exchanges (
  id TEXT PRIMARY KEY, ts INTEGER, host TEXT, method TEXT, url_template TEXT, url TEXT,
  status INTEGER, content_type TEXT, req_len INTEGER, resp_len INTEGER, path TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES('legacy-1',1700000000,'legacy.example.test','GET','/x','http://legacy.example.test/x',200,'text/plain',0,2,'')`); err != nil {
		t.Fatal(err)
	}
	if err := old.Close(); err != nil {
		t.Fatal(err)
	}

	tr, err := Open(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Open legacy index: %v", err)
	}
	defer tr.Close()
	var taskID, durationMs int64
	if err := tr.DB().QueryRow(`SELECT task_id,duration_ms FROM exchanges WHERE id='legacy-1'`).Scan(&taskID, &durationMs); err != nil {
		t.Fatalf("legacy row missing migrated columns: %v", err)
	}
	if taskID != 0 || durationMs != 0 {
		t.Fatalf("legacy row defaults task_id=%d duration_ms=%d, want 0,0", taskID, durationMs)
	}
	// The migrated database accepts attributed records and stream tables.
	f := newFlow("legacy.example.test", "GET", "/new", nil, []byte("ok"))
	tr.flowTasks.Store(f, int64(5))
	tr.record(f)
	var got int64
	if err := tr.DB().QueryRow(`SELECT task_id FROM exchanges WHERE url LIKE '%/new'`).Scan(&got); err != nil || got != 5 {
		t.Fatalf("new attributed record task_id=%d err=%v, want 5", got, err)
	}
	var streamTables int
	if err := tr.DB().QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='stream_messages'`).Scan(&streamTables); err != nil || streamTables != 1 {
		t.Fatalf("stream_messages table count=%d err=%v, want 1", streamTables, err)
	}
}
