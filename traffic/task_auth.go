package traffic

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	mproxy "github.com/lqqyt2423/go-mitmproxy/proxy"
	"obsidra/egress"
)

// Task-attributed capture. Exchanges carry the task that produced them so
// evidence binding can refuse another task's traffic. Two sources attribute a
// connection:
//
//   - A signed task proxy credential: TaskProxyURL(rawURL, taskID, paced) puts
//     taskID + an HMAC tag in the proxy URL userinfo. The client sends it as
//     Proxy-Authorization on the request to the recording proxy (CONNECT for
//     HTTPS, the absolute request for HTTP); the sink verifies it before
//     stripping the header and remembers the task for the connection.
//   - A per-task dedicated proxy (jump host / egress pool): its Traffic
//     instance is bound with SetPolicyTaskID(taskID), and every connection it
//     serves is attributed to that task even without signed credentials. The
//     port is only handed to that task's tools, so the proxy itself is the
//     credential.
//
// The HMAC key lives in the traffic directory so every instance sharing the
// index verifies URLs minted by any other, across restarts. Attribution is
// evidence provenance, not an authorization boundary: a client that can reach
// the recording proxy can always send unattributed traffic (recorded as
// unowned, task_id 0) and task-bound evidence refuses it.

// TaskMarkerUser is the Proxy-Authorization username of an unpaced per-task
// capture credential minted by TaskProxyURL. Paced credentials use
// egress.PaceUser so the existing pace-marker path also paces them.
const TaskMarkerUser = "obsidra-task"

// taskAuthKeyFile lives under the traffic directory root. The leading
// underscore keeps it out of the host-tree namespace; it is owner-only because
// the traffic directory is traversable (0711) for the CA only.
const taskAuthKeyFile = "_task_auth_key"

const (
	taskAuthKeyBytes = 32
	taskAuthDomain   = "obsidra-task-v1:"
)

// loadOrCreateTaskAuthKey reads the shared task-attribution key, creating it on
// first use. O_EXCL makes two instances opening the same directory at once
// agree on the winner's key instead of overwriting each other.
func loadOrCreateTaskAuthKey(dir string) ([]byte, error) {
	path := filepath.Join(dir, taskAuthKeyFile)
	read := func() ([]byte, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(key) != taskAuthKeyBytes {
			return nil, fmt.Errorf("task auth key %s is invalid", path)
		}
		return key, nil
	}
	if key, err := read(); err == nil {
		return key, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		// A damaged key cannot verify anything; regenerate it so new proxy URLs
		// work again. Outstanding URLs signed with the old key lose attribution
		// (their traffic is recorded as unowned, never misattributed).
		log.Printf("[traffic] task auth key unreadable, regenerating: %v", err)
	}
	key := make([]byte, taskAuthKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			if key, rerr := read(); rerr == nil {
				return key, nil
			}
		}
		return nil, err
	}
	_, werr := f.WriteString(hex.EncodeToString(key) + "\n")
	cerr := f.Close()
	if werr != nil {
		return nil, werr
	}
	if cerr != nil {
		return nil, cerr
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

// signTaskID computes the compact HMAC tag binding taskID to this traffic
// directory's key. The domain prefix keeps the tag from ever colliding with
// another HMAC use of the same key.
func (t *Traffic) signTaskID(taskID int64) string {
	if t == nil || len(t.taskAuthKey) == 0 || taskID <= 0 {
		return ""
	}
	mac := hmac.New(sha256.New, t.taskAuthKey)
	_, _ = mac.Write([]byte(taskAuthDomain + strconv.FormatInt(taskID, 10)))
	return hex.EncodeToString(mac.Sum(nil)[:16])
}

// TaskProxyURL returns rawURL with per-task HMAC-authenticated proxy userinfo,
// so connections through the recording proxy carry verified task attribution.
// paced=true uses the pace-marker username so the proxy also paces the
// connection by the noise profile; paced=false uses TaskMarkerUser (unpaced).
// rawURL is returned unchanged if it cannot be parsed, already carries
// userinfo, or taskID is not positive. Callers must pass the recording proxy's
// own URL: the credential is only meaningful to that proxy.
func (t *Traffic) TaskProxyURL(rawURL string, taskID int64, paced bool) string {
	if t == nil || len(t.taskAuthKey) == 0 || taskID <= 0 {
		return rawURL
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Host == "" || u.User != nil {
		return rawURL
	}
	user := TaskMarkerUser
	if paced {
		user = egress.PaceUser
	}
	u.User = url.UserPassword(user, strconv.FormatInt(taskID, 10)+"."+t.signTaskID(taskID))
	return u.String()
}

// verifyTaskAttribution extracts the task from a Basic Proxy-Authorization
// value minted by TaskProxyURL. Forged, malformed, legacy pace-only
// ("obsidra-pace:obsidra-pace") and unattributed credentials return false.
func (t *Traffic) verifyTaskAttribution(proxyAuthorization string) (int64, bool) {
	if t == nil || len(t.taskAuthKey) == 0 {
		return 0, false
	}
	user, pass, ok := basicProxyCredentials(proxyAuthorization)
	if !ok || (user != egress.PaceUser && user != TaskMarkerUser) {
		return 0, false
	}
	payload, sig, ok := strings.Cut(pass, ".")
	if !ok || payload == "" || sig == "" {
		return 0, false
	}
	taskID, err := strconv.ParseInt(payload, 10, 64)
	if err != nil || taskID <= 0 || payload != strconv.FormatInt(taskID, 10) {
		return 0, false
	}
	want := t.signTaskID(taskID)
	if want == "" || subtle.ConstantTimeCompare([]byte(sig), []byte(want)) != 1 {
		return 0, false
	}
	return taskID, true
}

// basicProxyCredentials decodes a Basic Proxy-Authorization value. The
// recording proxy reads this header only on the request a client sends to the
// proxy itself and strips it before forwarding or recording.
func basicProxyCredentials(proxyAuthorization string) (user, pass string, ok bool) {
	scheme, enc, found := strings.Cut(strings.TrimSpace(proxyAuthorization), " ")
	if !found || !strings.EqualFold(scheme, "Basic") {
		return "", "", false
	}
	dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(enc))
	if err != nil {
		return "", "", false
	}
	user, pass, ok = strings.Cut(string(dec), ":")
	return user, pass, ok
}

// clientConnOf returns the client connection a flow belongs to, or nil for a
// synthetic flow without connection context.
func clientConnOf(f *mproxy.Flow) *mproxy.ClientConn {
	if f == nil || f.ConnContext == nil {
		return nil
	}
	return f.ConnContext.ClientConn
}

// taskForConn returns the task a client connection is attributed to, or 0.
func (t *Traffic) taskForConn(c *mproxy.ClientConn) int64 {
	if t == nil || c == nil {
		return 0
	}
	if v, ok := t.connTasks.Load(c); ok {
		if id, ok := v.(int64); ok {
			return id
		}
	}
	return 0
}

// takeFlowTaskID returns and forgets the task captured for a flow, falling
// back to the live connection attribution when the flow itself has none.
func (t *Traffic) takeFlowTaskID(f *mproxy.Flow) int64 {
	if t == nil || f == nil {
		return 0
	}
	if v, ok := t.flowTasks.LoadAndDelete(f); ok {
		if id, ok := v.(int64); ok {
			return id
		}
	}
	return t.taskForConn(clientConnOf(f))
}

// peekFlowTaskID returns the task captured for a flow without consuming it.
func (t *Traffic) peekFlowTaskID(f *mproxy.Flow) int64 {
	if t == nil || f == nil {
		return 0
	}
	if v, ok := t.flowTasks.Load(f); ok {
		if id, ok := v.(int64); ok {
			return id
		}
	}
	return t.taskForConn(clientConnOf(f))
}

// takeFlowDurationMs returns and forgets the duration measured for a flow.
func (t *Traffic) takeFlowDurationMs(f *mproxy.Flow) int64 {
	if t == nil || f == nil {
		return 0
	}
	if v, ok := t.flowDurations.LoadAndDelete(f); ok {
		if ms, ok := v.(int64); ok && ms > 0 {
			return ms
		}
	}
	return 0
}

// forgetFlow drops the per-flow attribution and timing of a flow that ends
// without being recorded.
func (t *Traffic) forgetFlow(f *mproxy.Flow) {
	if t == nil || f == nil {
		return
	}
	t.flowTasks.Delete(f)
	t.flowStarts.Delete(f)
	t.flowDurations.Delete(f)
}

// ExchangeExistsForTask reports whether id exists in the live capture and is
// attributed to taskID. Unowned and other-task exchanges return false.
func (t *Traffic) ExchangeExistsForTask(ctx context.Context, taskID int64, id string) (bool, error) {
	if t == nil || t.db == nil {
		return false, errors.New("traffic recording store unavailable")
	}
	if taskID <= 0 || strings.TrimSpace(id) == "" {
		return false, nil
	}
	var one int
	err := t.db.QueryRowContext(ctx, `SELECT 1 FROM exchanges WHERE id=? AND task_id=? LIMIT 1`, id, taskID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// ExchangeOwnership returns the task a captured exchange is attributed to and
// whether the exchange exists at all. Unowned exchanges report taskID 0.
func (t *Traffic) ExchangeOwnership(ctx context.Context, id string) (taskID int64, exists bool, err error) {
	if t == nil || t.db == nil {
		return 0, false, errors.New("traffic recording store unavailable")
	}
	var owner sql.NullInt64
	err = t.db.QueryRowContext(ctx, `SELECT task_id FROM exchanges WHERE id=?`, id).Scan(&owner)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	if owner.Valid && owner.Int64 > 0 {
		return owner.Int64, true, nil
	}
	return 0, true, nil
}
