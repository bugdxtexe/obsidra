package db

import (
	"regexp"
	"testing"
)

// The built-in "delete-style endpoint path" rules match the whole tool_input JSON string, so the
// cases below are given in JSON form, the same subject the interceptor actually receives.
func TestDeleteEndpointPathPattern(t *testing.T) {
	re := regexp.MustCompile(deleteEndpointPathPattern)

	hit := []string{
		`{"command":"curl -s 'http://t.com/api/user/delete?id=1'"}`,    // GET against a delete endpoint
		`{"command":"curl -X POST http://t.com/admin/delete -d id=1"}`, // POST against a delete endpoint
		`{"command":"curl 'http://t.com/api/deleteAll'"}`,
		`{"command":"curl 'http://t.com/api/delete_user?id=1'"}`,
		`{"command":"curl 'http://t.com/api/delete-user?id=1'"}`,
		`{"url":"http://t.com/api/remove?id=1"}`,
		`{"command":"curl http://t.com/files/unlink/3"}`,
		`{"command":"curl http://t.com/api/del?id=2"}`,
		`{"command":"curl -X POST http://t/v1/erase"}`,
		`{"command":"curl http://t/admin/destroyAll"}`, // the v1 path rule disallows a suffix; this case covers it
		`{"url":"https://t.com/api/v1/users/remove/42"}`,
		`{"command":"curl '//t.com/api/remove?id=1'"}`,
		`{"command":"BASE=https://t.com; curl -s \"$BASE/api/user/remove?id=1\""}`,
		`{"command":"curl -X POST \"${BASE}/admin/delete\""}`,
	}
	for _, s := range hit {
		if !re.MatchString(s) {
			t.Errorf("should have matched but was allowed: %s", s)
		}
	}

	// The verb must be followed by a separator so read-only paths like /delivery and /details
	// are not blocked by mistake.
	miss := []string{
		`{"command":"curl 'http://t.com/api/delivery?id=1'"}`,
		`{"command":"curl 'http://t.com/order/details'"}`,
		`{"command":"curl 'http://t.com/api/delta/sync'"}`,
		`{"command":"curl 'http://t.com/user/delegate'"}`,
		`{"command":"curl 'http://delete.example.com/'"}`, // the delete verb appears in the host, not the path
		`{"command":"curl 'http://t.com/remote/status'"}`,
		`{"command":"nmap -p80 10.0.0.1"}`,
		// v5: a local source path containing a remove/ directory is not an endpoint.
		`{"command":"cat /app/data/tasks/84/i24983/jadxout/sources/mm/cws/telenor/app/mvp/model/multi_account/remove/RemoveMultiAcPostBody.java"}`,
		`{"command":"grep -rn 'remove' /app/data/tasks/84/i24983/jadxout/sources/mm/cws/telenor/app/mvp/model/multi_account/remove/"}`,
		`{"command":"ls /app/data/tasks/84/i24983/jadxout/sources/mm/cws/telenor/app/mvp/model/multi_account/remove"}`,
		`{"command":"python3 - <<'EOF'\nopen('/app/data/tasks/84/remove/body.java').read()\nEOF"}`,
	}
	for _, s := range miss {
		if re.MatchString(s) {
			t.Errorf("wrongly blocked: %s", s)
		}
	}
}
