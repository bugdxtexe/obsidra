package traffic

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestExtractAuthArtifactFromExchange(t *testing.T) {
	// Fake unsigned JWT with email + role claims.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256"}`))
	pay := base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"usr_123","email":"alice@probe.test","role":"member"}`))
	jwt := hdr + "." + pay + ".sig"

	reqHead := "GET /v1/me HTTP/1.1\r\nHost: api.target.test\r\nAuthorization: Bearer " + jwt + "\r\n"
	respBody := []byte(`{"account":{"id":"acct_0ee83932","email":"alice@probe.test"},"agreement_id":"AGR-d54f72a71b8a","order_id":"ord_c8fec161"}`)

	art := ExtractAuthArtifactFromExchange("api.target.test", "ex-1", "GET", "/v1/me", 200, reqHead, respBody)
	if art == nil {
		t.Fatal("expected non-nil CapturedAuthArtifact")
	}
	if art.AuthScheme != "bearer" || len(art.AuthFingerprint) != 12 {
		t.Fatalf("unexpected auth scheme/fp: scheme=%q fp=%q", art.AuthScheme, art.AuthFingerprint)
	}
	if art.PrincipalLabel != "alice@probe.test" || art.RoleLabel != "member" {
		t.Fatalf("unexpected principal/role: label=%q role=%q", art.PrincipalLabel, art.RoleLabel)
	}
	found := map[string]string{}
	for _, ref := range art.ObservedIDs {
		found[ref.ObjectType] = ref.Identifier
	}
	if found["account"] != "acct_0ee83932" || found["agreement"] != "AGR-d54f72a71b8a" || found["order"] != "ord_c8fec161" {
		t.Fatalf("missing expected observed IDs: %+v", art.ObservedIDs)
	}
}

func TestAccessAuthFingerprintMatchesCapturedCredential(t *testing.T) {
	reqHead := "GET /v1/me HTTP/1.1\r\nHost: api.target.test\r\nAuthorization: Bearer " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2ln\r\n\r\n"
	art := ExtractAuthArtifactFromExchange("api.target.test", "ex-1", "GET", "/v1/me", 200, reqHead, nil)
	if art == nil || art.AuthFingerprint == "" {
		t.Fatal("captured auth fingerprint missing")
	}
	fp, scheme := AccessAuthFingerprint([]AccessHeader{{Name: "Authorization", Value: "Bearer " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEifQ.c2ln"}})
	if fp != art.AuthFingerprint || scheme != art.AuthScheme {
		t.Fatalf("replay fingerprint = %q/%q, captured = %q/%q", fp, scheme, art.AuthFingerprint, art.AuthScheme)
	}
}

func TestCapturedAuthArtifactsGzipAPIKeysAndBlob(t *testing.T) {
	tr, _ := openTraffic(t)
	defer tr.Close()

	// 1. Gzipped JSON response with X-API-Key header (no Authorization or Cookie)
	gz1 := gzipBytesForTest(t, []byte(`{"account_id":"acct_gzip_key","email":"apikey@corp.test"}`))
	f1 := newFlow("api.gzip.test", "GET", "/v1/profile", nil, gz1,
		withRespType("application/json"), withStatus(200))
	f1.Request.Header.Set("X-API-Key", "sk_live_secret123")
	f1.Response.Header.Set("Content-Encoding", "gzip")
	tr.record(f1)

	// 2. X-Auth-Token header with non-JSON response (still captures principal via SQL filter)
	f2 := newFlow("api.gzip.test", "GET", "/v1/ping", nil, []byte("pong"),
		withRespType("text/plain"), withStatus(200))
	f2.Request.Header.Set("X-Auth-Token", "tok_auth_456")
	tr.record(f2)

	// 3. X-Session-Token header (lowercase header name test)
	f3 := newFlow("api.gzip.test", "GET", "/v1/session", nil, []byte("ok"),
		withRespType("text/plain"), withStatus(200))
	f3.Request.Header.Set("X-Session-Token", "sess_tok_789")
	tr.record(f3)

	// 4. Gzipped JSON response spilled to resp_blob with empty inline resp_body
	gzBlob := gzipBytesForTest(t, []byte(`{"order_id":"ord_blob_999","email":"blob@corp.test"}`))
	sum := sha256.Sum256(gzBlob)
	hash := hex.EncodeToString(sum[:])
	blobDir := filepath.Join(tr.dir, "_blobs", "sha256", hash[:2])
	if err := os.MkdirAll(blobDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blobDir, hash+".bin"), gzBlob, 0o644); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	if _, err := tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
VALUES(?,?,?,?,?,?,?,?,?,?,?)`, "ex-blob-1", now, "api.gzip.test", "GET", "/v1/orders", "https://api.gzip.test/v1/orders", 200, "application/json", 0, len(gzBlob), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.DB().Exec(`INSERT INTO exchange_bodies(id,req_head,req_body,resp_head,resp_body,resp_blob)
VALUES(?,?,?,?,?,?)`, "ex-blob-1", "GET /v1/orders HTTP/1.1\nHost: api.gzip.test\n", nil,
		"HTTP 200\nContent-Type: application/json\nContent-Encoding: gzip\n", nil, hash); err != nil {
		t.Fatal(err)
	}

	arts, err := tr.CapturedAuthArtifacts(context.Background(), time.Now().Add(-time.Hour), 100)
	if err != nil {
		t.Fatal(err)
	}
	byTpl := map[string]CapturedAuthArtifact{}
	for _, a := range arts {
		byTpl[a.URLTemplate] = a
	}
	if a, ok := byTpl["/v1/profile"]; !ok || a.AuthScheme != "api_key" || a.PrincipalLabel != "apikey@corp.test" || len(a.ObservedIDs) == 0 || a.ObservedIDs[0].Identifier != "acct_gzip_key" {
		t.Fatalf("missing or wrong gzip X-API-Key artifact: %+v (all=%+v)", a, arts)
	}
	if a, ok := byTpl["/v1/ping"]; !ok || a.AuthScheme != "api_key" {
		t.Fatalf("missing X-Auth-Token artifact: %+v (all=%+v)", a, arts)
	}
	if a, ok := byTpl["/v1/session"]; !ok || a.AuthScheme != "api_key" {
		t.Fatalf("missing X-Session-Token artifact: %+v (all=%+v)", a, arts)
	}
	if a, ok := byTpl["/v1/orders"]; !ok || a.PrincipalLabel != "blob@corp.test" || len(a.ObservedIDs) == 0 || a.ObservedIDs[0].Identifier != "ord_blob_999" {
		t.Fatalf("missing resp_blob gzip artifact: %+v (all=%+v)", a, arts)
	}
}
