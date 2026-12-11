package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"obsidra/requestpolicy"
)

// The Dockerfile preinstalls the Playwright MCP/CLI/runtime globally; floating
// tags would make the browser runtime non-reproducible across builds, so the
// exact pinned versions are asserted here.
func TestBrowserSeedDockerfilePinsPlaywright(t *testing.T) {
	raw, err := os.ReadFile("../Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	dockerfile := string(raw)

	// Only the browser runtime must be pinned by exact version. The Dockerfile
	// also builds first-party recon tools in a separate stage that deliberately
	// tracks @latest and records the resolved versions, so the check is scoped
	// to the npm/Playwright install rather than the whole file.
	for _, line := range strings.Split(dockerfile, "\n") {
		if !strings.Contains(line, "npm install") {
			continue
		}
		if strings.Contains(line, "@latest") {
			t.Fatalf("the npm/Playwright install still uses @latest; pin exact versions: %s", strings.TrimSpace(line))
		}
	}
	// Pass-5 (IN-23): the npm globals moved to exact registry tarballs frozen
	// in docker/npm-globals-package.json + lockfile (integrity-verified by
	// `npm ci` at image build). Assert the pins there, not in the Dockerfile.
	manifestRaw, err := os.ReadFile("../docker/npm-globals-package.json")
	if err != nil {
		t.Fatalf("read npm globals manifest: %v", err)
	}
	for _, pin := range []string{
		"@playwright/mcp/-/mcp-0.0.83.tgz",
		"@playwright/cli/-/cli-0.1.24.tgz",
		"playwright/-/playwright-1.64.0-alpha-1790635538000.tgz",
		"@mobilenext/mobile-mcp/-/mobile-mcp-1.0.20.tgz",
	} {
		if !strings.Contains(string(manifestRaw), pin) {
			t.Fatalf("npm globals manifest missing pinned tarball %q", pin)
		}
	}
	lockRaw, err := os.ReadFile("../docker/npm-globals-lock.json")
	if err != nil {
		t.Fatalf("read npm globals lockfile: %v", err)
	}
	if !strings.Contains(string(lockRaw), `"integrity"`) {
		t.Fatal("npm globals lockfile carries no integrity hashes")
	}
	if !strings.Contains(dockerfile, "/opt/google/chrome/chrome") || !strings.Contains(dockerfile, "ln -s") {
		t.Fatal("Dockerfile must link the installed Playwright Chromium at /opt/google/chrome/chrome")
	}
}

// The seeded browser MCP must present a common Chrome identity instead of the
// identifying Playwright default, while staying headless and disabled by
// default. The seed is insert-only (ON CONFLICT DO NOTHING), so the row is
// deleted first to force a fresh seed and to keep the test deterministic on
// databases that already hold a row from an older build. The test is
// non-destructive: the pre-existing browser row (all columns, including id and
// timestamps) and its mcp_tools_cache rows (destroyed by the ON DELETE CASCADE
// FK) are snapshotted before the delete and restored exactly in t.Cleanup, so
// the database — including agent_visibility.resource_id references to the
// original id — is byte-for-byte back to its pre-test state afterwards.
func TestBrowserSeedCommonUserAgent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	// Cleanup functions run LIFO: registering Close first means the restore
	// cleanup below runs while the handle is still open (a plain
	// `defer d.Close()` would run before any t.Cleanup and break the restore).
	t.Cleanup(func() { d.Close() })

	// Snapshot the full pre-existing browser row (if any) plus the tool-cache
	// rows the DELETE below cascades away, so both can be restored exactly.
	type toolCacheRow struct {
		id           int64
		toolName     string
		description  sql.NullString
		schema       sql.NullString
		discoveredAt time.Time
	}
	var (
		snapID        int64
		snapTransport string
		snapCommand   sql.NullString
		snapArgs      string
		snapEnv       string
		snapURL       sql.NullString
		snapEnabled   bool
		snapInsecure  bool
		snapCreatedAt time.Time
		snapUpdatedAt time.Time
		snapTools     []toolCacheRow
		snapExists    bool
	)
	err = d.QueryRow(`SELECT id, transport, command, args::text, env::text, url, enabled, insecure, created_at, updated_at
		FROM mcp_servers WHERE name = 'browser'`).Scan(
		&snapID, &snapTransport, &snapCommand, &snapArgs, &snapEnv, &snapURL,
		&snapEnabled, &snapInsecure, &snapCreatedAt, &snapUpdatedAt)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		// No pre-existing row: cleanup only removes the seeded test row.
	case err != nil:
		t.Fatalf("snapshot browser row: %v", err)
	default:
		snapExists = true
		rows, err := d.Query(`SELECT id, tool_name, description, schema::text, discovered_at
			FROM mcp_tools_cache WHERE server_id = $1 ORDER BY id`, snapID)
		if err != nil {
			t.Fatalf("snapshot browser tool cache: %v", err)
		}
		for rows.Next() {
			var r toolCacheRow
			if err := rows.Scan(&r.id, &r.toolName, &r.description, &r.schema, &r.discoveredAt); err != nil {
				rows.Close()
				t.Fatalf("scan tool cache row: %v", err)
			}
			snapTools = append(snapTools, r)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			t.Fatalf("iterate tool cache rows: %v", err)
		}
		rows.Close()
	}
	t.Cleanup(func() {
		// Remove whatever the test seeded, then put the original state back.
		if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name = 'browser'`); err != nil {
			t.Errorf("cleanup: delete seeded browser row: %v", err)
			return
		}
		if !snapExists {
			return
		}
		if _, err := d.Exec(`INSERT INTO mcp_servers(id, name, transport, command, args, env, url, enabled, insecure, created_at, updated_at)
			VALUES ($1, 'browser', $2, $3, $4::jsonb, $5::jsonb, $6, $7, $8, $9, $10)`,
			snapID, snapTransport, snapCommand, snapArgs, snapEnv, snapURL,
			snapEnabled, snapInsecure, snapCreatedAt, snapUpdatedAt); err != nil {
			t.Errorf("cleanup: restore browser row: %v", err)
			return
		}
		for _, tc := range snapTools {
			if _, err := d.Exec(`INSERT INTO mcp_tools_cache(id, server_id, tool_name, description, schema, discovered_at)
				VALUES ($1, $2, $3, $4, $5::jsonb, $6)`,
				tc.id, snapID, tc.toolName, tc.description, tc.schema, tc.discoveredAt); err != nil {
				t.Errorf("cleanup: restore tool cache %q: %v", tc.toolName, err)
			}
		}
	})

	if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name = 'browser'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltins(); err != nil {
		t.Fatal(err)
	}

	var argsRaw string
	var command string
	var enabled bool
	if err := d.QueryRow(`SELECT args::text, command, enabled FROM mcp_servers WHERE name = 'browser'`).Scan(&argsRaw, &command, &enabled); err != nil {
		t.Fatal(err)
	}
	if enabled {
		t.Fatal("browser MCP must be seeded disabled by default")
	}

	var args []string
	if err := json.Unmarshal([]byte(argsRaw), &args); err != nil {
		t.Fatalf("browser args are not a JSON array: %v (%s)", err, argsRaw)
	}
	if len(args) == 0 || args[0] != "--headless" {
		t.Fatalf("browser args must start with the headless flag (the command is the pinned binary, not a package argument), got %v", args)
	}
	for _, a := range args {
		if a == "@playwright/mcp" || strings.HasPrefix(a, "npx") {
			t.Fatalf("browser args must not resolve @playwright/mcp through npx (unpinned, needs the registry): %v", args)
		}
	}
	if command != "playwright-mcp" {
		t.Fatalf("browser command must be the pinned global binary playwright-mcp, got %q", command)
	}

	headless := false
	noSandbox := false
	userAgent := ""
	for i, arg := range args {
		if arg == "--headless" {
			headless = true
		}
		if arg == "--no-sandbox" {
			noSandbox = true
		}
		if arg == "--user-agent" && i+1 < len(args) {
			userAgent = args[i+1]
		}
	}
	if !headless {
		t.Fatalf("browser args lost --headless: %v", args)
	}
	if !noSandbox {
		t.Fatalf("browser args must disable the sandbox for the root container: %v", args)
	}
	if userAgent != requestpolicy.DefaultAssessmentUserAgent {
		t.Fatalf("browser --user-agent = %q, want %q", userAgent, requestpolicy.DefaultAssessmentUserAgent)
	}
}
