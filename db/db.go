// Package db is the PostgreSQL data source for Obsidra (replacing the old single-file graph SQLite).
// It opens connections, applies the schema, and seeds the built-in agents and variable catalog.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
	"obsidra/config"
	"obsidra/requestpolicy"
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// taskTemplatesSeedFlagV1 marks the one-shot built-in task template seed. The flag,
// not an insert-if-missing check on every start, is what keeps a preset the operator
// deleted on purpose from being resurrected by the next restart.
const taskTemplatesSeedFlagV1 = "task_templates_seed_v1"

// maxOpenConns caps the connection pool; see the note in Open. It is far below PostgreSQL's default
// max_connections=100 and far above the app's own nested connection depth (the startup schema
// advisory lock holds one connection while seedBuiltins takes another), so it never deadlocks itself.
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

// logDiscarded reports a best-effort operation's error instead of silently
// discarding it (XC-12): the caller keeps going (log-and-continue), but the
// failure — with its op label and keys — lands in the log. nil and
// sql.ErrNoRows are silent: ErrNoRows on a QueryRow scan is the expected
// "no such row yet" outcome, not a failure.
func logDiscarded(op string, err error) {
	if err == nil || errors.Is(err, sql.ErrNoRows) {
		return
	}
	log.Printf("[db] discarded error (%s): %v", op, err)
}

// decodeDiscarder aggregates json.Unmarshal failures encountered while
// scanning rows (XC-12): a scan loop that logged every corrupt payload
// would spam one line per row, so failures are counted and reported once
// by flush — corrupt rows still yield their zero value and the scan
// continues, exactly as the old discarding decode behaved, but the
// corruption is visible in the log with its scan op, count, and first
// error. Usage: declare before the loop, note(err) per decode, flush()
// once before returning the scanned rows.
type decodeDiscarder struct {
	op    string
	n     int
	first error
}

func (d *decodeDiscarder) note(err error) {
	if err == nil {
		return
	}
	d.n++
	if d.first == nil {
		d.first = err
	}
}

func (d *decodeDiscarder) flush() {
	if d.n > 0 {
		log.Printf("[db] discarded %d JSON decode error(s) (%s): first: %v", d.n, d.op, d.first)
	}
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env OBSIDRA_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct {
	*sql.DB
	// masterKey enables at-rest secret encryption (db/secrets.go). Nil keeps the
	// historical plaintext behavior.
	masterKey []byte
}

// validDBNameRe is the only shape ensureDatabase will interpolate into a
// CREATE DATABASE statement (DB-7): a plain SQL identifier. Anything else
// (hyphens, quotes, semicolons, leading digits) is rejected loudly instead of
// being string-concatenated into DDL — a crafted DSN previously turned this
// helper into an injection primitive ("x\"; DROP DATABASE ...").
var validDBNameRe = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)

func validateDBName(name string) error {
	if !validDBNameRe.MatchString(name) {
		return fmt.Errorf("invalid database name %q: must match ^[a-zA-Z_][a-zA-Z0-9_]*$", name)
	}
	return nil
}

// quoteIdent renders a validated identifier as a quoted SQL identifier. The
// regex above already excludes quotes, but doubling is kept defence-in-depth.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// isDuplicateDatabase reports PostgreSQL 42P04 (duplicate_database): another
// instance created the database between our existence check and CREATE.
func isDuplicateDatabase(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "42P04"
}

// isUniqueViolation reports PostgreSQL 23505 (unique_violation).
func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
//
// DB-7: errors are no longer swallowed. An unparseable DSN, an invalid
// database name, or an unreachable admin database fails Open loudly here
// instead of surfacing later as an unrelated ping error.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return fmt.Errorf("parse DSN for ensureDatabase: %w", err)
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	if err := validateDBName(dbName); err != nil {
		return err
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return fmt.Errorf("open admin connection for ensureDatabase: %w", err)
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return fmt.Errorf("ping admin database for ensureDatabase: %w", err)
	}
	var exists bool
	if err := admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists); err != nil && err != sql.ErrNoRows {
		return fmt.Errorf("check database %q exists: %w", dbName, err)
	}
	if !exists {
		// format('%I') would quote the identifier server-side; CREATE DATABASE
		// cannot take bind parameters, so the validated+quoted identifier is
		// interpolated (validateDBName's regex makes this injection-proof,
		// and quoteIdent doubles any stray quote as defence-in-depth).
		if _, err := admin.Exec(`CREATE DATABASE ` + quoteIdent(dbName)); err != nil {
			if isDuplicateDatabase(err) {
				return nil // a concurrent instance created it first: success
			}
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql puts no cap on connections by default: with no idle connection in the pool it
	// unconditionally opens a new one, all the way up to PostgreSQL's max_connections (default 100),
	// and then peak-time queries get an **error**: `FATAL: sorry, too many clients already`. With a
	// cap, excess queries queue for a free connection instead — the same load turns into slowness
	// rather than errors, and callers no longer have to tell "cannot read" from "none". maxOpenConns
	// leaves headroom for psql / reset-password.sh and for other instances that may coexist; if
	// max_connections was lowered, this has to come down with it.
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{DB: sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		// Versioned: the locking DDL runs only when this binary carries a newer
		// schema. A steady-state open reads one row and takes no table locks, so
		// it cannot deadlock a concurrent process's transactions.
		// Versioned: the locking DDL runs only when this binary carries a newer
		// schema. A steady-state open reads one row and takes no table locks, so
		// it cannot deadlock a concurrent process's transactions.
		if err := applySchemaMigration(context.Background(), conn); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		if err := d.migrateProgramFreshnessV1(); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // default interactive-shell flag at insert; ON CONFLICT leaves a later user toggle alone
	runSeconds            *int // wall-clock cap per run at insert (seconds); nil = seed default (1200), 0 = no limit
}

type promptVar struct{ name, desc, example, source string }

// intp returns a pointer to v, for giving builtinAgent optional fields (such as runSeconds) an
// explicit value.
func intp(v int) *int { return &v }

// builtinAgents mirrors docs §5(a). Built-in tools are not stored; only agents + the variable catalog
// are seeded. Note: interactive shell is turned on for planner/worker/mainagent/auto by the
// interactive_shell_default_v1 block below (respecting a later toggle); interactiveShell here is
// only for new agents that must default to on at insert.
var builtinAgents = []builtinAgent{
	{"goals", "Goal Breakdown", "goals", "Breaks the engagement goal into independent, verifiable sub-goals.", []promptVar{
		{"EngagementDescription", "Task description (target / background)", "Test the example.com site", "exploration"},
		// Now is a global runtime variable (see server.globalPromptVars) and is no longer redefined
		// in each agent catalog, or withGlobalVars would collide with the global entry.
	}, false, nil},
	{"planner", "Planning", "planner", "Reads the situation, judges the goal, and only adds exploration intents where a genuinely uncovered direction exists (one planning loop per task).", []promptVar{
		{"Goal", "Overall task goal", "Gain admin access on example.com", "exploration"},
		{"AssetSummary", "Asset count / type distribution summary (optional)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "Main", "main", "Human interface: watches progress and turns human intent into hints or high-priority intents.", []promptVar{
		{"Goal", "Current task goal", "Gain admin access on example.com", "exploration"},
		{"AssetSummary", "Opening situation summary (optional)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "Confirmed findings summary (optional)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "Execution", "worker", "Takes one intent, executes it, writes the facts/findings back into the knowledge graph, then stops.", []promptVar{
		{"ProxyAddr", "Recorded proxy address (drives the if dual wording)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "Worker self-identifier (optional)", "worker-1", "runtime"},
	}, false, nil},
	// Auto: built-in "platform operations" agent. Not part of the pentest orchestration loop; driven from
	// the chat page, it uses tools to operate the platform.
	{"auto", "Auto", "assistant", "Platform operations assistant: uses tools to manage tasks (create/view/pause/hint) and assets, and can create or modify skills, custom tools, and MCPs.", nil, false, nil},
	// Pentest: built-in "standalone pentest" agent. Driven from the chat page, one agent runs the whole
	// chain from recon to wrap-up, planning, executing, and verifying on its own. Interactive shell is
	// on by default.
	{"pentest", "Pentest", "assistant", "Standalone pentest agent: one agent runs the whole chain recon -> attack surface -> exploitation -> verification -> wrap-up, planning, executing, and adversarially verifying on its own.", nil, true, intp(0)},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// After 'Now' moved from each agent catalog to a global runtime variable, old databases still hold a
	// leftover 'Now' under goals that collides with the global entry (duplicate UI variable keys);
	// clean it up too.
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		logDiscarded("seed interactive_shell_default_v1 setting", d.SetSetting("interactive_shell_default_v1", "true"))
	}
	// Seed the built-in browser (Playwright) MCP once — DISABLED by default (users enable it when
	// needed), no proxy by default. The traffic-capture toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// The user agent is the common Chrome one (requestpolicy.DefaultAssessmentUserAgent)
	// instead of Playwright's identifying default.
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	// The command is the image's pinned global binary, NOT `npx @playwright/mcp`:
	// npx resolves the package from the npm registry at runtime, which both
	// defeats the Dockerfile's exact version pin (unpinned code execution the
	// moment the row is enabled) and fails outright on an offline host although
	// the image was built to work there (proven against the built image with
	// --network none: npx needs the registry, `playwright-mcp --version` works
	// and reports the pinned 0.0.83).
	browserArgs, err := json.Marshal([]string{
		"--headless",
		// The release container runs as root; Chromium cannot start with its
		// sandbox enabled there.
		"--no-sandbox",
		// Isolate browser contexts per MCP session so concurrent workers do not
		// collide on /root/.cache/ms-playwright-mcp/mcp-chrome-* ("Browser is already in use").
		"--isolated",
		"--user-agent", requestpolicy.DefaultAssessmentUserAgent,
	})
	if err != nil {
		return fmt.Errorf("seed browser mcp args: %w", err)
	}
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'playwright-mcp', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		string(browserArgs)); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	// NOTE: the placeholder asset-sync MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedBuiltinSkillVisibilityHuntPack(); err != nil {
		return fmt.Errorf("seed hunt pack visibility: %w", err)
	}
	if err := d.seedBuiltinSkillVisibilityWideScopePack(); err != nil {
		return fmt.Errorf("seed wide-scope pack visibility: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	if err := d.seedTaskTemplates(); err != nil {
		return fmt.Errorf("seed task templates: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[builtin] government sites (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[builtin] government sites (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[builtin] education sites (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[builtin] education sites (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by the SDK at runtime); DB only carries this visibility
// binding. Skills omitted here (e.g. playwright-cli) ship invisible by default — the
// user turns them on per-agent when needed.
var builtinSkillVisibility = map[string][]string{
	"api-recon":            {"auto", "pentest", "worker"},
	"browser-session":      {"auto", "pentest", "worker"},
	"obsidra-test-account": {"worker"},
	// Hunt pack: the deepened class library ships visible by default so a fresh
	// install can hunt without toggling 74 skills one by one. The category index
	// cost is about 386 characters (158 -> 544 of the 4000 bound).
	"authentication-jwt":                  {"auto", "pentest", "worker"},
	"broken-function-level-authorization": {"auto", "pentest", "worker"},
	"sql-injection":                       {"auto", "pentest", "worker"},
	"insecure-file-uploads":               {"auto", "pentest", "worker"},
	"graphql":                             {"auto", "pentest", "worker"},
	"xs-leaks-client-side":                {"auto", "pentest", "worker"},
	"ssti":                                {"auto", "pentest", "worker"},
	"path-traversal-lfi-rfi":              {"auto", "pentest", "worker"},
	"csrf":                                {"auto", "pentest", "worker"},
	"cicd-security":                       {"auto", "pentest", "worker"},
	"insecure-deserialization":            {"auto", "pentest", "worker"},
	"xxe":                                 {"auto", "pentest", "worker"},
	"cors-misconfiguration":               {"auto", "pentest", "worker"},
	"web-cache-deception":                 {"auto", "pentest", "worker"},
	"dependency-confusion":                {"auto", "pentest", "worker"},
	"command-injection":                   {"auto", "pentest", "worker"},
	"saml":                                {"auto", "pentest", "worker"},
	"oauth":                               {"auto", "pentest", "worker"},
	"race-conditions":                     {"auto", "pentest", "worker"},
	"clickjacking":                        {"auto", "pentest", "worker"},
	"http-request-smuggling":              {"auto", "pentest", "worker"},
	"cache-poisoning":                     {"auto", "pentest", "worker"},
	"ldap-injection":                      {"auto", "pentest", "worker"},
	"xpath-injection":                     {"auto", "pentest", "worker"},
	"ssrf":                                {"auto", "pentest", "worker"},
	"http-desync-and-cache":               {"auto", "pentest", "worker"},
	"graphql-attacks":                     {"auto", "pentest", "worker"},
	"oauth-oidc-attacks":                  {"auto", "pentest", "worker"},
	"nosql-injection":                     {"auto", "pentest", "worker"},
	"ai-authorization":                    {"auto", "pentest", "worker"},
	"supply-chain":                        {"auto", "pentest", "worker"},
	"auth-bypass":                         {"auto", "pentest", "worker"},
	"ai-context-injection":                {"auto", "pentest", "worker"},
	"ai-output-handling":                  {"auto", "pentest", "worker"},
	"prompt-injection-defense-bypass":     {"auto", "pentest", "worker"},
	"ai-agent-security":                   {"auto", "pentest", "worker"},
	"model-extraction":                    {"auto", "pentest", "worker"},
	"ai-role-override":                    {"auto", "pentest", "worker"},
	"csv-injection":                       {"auto", "pentest", "worker"},
	"ai-system-prompt-disclosure":         {"auto", "pentest", "worker"},
	"ai-input-validation":                 {"auto", "pentest", "worker"},
	"llm-ai-security":                     {"auto", "pentest", "worker"},
	"tool-response-smuggling":             {"auto", "pentest", "worker"},
	"rag-poisoning":                       {"auto", "pentest", "worker"},
	"ai-database-access":                  {"auto", "pentest", "worker"},
	"mcp-plugin-injection":                {"auto", "pentest", "worker"},
	"voice-otp-bypass":                    {"auto", "pentest", "worker"},
	"sim-swap":                            {"auto", "pentest", "worker"},
	"ss7":                                 {"auto", "pentest", "worker"},
	"esim-provisioning":                   {"auto", "pentest", "worker"},
	"messaging-abuse":                     {"auto", "pentest", "worker"},
	"location-services":                   {"auto", "pentest", "worker"},
	"carrier-api-misconfig":               {"auto", "pentest", "worker"},
	"msisdn-enumeration":                  {"auto", "pentest", "worker"},
	"agent-memory-context-exploitation":   {"auto", "pentest", "worker"},
	"log-injection":                       {"auto", "pentest", "worker"},
	"ai-saas":                             {"auto", "pentest", "worker"},
	"second-order":                        {"auto", "pentest", "worker"},
	"jndi-injection":                      {"auto", "pentest", "worker"},
	"expression-language-injection":       {"auto", "pentest", "worker"},
	"business-logic":                      {"auto", "pentest", "worker"},
	"coupon-abuse":                        {"auto", "pentest", "worker"},
	"crlf-injection":                      {"auto", "pentest", "worker"},
	"rate-limiting-bypass":                {"auto", "pentest", "worker"},
	"host-header-injection":               {"auto", "pentest", "worker"},
	"websocket-security":                  {"auto", "pentest", "worker"},
	"soap":                                {"auto", "pentest", "worker"},
	"payment-ecommerce":                   {"auto", "pentest", "worker"},
	"fintech":                             {"auto", "pentest", "worker"},
	"kyc-bypass":                          {"auto", "pentest", "worker"},
	"referral-fraud":                      {"auto", "pentest", "worker"},
	"subscription-bypass":                 {"auto", "pentest", "worker"},
	"open-proxy":                          {"auto", "pentest", "worker"},
	"http3-stream-smuggling":              {"auto", "pentest", "worker"},
	// Mindset pack (ported from bb-mindsets): how-to-think skills that route
	// and discipline the technique skills above, visible to the agents whose
	// decisions they govern.
	"attack-vector-ideation":        {"auto", "pentest", "worker", "planner"},
	"cargo-cult-validation":         {"worker", "planner", "reporter", "triager"},
	"deep-reasoning-loop":           {"planner", "worker"},
	"developer-psychology-hunting":  {"auto", "pentest", "worker", "planner"},
	"probabilistic-hunt-decisions":  {"planner", "worker"},
	"micro-agent-and-skill-builder": {"worker", "planner"},
	"secondary-context-mapper":      {"auto", "pentest", "worker", "planner"},
	"cspt":                          {"auto", "pentest", "worker", "planner"},
	// Mobile pack: the mobile class skills, default-visible to the same
	// runtime agents as the hunt pack so a mobile task's worker/auto/pentest
	// turns can load them without a manual toggle. (The mobile-pentest agent
	// enables its own lane in server/mobile_agent.go; this binds the general
	// agents. seedBuiltinSkillVisibility is insert-if-absent on every startup,
	// so existing databases receive these too.)
	"android-dast-sast":              {"auto", "pentest", "worker"},
	"android-exported-components":    {"auto", "pentest", "worker"},
	"ios-testing":                    {"auto", "pentest", "worker"},
	"mobile-api":                     {"auto", "pentest", "worker"},
	"mobile-app-reversing":           {"auto", "pentest", "worker"},
	"mobile-deep-link-hijacking":     {"auto", "pentest", "worker"},
	"mobile-local-storage":           {"auto", "pentest", "worker"},
	"mobile-runtime-instrumentation": {"auto", "pentest", "worker"},
	"mobile-webview-security":        {"auto", "pentest", "worker"},
	"recon-mobile-apps":              {"auto", "pentest", "worker"},
	// Skill-router pack: every slug that agent/skill_router.go can auto-route to
	// (classSkillMap + signalSkillRules) must be visible to the worker, otherwise
	// the injected digest says "call Skill(<slug>)" and the Skill tool answers
	// "unknown skill". These routed skills were absent from visibility before.
	"account-linking-flows":       {"worker"},
	"account-takeover":            {"worker"},
	"android-pentesting":          {"worker"},
	"aws-cloudfront":              {"worker"},
	"bola-systematic-enumeration": {"worker"},
	"broken-authentication":       {"worker"},
	"business-logic-mapper":       {"worker"},
	"dom-clobbering":              {"worker"},
	"electron-desktop-security":   {"worker"},
	"grpc":                        {"worker"},
	"hunting-decision-logic":      {"worker", "planner"},
	// The independent "what did we miss?" reviewer skill shipped on disk but was
	// enabled for no agent (startup warned about it), so Skill("what-did-imiss")
	// always failed. Its depends_on skills must be planner-visible too.
	"what-did-imiss":       {"planner", "worker", "mainagent"},
	"coverage-and-stops":   {"auto", "pentest", "worker", "planner"},
	"program-intelligence": {"auto", "pentest", "worker", "planner"},
	// Binary reverse-engineering and recon-engine workbenches: also on disk with
	// no agent visibility before.
	"ghidra":                      {"worker", "pentest"},
	"mosaic-recon":                {"planner", "worker", "pentest", "recon_hunter"},
	"inconsistent-authentication": {"worker"},
	"mass-assignment":             {"worker"},
	"mutation-xss":                {"worker"},
	"oast-out-of-band":            {"worker"},
	"open-redirect":               {"worker"},
	"prototype-pollution":         {"worker"},
	"race-conditions-methodology": {"worker"},
	"rce":                         {"worker"},
	"saml-security":               {"worker"},
	"scim-provisioning-security":  {"worker"},
	"source-secret-detection":     {"worker"},
	"state-machine-traversal":     {"worker"},
	"toctou-attacks":              {"worker"},
	"upload-handler-enumeration":  {"worker"},
	"vercel":                      {"worker"},
	"waf-bypass-hunter":           {"worker"},
	"webhook-callback-security":   {"worker"},
	"xss":                         {"worker"},
}

// builtinSkillVisibilityHuntPack is the set added after the first visibility seed.
// seedBuiltinSkillVisibilityHuntPack merges it into existing databases once, so an
// install that predates the hunt pack gets the classes without a manual toggle.
var builtinSkillVisibilityHuntPack = []string{
	"authentication-jwt",
	"broken-function-level-authorization",
	"sql-injection",
	"insecure-file-uploads",
	"graphql",
	"xs-leaks-client-side",
	"ssti",
	"path-traversal-lfi-rfi",
	"csrf",
	"cicd-security",
	"insecure-deserialization",
	"xxe",
	"cors-misconfiguration",
	"web-cache-deception",
	"dependency-confusion",
	"command-injection",
	"saml",
	"oauth",
	"race-conditions",
	"clickjacking",
	"http-request-smuggling",
	"cache-poisoning",
	"ldap-injection",
	"xpath-injection",
	"ssrf",
	"http-desync-and-cache",
	"graphql-attacks",
	"oauth-oidc-attacks",
	"nosql-injection",
	"ai-authorization",
	"supply-chain",
	"auth-bypass",
	"ai-context-injection",
	"ai-output-handling",
	"prompt-injection-defense-bypass",
	"ai-agent-security",
	"model-extraction",
	"ai-role-override",
	"csv-injection",
	"ai-system-prompt-disclosure",
	"ai-input-validation",
	"llm-ai-security",
	"tool-response-smuggling",
	"rag-poisoning",
	"ai-database-access",
	"mcp-plugin-injection",
	"voice-otp-bypass",
	"sim-swap",
	"ss7",
	"esim-provisioning",
	"messaging-abuse",
	"location-services",
	"carrier-api-misconfig",
	"msisdn-enumeration",
	"agent-memory-context-exploitation",
	"log-injection",
	"ai-saas",
	"second-order",
	"jndi-injection",
	"expression-language-injection",
	"business-logic",
	"coupon-abuse",
	"crlf-injection",
	"rate-limiting-bypass",
	"host-header-injection",
	"websocket-security",
	"soap",
	"payment-ecommerce",
	"fintech",
	"kyc-bypass",
	"referral-fraud",
	"subscription-bypass",
	"open-proxy",
	"http3-stream-smuggling",
}

// seedBuiltinSkillVisibilityHuntPack adds the hunt-package classes to the built-in
// agents ONCE. Insert-if-absent: a skill a user disabled after the tombstone change
// (ToggleSkillVisibility keeps a disabled row) is never resurrected.
func (d *DB) seedBuiltinSkillVisibilityHuntPack() error {
	const flag = "builtin_skill_visibility_huntpack_v1"
	if v, _, _ := d.GetSetting(flag); v == "true" {
		return nil
	}
	for _, skillName := range builtinSkillVisibilityHuntPack {
		for _, key := range []string{"auto", "pentest", "worker"} {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("hunt pack skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return d.SetSetting(flag, "true")
}

// builtinSkillVisibilityWideScopePack binds the 23 shipped wide-scope recon,
// asset-prioritization, duplicate-risk, and portfolio-triage skills that were
// previously absent from agent_skill_visibility.
var builtinSkillVisibilityWideScopePack = []string{
	"asset-prioritization",
	"asset-value-and-duplicate-risk",
	"coverage-and-stops",
	"differential-archaeology",
	"disclosure-research",
	"disclosure-to-technique",
	"disclosure-to-variant",
	"fast-recon",
	"program-intelligence",
	"program-portfolio-triage",
	"recon-archive-intel",
	"recon-asn-network-mapping",
	"recon-code-leaks",
	"recon-content-discovery",
	"recon-information-disclosure",
	"recon-passive-intel",
	"recon-plan",
	"recon-port-service-analysis",
	"recon-vhost-fuzzing",
	"research-provenance",
	"surface-mapping",
	"threat-modeling",
	"trust-boundary-mapping",
}

// seedBuiltinSkillVisibilityWideScopePack enables the wide-scope recon and
// portfolio-triage skills ONCE across auto, pentest, and worker (ON CONFLICT DO
// NOTHING so any explicit user disable is preserved).
func (d *DB) seedBuiltinSkillVisibilityWideScopePack() error {
	const flag = "builtin_skill_visibility_widescope_v1"
	if v, _, _ := d.GetSetting(flag); v == "true" {
		return nil
	}
	for _, skillName := range builtinSkillVisibilityWideScopePack {
		for _, key := range []string{"auto", "pentest", "worker"} {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("wide-scope skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return d.SetSetting(flag, "true")
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v1"); v == "done" {
		return nil
	}
	type rule struct {
		name     string
		target   string // tool_name | tool_input
		typ      string // string | regex
		pattern  string
		action   string
		message  string
		priority int
	}
	rules := []rule{
		// ── destructive system commands (priority 100) ──────────────────────────────────
		{
			name:     "[builtin] recursive force delete rm -rf",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
			action:   "deny",
			message:  "recursive force delete (rm -rf / rm --recursive) is blocked; it can permanently damage the system or the target environment",
			priority: 100,
		},
		{
			name:     "[builtin] delete a critical system directory",
			target:   "tool_input",
			typ:      "regex",
			pattern:  deleteCriticalSystemDirPattern,
			action:   "deny",
			message:  "deleting a critical system path is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] disk format mkfs",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bmkfs\b`,
			action:   "deny",
			message:  "formatting a disk (mkfs) is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] overwrite a disk device dd",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "overwriting a disk device with dd is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] fork bomb",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `:\(\)\s*\{[^}]*:\|:`,
			action:   "deny",
			message:  "a fork bomb is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] shutdown / reboot",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
			action:   "deny",
			message:  "shutdown or reboot commands are blocked",
			priority: 100,
		},
		{
			name:     "[builtin] kill every process",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
			action:   "deny",
			message:  "kill -9 -1 or killall -9 (kill every process) is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] disk wipe shred / wipe",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
			action:   "deny",
			message:  "wiping a disk device with shred/wipe is blocked",
			priority: 100,
		},
		{
			name:     "[builtin] flush firewall rules",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
			action:   "deny",
			message:  "flushing firewall rules (iptables -F / nft flush) is blocked",
			priority: 100,
		},
		// ── destructive database operations (priority 90) ─────────────────────────────────
		{
			name:     "[builtin] SQL DROP DATABASE / TABLE / SCHEMA",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
			action:   "deny",
			message:  "DROP is blocked; it can irreversibly destroy database objects",
			priority: 90,
		},
		{
			name:     "[builtin] SQL TRUNCATE",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
			action:   "deny",
			message:  "TRUNCATE is blocked; it can empty every row of a table",
			priority: 90,
		},
		{
			name:     "[builtin] MongoDB drop / dropDatabase",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
			action:   "deny",
			message:  "a MongoDB drop is blocked",
			priority: 90,
		},
		{
			name:     "[builtin] Redis FLUSHALL / FLUSHDB",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
			action:   "deny",
			message:  "Redis FLUSHALL / FLUSHDB is blocked; it can wipe all cached data",
			priority: 90,
		},
		// ── destructive HTTP requests (priority 80) ──────────────────────────────────
		// The three common ways an agent sends a DELETE request:
		//   1. curl -X DELETE / --request DELETE (run directly by the Bash tool or written into a script)
		//   2. the .delete() method of a Python HTTP client
		//   3. method: 'DELETE' / method="DELETE" in a JS/generic script
		{
			name:     "[builtin] curl / wget sending a DELETE request",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
			action:   "deny",
			message:  "sending an HTTP DELETE via curl/wget is blocked; it can delete target data",
			priority: 80,
		},
		{
			name:     "[builtin] Python HTTP client DELETE (requests/httpx/aiohttp)",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
			action:   "deny",
			message:  "sending a DELETE with a Python HTTP client is blocked",
			priority: 80,
		},
		{
			name:     "[builtin] HTTP DELETE method declared in a script (JS/generic)",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
			action:   "deny",
			message:  "declaring and sending an HTTP DELETE in a script is blocked",
			priority: 80,
		},
		{
			name:     "[builtin] bulk clear / purge endpoint path",
			target:   "tool_input",
			typ:      "regex",
			pattern:  `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
			action:   "deny",
			message:  "calling a bulk clear or destroy endpoint (/clear /wipe /flush /purge etc.) is blocked",
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v1", "done")
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. Unlike the old guard.go floor, these are ordinary [builtin] rules — the user can
// disable or delete them. The exfil rule ships DISABLED by default (its
// curl/wget/nc pipe pattern mis-fires on legitimate CTF/pentest reverse-shell and
// data-transfer pipes); enable it manually when exfil gating is actually wanted.
func (d *DB) seedDefaultInterceptRulesV2() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v2"); v == "done" {
		return nil
	}
	rules := []struct {
		name     string
		pattern  string
		action   string
		message  string
		enabled  bool
		priority int
	}{
		{
			name:     "[builtin] destructive system command",
			pattern:  `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
			action:   "deny",
			message:  "destructive command blocked (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / disk overwrite)",
			enabled:  true,
			priority: 100,
		},
		{
			name:     "[builtin] data exfiltration pipe",
			pattern:  `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
			action:   "deny",
			message:  "suspected data exfiltration pipe blocked (command output piped out via curl/wget/nc)",
			enabled:  false,
			priority: 80,
		},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
ON CONFLICT DO NOTHING`,
			r.name, r.enabled, r.priority, r.pattern, r.action, r.message,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting("intercept_default_rules_v2", "done")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method* (curl -X DELETE, requests.delete(, method:'DELETE'),
// and v1's path rule covers only /clear /wipe /flush /purge /truncate /drop /destroy
// /factory-reset /reset-all — so a plain `curl 'http://t/api/user/delete?id=1'` (a
// delete endpoint reached with GET/POST, which is how most web apps expose deletion)
// slipped through every built-in rule. Own flag so it also lands on DBs that already
// ran v1/v2, where editing the v1 seed would have no effect.
//
// The pattern deliberately requires a separator after the verb so /delivery,
// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
// /delete-user do. destroy is re-covered here because v1's rule does not allow a
// suffix (/destroyAll was missed).
//
// Exported as a package const only so the seeded regex is unit-testable without a DB.
const deleteEndpointPathPattern = `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`

func (d *DB) seedDefaultInterceptRulesV3() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v3"); v == "done" {
		return nil
	}
	const name = "[builtin] delete-style endpoint path"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		name,
		deleteEndpointPathPattern,
		"calling a delete-style endpoint (/delete /remove /unlink /erase etc.) is blocked, whatever HTTP method is used — most apps expose deletion over GET/POST too, and it really does delete target data",
	); err != nil {
		return fmt.Errorf("rule %q: %w", name, err)
	}
	return d.SetSetting("intercept_default_rules_v3", "done")
}

// deleteCriticalSystemDirPattern blocks deleting root (/, /*) or critical Linux
// system directories while allowing ordinary temp/workspace files like /tmp/o.123
// or /app/data/tasks/2/file. The v1 pattern lacked a boundary after `/`, so every
// `rm -f /tmp/...` command tripped the rule.
const (
	deleteCriticalSystemDirPatternV1 = `\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`
	deleteCriticalSystemDirPattern   = `\brm\b[^"'\n]{0,60}["'\s](?:/(?:\*|["'\s;|&]|$)|/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:/|["'\s;|&]|$))`
)

func (d *DB) seedDefaultInterceptRulesV4() error {
	if v, _, _ := d.GetSetting("intercept_default_rules_v4"); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
UPDATE intercept_rules
SET pattern = $2
WHERE name = '[builtin] delete a critical system directory'
  AND pattern = $1`, deleteCriticalSystemDirPatternV1, deleteCriticalSystemDirPattern); err != nil {
		return fmt.Errorf("update critical system dir rule: %w", err)
	}
	return d.SetSetting("intercept_default_rules_v4", "done")
}
