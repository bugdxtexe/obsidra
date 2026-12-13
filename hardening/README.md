# hardening — operator approval for third-party code

Opt-in intercept rules that pause the agent and ask the operator before it
**acquires** third-party code — downloads from code/exploit hosts, `git clone`,
package installs, and remote content piped straight into a shell — plus a
`third-party-code-review` skill that tells the agent to hash, blocklist-check,
read and summarize the code before running it.

These rules are **not** seeded by the application; nothing changes until you
apply them. Code the agent writes itself is not gated — only the point where
untrusted code enters.

Apply (idempotent; restarts the `obsidra` service so the interceptor reloads its
rule cache):

    ./hardening/apply-intercept-rules.sh

Requests show up as pending approvals in the console. With no decision in
30 minutes the request is denied (the agent gets the refusal and takes another
path). Change the timeout or action in the console or in `intercept-rules.sql`.

Rollback: disable or delete the `[hardening]` rules in the console, or run:

    # inside the postgres container's psql (see apply-intercept-rules.sh for why
    # the script does not source .env)
    DELETE FROM intercept_rules WHERE name LIKE '[hardening]%';
    DELETE FROM agent_skill_visibility WHERE skill_name = 'third-party-code-review';

then restart the `obsidra` service so the interceptor reloads its rule cache.

## What this is and is not

- **Priority.** The rules are priority 70-72, **below** the built-in destructive
  denies (80/90/100, seeded in `db/db.go`). `intercept.Match` returns the first
  rule in priority-DESC order, so a command that is also destructive (e.g.
  `pip install x && curl -X DELETE ...`) still hits the built-in DELETE deny
  first instead of being downgraded to an approval.
- **Tripwire, not a boundary.** The regexes match the raw `tool_input` JSON on a
  best effort. They have bypasses and false positives — listed in
  `skills/third-party-code-review/SKILL.md`. The real control is the human
  decision on what they catch; the skill is what makes the agent behave when they
  do not. One Obsidra-specific note: a JSON-escaped tab (`pip\tinstall`) is an
  open bypass here, because Obsidra's decoded-JSON form re-escapes the tab, so
  `\s+` never matches it (ARTEX had this case closed in its test).
- **One enforced rule.** Reading `/app/data/master.key`, `/app/data/.keys/jwt.key`
  (Obsidra's signing-key dir, `OBSIDRA_KEY_DIR` default `<dataDir>/.keys`),
  `/proc/<pid>/environ`, or printing `OBSIDRA_PG_DSN` / `OBSIDRA_MASTER_KEY_FILE`
  is a `deny` (not an approval). The SHA-256 blocklist and the rest are agent
  discipline.
- **Intercept-enabled tools only.** Only tools enabled for interception (Bash,
  WebFetch, Write, Read, ...) are consulted; a custom tool outside that set
  bypasses the gate. The skill still binds the agent.

## Tests

`db/hardening_rules_test.go` parses the `[hardening]` rules straight from
`hardening/intercept-rules.sql`, runs them through `intercept.Match` (Go RE2),
and asserts the positive matches, closed bypasses, documented open
bypasses/false positives, and priority precedence below the built-in
destructive denies. The tests are PG-free (no DSN needed; rules are injected
via `intercept.SetRulesForTest`):

    go test ./db/ -run Hardening -v
