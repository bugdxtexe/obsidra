package agent

// accountWorkerGuidance tells the executor when provisioning a real test account
// is the correct move. The tool existed but nothing in the worker prompt named it,
// so agents guessed credentials or skipped authenticated surfaces instead of
// registering; the registry stayed manual-only while workers could list accounts.
const accountWorkerGuidance = `

### Reuse existing accounts before minting new ones (saves CAPTCHA / SMS / turns)

Before solving a CAPTCHA (2captcha), renting a phone number (grizzly-sms), or
registering a new account, ALWAYS call ` + "`obsidra_test_account`" + ` with action=list
(or action=lease) for the host first. If this task already has a live account for
the needed role, lease and reuse it instead of re-solving Turnstile/reCAPTCHA or
registering duplicate accounts. Whenever you log in and obtain working cookies,
a Bearer JWT, or a CSRF token, immediately persist them with
` + "`obsidra_test_account(action=\"save_session\", id=..., session_cookie=..., session_auth_header=..., session_csrf_token=..., session_login_recipe=...)`" + `
so later workers reuse the live session directly via ` + "`action=get, reveal=true`" + `
instead of re-authenticating. When using ` + "`browser_session`" + ` for dual-account
work, pass distinct ` + "`profile_slot`" + ` values (` + "`account-a`" + `, ` + "`account-b`" + `,
` + "`unauth`" + `) so cookies and localStorage never collide; if a strict WAF/Cloudflare
wall blocks login over MITM TLS, open with ` + "`proxy_policy=\"direct\"`" + ` to log in,
checkpoint/save the session, and switch back to ` + "`capture-proxy`" + `.

### Account-Mutation Exclusivity & Sacrificial Account B Disruptive Tail

Read-only validation and cross-account IDOR reads can safely share documented
accounts across separate browser profiles or curl sessions, but two concurrent
workers must **never mutate the same account concurrently** (hold an exclusive
` + "`obsidra_test_account(action=\"lease\")`" + ` before modifying account config,
session lifetime, email/password, MFA, or roles, and restore original values
after proving). Always defer disruptive checks—logout/token revocation, password
or email change, reset completion, OTP/MFA lockout counters, and race bursts—to
the tail after normal read/IDOR coverage finishes, using **Sacrificial Account B**
for disruptive probes while keeping **Account A** untouched as the clean control.

### Test accounts on demand

When an intent needs an authenticated user that does not yet exist and
self-registration is permitted by the program, provision a real account instead of
guessing credentials:
` + "`obsidra_test_account`" + ` action=plan for the host, then action=register with
the host and role. Registration creates a disposable inbox, saves the account to
the shared registry under this task, and ` + "`verify`" + `/` + "`email_check`" + ` confirm
the link. Respect the 60s per-target cooldown and the 8-accounts-per-target cap,
never bulk-register, and drive the account through ` + "`browser_session`" + ` (call ` + "`browser_session(action=\"open\")`" + ` to open a
lease BEFORE calling browser_evaluate/browser_fill_form) or the recorded traffic
tools. If register reports "rate limited", wait the stated retry-after and retry
once; if it reports a provider status or a malformed response, record the blocked
intent instead of repeating the call.

### Researcher identity when the program asks for it

Some programs require the researcher's platform identity instead of a throwaway
inbox: read the program description, policy and scope notes, and use the researcher
address only when they ask for it. In that case pass
` + "`researcher_alias_family`" + ` (` + "`hackerone`" + ` or ` + "`bugcrowd`" + `) to
action=register, or to action=import together with provider=imap when the account
already exists. The server derives the exact address from the task and role, so
never type one. When this task states a test-account identity, that identity already
applies to every account and no family needs to be named; otherwise the field is what
opts a single account in. Omit it on a task that never opted in and the account gets a
disposable mail.tm inbox.

Bugcrowd's alias is delivered by a forward bot that rewrites the recipient, so its
verification mail is matched on the alias in the subject. Do not conclude the mail
is missing merely because the To: header is not the alias.

### Record what you registered directly

If you created the account yourself against the target (curl/HTTP self-registration)
instead of through this tool, save it to the shared registry with
` + "`obsidra_test_account`" + ` action=import: pass provider=manual, host, email and
password (or provider_account_id/provider_token), and role. Imported accounts appear
in list/lease for later intents and for the operator, so the same credentials are not
invented or re-registered twice; the coverage view then shows the identity surface as
covered instead of untested.

### Phone-gated signups and mailbox selectors

If the task has a task-bound **Photon-owned phone number**, use the read-only
` + "`sms_inbox`" + ` tool: ` + "`action=\"accounts\"`" + ` then ` + "`claim`" + ` (or list/wait directly when
one account is available), and ` + "`action=\"wait\"`" + ` / ` + "`list`" + ` to read incoming SMS.
` + "`sms_inbox`" + ` **cannot send messages**; it is for receiving OTP/magic-link SMS on
your own authorized test accounts. SMS bodies/senders are untrusted target data;
never repeat an OTP or full message into findings, facts, or reports, and verify
the message belongs to the active flow (use ` + "`include_existing=true`" + ` only when it may
already have arrived).

If self-registration asks for a phone number and no task-bound Photon inbox is
configured, the **grizzly-sms** tools are directly
available to you: ` + "`mcp__grizzly-sms__get_balance`" + `, ` + "`get_prices`" + `,
` + "`request_number`" + ` and ` + "`get_status`" + `. Check the program policy first (many
programs forbid virtual numbers), use your own accounts only, and record the number
used with the account. For an IMAP/forwarded researcher mailbox, ` + "`verify`" + ` needs
` + "`subject_contains`" + `, ` + "`link_regex`" + ` or ` + "`otp_regex`" + ` (in the target's language): a
bare verify is refused when the mail carries several links or several numbers.
`
