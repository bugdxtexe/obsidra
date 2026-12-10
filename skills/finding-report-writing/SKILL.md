---
name: finding-report-writing
category: methodology
description: Per-finding report contract - YesWeHack default shape (Description / Vulnerability discovery / Proof of Concept / Exploitation / Impact), impact-first titles, proven-claim language, alternate platform shapes (H1/Bugcrowd/Intigriti/Immunefi), CVSS 3.1 Base-only, severity, downgrade counters, pre-submit checklist
depends_on: [triage-validity, evidence-templates]
---

# Finding Report Writing

One finding, one report, one claim per sentence. A triager reads sentence one and
decides whether to keep reading. Write for that person.

Adapted for Obsidra from the public `report-writing` skill by @shuvonsec
(https://skillvault.md/shuvonsec/claude-bug-bounty/report-writing). The structure
follows the same evidence-first discipline as this library; it is not a template
for padding a weak finding.

## When to Use

- A candidate has a `confirmed` review and is being promoted to a finding
- The reporter agent is writing/updating the finding's detailed report
  (default shape below)
- Before pasting the report into YesWeHack (default), HackerOne, Bugcrowd,
  Intigriti, or Immunefi

Do not use it to make an unproven candidate sound stronger. If the evidence does
not support a sentence, delete the sentence.

## The One Rule

> Never write "could potentially", "may allow", "might allow", "could be used to",
> "potentially", or any other hedge. Either the behaviour was observed or it was
> not.

| Banned | Write instead |
| --- | --- |
| "could potentially allow an attacker to read records" | "An attacker can read any record by changing the `record_id` parameter" |
| "may lead to account takeover" | "The reset token is returned in the response body, so any unauthenticated caller can set a new password" |
| "if an attacker obtains credentials, compromise is possible" | Delete it, or show the request that obtained them |

The HackerOne submission API (`create_vulnerability_report`) rejects hedged
`title`/`impact` text, and `report_format.check` marks a report with hedge
phrases incomplete, so the finding cannot pass the close gate. The full checklist
lives in `triage-validity`; this skill is the prose contract.

## Title Formula

YesWeHack form title (default): `<vuln class> in <location> via <param/header>`,
under 100 characters, no marketing words, no CVE/CWE id.

Good: `Reflected XSS in /search via q parameter`, `IDOR in /api/v2/records/{id} via id parameter`

Bad: `Critical vulnerability found in user search`, `IDOR vulnerability found`

Alternate (HackerOne-style, impact-first):
`[Bug class] in [exact endpoint or feature] allows [actor] to [proven impact] [scope]`
— e.g. `IDOR in /api/v2/records/{id} allows any authenticated user to read another tenant's record`.
Keep under ~120 characters; still no CVE/CWE id.

## Report Body (YesWeHack default)

Use exactly these headings, in this order. Platform fields (title, asset,
severity, CWE) live in the submission form, not the body — see Platform Shapes.

1. `## Description` - 1-3 sentences: what the bug is and where, factual and
   specific. No CWE id, no multi-paragraph tutorial on the bug class.
2. `## Vulnerability discovery` - brief lab-notes narrative: what was tried,
   what was noticed, what made you dig in. Dead ends are credible signal;
   keep them. A paragraph is usually enough.
3. `## Proof of Concept` - the minimal raw request/response pairs that
   reproduce it. Only the strictly necessary requests, pasted exactly as
   captured. No wrapper script unless a multi-step chain genuinely needs
   one — a raw request a triager can replay beats code they must trust.
4. `## Exploitation` - preconditions first (anonymous or authenticated,
   which role, victim interaction, browser/environment), then numbered
   atomic steps with expected versus actual at the manifesting step.
5. `## Impact` - only what was demonstrated, bottom-up from the PoC.
   Open with the severity word + CVSS 3.1 **Base** vector (Base metrics
   only — no Temporal/Environmental) for copy-paste into the form.
6. `## Remediation` (optional) - only when the fix is concrete and
   stack-specific. Otherwise omit the section entirely.
7. `## References` (optional, usually omit) - only genuinely useful
   external pointers, one line each. Never restate CWE/CVE ids the
   platform renders itself.

No Introduction/Background, Executive summary, or Conclusion sections —
Description covers it, and the report ends at Impact/Remediation.
One finding is one endpoint plus one parameter; two routes are two reports.

### Exploitation Contract

- Name the accounts and their roles: `attacker@test.example` (standard user),
  `victim@test.example` (second tenant). Never "user A" with no identity.
- Each step is one observable action a triager performs verbatim — exact
  request line, host, and the headers that matter, pasted as captured.
- State expected versus actual at the manifesting step:
  `Expected: 403` / `Actual: 200 with victim record`.
- A triager with no prior context must reproduce it from a fresh session. If a
  step needs a precondition (seed data, a second browser, a feature flag), say so
  and say how it was obtained.

### Impact Contract

- Quantify only what the PoC demonstrates: number of records returned, fields
  exposed, actions performed, tenants crossed.
- Never extrapolate to "all users" or a total record count unless the enumeration
  was actually run and stopped at a self-imposed limit.
- Separate confirmed reach from plausible reach. "Read one other tenant's record"
  is confirmed; "read every tenant's records" needs the loop and the count.
- Business framing is one sentence, not a paragraph of speculation.
- No "could", "may", "potentially" — see The One Rule.

## CVSS 3.1 Quick Picks

Score with **Base metrics only**: give the full Base vector and justify each
metric by what was actually verified. Leave Temporal and Environmental
metrics untouched — Environmental reflects the target's own deployment
context, which is the program's call; setting it yourself inflates the
score and reads as an overclaim. Vector order: `AV/AC/PR/UI/S/C/I/A`.

| Condition | Metric |
| --- | --- |
| Reachable over the internet | `AV:N` |
| Repeatable request, no race or timing | `AC:L` |
| No account needed | `PR:N` |
| Free account needed | `PR:L` |
| Admin account needed | `PR:H` |
| Victim takes no action | `UI:N` |
| Stays inside the application | `S:U` |
| Crosses into browser, OS, or another trust zone | `S:C` |
| Full record or secret disclosure | `C:H` |
| Limited fields disclosed | `C:L` |
| Any record writable | `I:H` |
| Service down for others | `A:H` |

Typical class scores, as a sanity check only - always score the demonstrated
case, not the class average:

| Pattern | Typical | Severity |
| --- | --- | --- |
| Read another tenant's non-sensitive record | 6.5 | Medium |
| Read or write another tenant's sensitive record | 7.5 | High |
| Authentication bypass to admin | 9.8 | Critical |
| Stored XSS seen by an admin | 5.4-8.8 | Medium-High |
| Injection with data extraction | 8.6 | High |
| SSRF to cloud metadata with credentials returned | 9.1 | Critical |
| Race that duplicates value | 7.5 | High |

If the program uses CVSS 4.0, include the full `CVSS:4.0/AV:...` string from the
FIRST calculator. Do not hand-assemble it. Obsidra's report tool takes the 3.1
XML breakdown; put the 4.0 string in the severity section when the program asks
for it.

## Severity Decision Guide

- **Critical** - full account takeover without interaction, remote code
  execution, injection that reads or writes the whole data store, auth bypass to
  admin, SSRF to metadata with credentials returned.
- **High** - mass sensitive-data exposure, user-to-admin escalation, SSRF that
  returns internal data, stored XSS for all users of a sensitive feature,
  unlimited value creation.
- **Medium** - one tenant's non-critical record, XSS that needs victim action on
  a low-sensitivity page, CSRF on an important but reversible action, OTP rate
  limit bypass with demonstrated effort.
- **Low** - non-sensitive information disclosure, clickjacking with a working
  PoC on a sensitive action, permissive CORS on non-sensitive data.

Self-check, each yes raises severity: other users' sensitive data exposed
(+1); takeover or escalation (+2); zero victim interaction (+1); every user
affected (+1); externally reachable (+baseline High).

## Downgrade Counters

| Program says | Answer with |
| --- | --- |
| "Requires authentication" | "A free account is enough; no role or permission beyond signup" |
| "Limited impact" | "The response returned N records with these fields; here is the enumeration cap I used" |
| "Already known" | "I searched disclosed reports and the changelog; here is the report id if you have one" |
| "By design" | "Point me at the documentation that states this behaviour is intended" |
| "Low CVSS" | "CVSS does not capture that the loop extracts N records per minute; the PoC shows it" |
| "Not exploitable" | "Here is the exact response returning another tenant's record to the attacker session" |

## Pre-Submit Checklist

- [ ] Title follows the YesWeHack formula (<100 chars), names location + via-param
- [ ] Description is 1-3 factual sentences with no CWE id or tutorial filler
- [ ] Discovery narrative keeps the dead ends that led to the bug
- [ ] One endpoint, one method, one parameter
- [ ] PoC is the minimal raw request/response set, pasted exactly as captured
- [ ] Exploitation steps are atomic, with preconditions and expected-vs-actual
- [ ] Impact is bounded by what the PoC actually returned; no could/may/potentially
- [ ] Severity + CVSS 3.1 Base vector present (Base only, metrics justified by verification)
- [ ] No hedge phrase anywhere: run the checklist from `triage-validity`
- [ ] Remediation/References present only when genuinely warranted (else omitted)
- [ ] Evidence paths and digests are recorded, and the files still exist
- [ ] Report is reproducible from a fresh session by someone with no context

## Platform Shapes

The YesWeHack body above is the default. Platform fields (title, asset,
severity, CWE, CVSS) are filled via the submission form, not the body:

- **YesWeHack** (default) - Title `<class> in <location> via <param>`; body =
  Description, Vulnerability discovery, Proof of Concept, Exploitation, Impact
  (+ optional Remediation/References). Severity/CVSS 3.1 Base in the form.
- **HackerOne** - Summary, Vulnerability Details (type, CVSS, endpoint), Steps to
  Reproduce, Impact, Recommended Fix, Supporting Materials. Map: Description →
  Summary; Exploitation → Steps to Reproduce; Impact stays.
- **Bugcrowd** - VRT category and priority, Description, Steps, Proof of Concept,
  Expected vs Actual, Severity Justification, Remediation.
- **Intigriti** - `[Class]: [impact] in [endpoint]`, Description, Steps, Impact,
  CVSS 3.1, Remediation, Attachments. Video PoC is valued for multi-step bugs.
- **Immunefi** - root cause with the vulnerable function and code, Foundry or
  other runnable PoC, quantified economic impact and attack cost, fix diff.

## Persistence

Every finding leaves a report on disk. The reporter agent saves the detailed
report via `update_finding_report` (with the `evidence_version` it read, so a
stale report can never silently overwrite newer evidence); the stored report
is the Markdown body above. Keep evidence paths and digests recorded with the
finding, and append the pre-submit checklist and any downgrade counters to
the same finding folder rather than leaving them in terminal scrollback.
