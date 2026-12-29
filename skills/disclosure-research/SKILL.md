---
name: disclosure-research
category: methodology
description: Turn public disclosures into a provenance-graded, capped hypothesis queue using web_search, WebFetch, a JSONL corpus file, jq or python3, and record_fact - with named bias, dedupe, and stop conditions
depends_on: [research-provenance, report-deconstruction]
---

# Disclosure Research

A disclosed report is a lead about a class of mistake, not proof about your target.
This skill turns public disclosures into a small, testable queue: construct queries,
fetch the pages that answer, normalize into a corpus file you own, count it with named
bias, grade each claim, and stop when the queue is good enough to test.

The routing gate that turns one queued write-up into one owned test, and the single
variant cap, are owned by **disclosure-to-technique**.

There is no corpus CLI and no disclosure-corpus module in this deployment. The whole
pipeline is `web_search` for discovery, `WebFetch` for pages, a JSONL file in this
intent's working directory, `jq` or `python3` over that file, and `record_fact` for the
write-back. The file survives in the task's directory, but the next intent runs in a
different directory, so the full path in the fact detail is the durable pointer.

## When to Use

- Before hunting a new program or a new surface class.
- When a target resembles a public program's stack, auth model, or workflow.
- When your own ideas are exhausted and you need class-level patterns, not another
  payload list.
- When writing a report and you need to know what the public corpus already treats as a
  duplicate.
- When the HexBrain MCP server is configured, load the `hexbrain` skill first and query
  its disclosed-report library before rebuilding a corpus from web fetches. This
  skill's external-source pipeline remains the fallback when HexBrain is unavailable.

Do not use a writeup as evidence that the target is vulnerable; use it to decide what
to test next. If `web_search` is disabled for this agent, start from the index URLs in
the source table and fetch them directly; do not wait for search to appear.

## Pipeline

### 1. Scope the question

Write one record before collecting anything. A corpus query without a class or a
precondition produces noise, and a corpus without a decision produces a reading list.

| Facet | Content | Why it is collected |
| --- | --- | --- |
| class | a canonical intent class, or the class skill name when no prior fits | the queue row must carry the class the planner will price |
| mechanism | the failed control, not the class label | two reports of one class with different controls are different leads |
| stack | framework, proxy, auth model, storage, queue, deployment model | transfer only works when the stack matches |
| precondition | unauthenticated, one account, two tenants, admin, version band | the gate that decides whether a test is admissible |
| asset type | api, web app, mobile, source, contract, appliance | changes what a test even looks like |
| target program | the program under test, when one is named | its exclusions decide what the corpus may suggest |
| decision | what this research must change: a class to test, a surface to avoid, a hypothesis to kill | a corpus that changes nothing is a hobby |
| kill | what would make you abandon the research line | stops collection before it becomes browsing |

### 2. Construct queries

One query per facet, phrased the way an author would title the writeup. The search
tool matches text, so use the vocabulary of the class and the component, not yours.

| Facet | Query shape |
| --- | --- |
| by class and stack | `"<class>" "<framework or component>" writeup` |
| by program | `site:hackerone.com disclosed "<program handle>"`, `"<program>" bugcrowd disclosed` |
| by mechanism | `"<failed control>" bypass bounty`, `"<function or parameter>" authorization bypass` |
| by version and patch | `"<component>" "<version>" patch advisory`, `"<component>" changelog security fix` |
| by incident | `"<component>" incident postmortem`, `"<component>" CVE-<year>` |
| by type of source | `"<technique>" site:portswigger.net`, `"<technique>" conference paper` |

Rules:

- Quote exact phrases; unquoted class words return marketing pages.
- Search the mechanism separately from the class; the mechanism is what transfers.
- Prefer a vendor advisory, patch commit, or project changelog over any writeup about
  it. A writeup found first is a pointer to the primary, not the primary.
- Save the query strings and the date next to the corpus. A count whose queries are
  lost cannot be audited.
- Stop adding queries when two consecutive queries return only origins already in the
  corpus; the search space for this facet is exhausted for this round.

### 3. Fetch with a budget and a boundary

Fetch the pages that answer the question, not the internet. A handful of full pages
plus snippets for the rest beats a deep crawl: every fetch is a round you did not
spend testing.

- Fetch the primary first: advisory, patch, changelog, spec, the program's own
  disclosure. Then fetch the writeup that adds exploitation detail.
- Cap at one or two fetches per source report; once the pattern repeats, work from
  snippets and record that the row is snippet-derived.
- Do not fetch or test the original target. A writeup is not authorization to test
  the program's assets.
- Public pages only. Do not create accounts to unlock a report, do not circumvent
  paywalls or private programs, do not bulk-scrape authenticated platforms.
- Store the link, metadata, and a short quote, not copied report bodies. Do not
  reproduce other people's credentials, tokens, or victim data.

### 4. Corpus schema

One JSON object per line in `corpus.jsonl`, with only fields you can verify from the
page:

| Field | Required | Rule |
| --- | --- | --- |
| `url` | yes | canonical page URL, no tracking parameters |
| `title` | yes | the page's own title, trimmed |
| `publisher` | yes | registrable domain, or `null` when the page is unattributable |
| `author` | no | person or handle; `null` when absent |
| `published` | yes | ISO date, or `null` when not stated |
| `checked` | yes | ISO date you fetched it |
| `class` | yes | a canonical intent class when one fits, otherwise the class skill name; map synonyms before counting |
| `mechanism` | yes | the failed control in one phrase |
| `precondition` | yes | identity, tenant, role, feature, or version the exploit needs |
| `asset_type` | yes | api, web, mobile, source, contract, other |
| `stack` | no | component and version band when stated |
| `program` | no | disclosed program handle; `null` when not disclosed |
| `platform` | no | hackerone, bugcrowd, or other |
| `claim` | yes | one falsifiable sentence the page supports |
| `quote` | no | short supporting quote, not a copied body |
| `grade` | yes | A, B, C, or D per `research-provenance` |
| `origin_url` | yes | the primary this page derives from; the page's own URL when it is primary |
| `snippets_only` | no | `true` when the row was built from a snippet, not the page |

```json
{"url":"https://vendor.example/advisory/parser-fix","title":"Parser fix advisory","publisher":"vendor.example","author":null,"published":"2024-05-01","checked":"2026-11-24","class":"http-request-smuggling","mechanism":"front end and origin disagree on chunk-length framing","precondition":"edge proxy in front of origin","asset_type":"api","stack":"proxy 2.3.x","program":null,"platform":null,"claim":"versions before 2.3.4 accept a request the origin parses differently","quote":"requests with a negative chunk size are rejected after 2.3.4","grade":"A","origin_url":"https://vendor.example/advisory/parser-fix"}
```

Two schema rules carry most of the value:

- Missing is `null`, never a guess and never `0`. A disclosed amount is not collected
  here at all: dollar figures come only from a program's own payout table, and a
  writeup's figure is not a program-table field.
- `origin_url` is what makes independence computable. A page quoting a vendor advisory
  has the advisory as its origin; a page that is the advisory has itself.

A class with no intent prior (smuggling is one) is stored by its class skill name, and
its queue row states that the prior is default. Do not force the row into a nearby
class to make the statistics look tidy.

Validate before counting, and stop on bad lines instead of skipping them:

```bash
jq -e . corpus.jsonl >/dev/null                 # fails on the first malformed line
jq -s 'length' corpus.jsonl                      # row count
jq -s 'map(select(.snippets_only == true)) | length' corpus.jsonl
```

### 5. Normalize and dedupe

Normalize first, then dedupe, then count. Counting before either produces a number you
cannot defend.

| Field | Normalization |
| --- | --- |
| `url`, `origin_url` | lowercase host, drop fragment and tracking parameters, keep the path |
| `title` | trim, collapse whitespace, drop trailing site name |
| `class` | map synonyms onto the canonical intent classes; record the raw word in `mechanism` |
| `published`, `checked` | ISO dates only |
| `program`, `platform` | lowercase handles |
| `publisher` | registrable domain, not the page title |
| `author` | `null`, not `"unknown"`, when the page names nobody |

Dedupe in layers, because each layer answers a different question:

```bash
# 1. the same page indexed twice
jq -s 'unique_by(.url)' corpus.jsonl > corpus.dedup.jsonl

# 2. syndicated copies of one origin
jq -s 'group_by(.origin_url) | map(.[0])' corpus.dedup.jsonl > corpus.origins.jsonl

# 3. independence count: distinct origins, not rows
jq -s 'map(.origin_url) | unique | length' corpus.dedup.jsonl
```

Layer 2 is for statistics, not for deleting evidence: keep the syndicated rows in the
corpus, and count origins when you claim independence. Never merge two rows that
describe different mechanisms, different targets, or different preconditions just
because the class label matches.

### 6. Statistics with named bias

Every number you cite must be reproducible from `corpus.dedup.jsonl` with a command
recorded next to it, except the confirmation rate, which comes from the queue you
wrote back. Attach the bias to the number whenever it enters a decision.

| Metric | Computation | Question | Bias to state |
| --- | --- | --- | --- |
| class frequency | count by `class` | which classes are written about | authors publish interesting bugs, not median bugs |
| mechanism frequency | count by `mechanism` | which controls actually fail | your own vocabulary choice partitions the count |
| recency curve | count by year of `published`, nulls reported separately | is the mechanism current | old reports may describe patched versions |
| precondition frequency | count by `precondition` | what access reported bugs need | coarse from titles and summaries |
| program concentration | rows per `program` | which programs disclose repeatedly | mature programs disclose more |
| author concentration | rows per `author` | whose detail is reproducible | prolific authors dominate the sample |
| origin concentration | rows per `origin_url` | how independent the corpus really is | copied claims inflate every other metric |
| grade mix | count by `grade` | how much of this is primary | grade is a judgment, not a measurement |
| asset-type skew | count by `asset_type` | where reports cluster | web assets dominate public corpora |
| confirmation rate | from the queue: confirmed / (confirmed + dead + open) | whether this research line works | small samples; your own gates shape it |

Interpretation rules:

- **Frequency is not prevalence.** A class common in writeups may be common because it
  is easy to explain.
- **Corpus size is not coverage.** A thousand IDOR writeups do not prove the target has
  IDOR; they prove IDOR is explainable.
- **Origin concentration is not diversity.** Five blogs quoting one advisory are one
  source with four copies.
- **Recency applies to implementations, not primitives.** Authorization design ages
  slowly; parser quirks die with patches. Date the mechanism, not the class label.
- **Disclosed is not submitted, and submitted is not paid.** The corpus shows what
  survived publication filters. State that filter when you cite a rate.
- **No payout statistics.** Do not compute a bounty median or compare dollar amounts
  from writeups; those figures are neither program-table fields nor a measurable
  population here.

Turn each metric into a decision before you count it:

- **Saturation**: if one class dominates and recent reports are fresh, the class still
  pays but broad hunting competes with everyone; prefer an underexplored mechanism.
- **Recency cliff**: reports older than the target's last major redesign do not
  predict; find the redesign boundary and cut the corpus there.
- **Precondition inventory**: recurring preconditions are the capabilities to acquire
  early (a test account, a paid tier, a second tenant).
- **Origin concentration**: if most rows trace to one primary, the corpus is one lead,
  not a landscape; go find a second origin before concluding anything.

### 7. Hypothesis queue lifecycle

The output is a capped queue of test plans, not a bookmark pile. The queue lives in
this intent's context and in the fact you write back; there is no queue table. This is
the research-side budget; the variant and hypothesis caps are set once by
disclosure-to-technique, so do not add a second cap here.

| Field | Content |
| --- | --- |
| id | stable label for this round, e.g. `h1` |
| class | canonical intent class |
| precondition | identity, tenant, role, feature, or version the test needs, and whether it is held |
| surface | the specific target asset or endpoint the test will run on |
| test_plan | the exact request sequence, executable in one intent |
| source | the corpus URL and grade that suggested it |
| status | one of the states below |
| evidence | the fact id or finding id that supports the status; a URL is not evidence |
| kill_reason | required when status is dead or parked |

| Status | Meaning | Entry condition | Exit condition |
| --- | --- | --- | --- |
| `new` | proposed, not yet run | a corpus row survived grading | a probe runs, or it is killed |
| `testing` | a probe round is in flight | a precondition is held and a plan exists | evidence arrives, or the plan fails |
| `confirmed` | target evidence exists | a request and response, or a command and its output, show the behavior | stays confirmed; report with `report_finding` |
| `dead` | the lead failed | control showed normal behavior, the version is patched, the surface is absent, or the precondition cannot be acquired | a new target fact or precondition reopens it |
| `parked` | blocked on a capability | the precondition is named and not held | the capability is acquired, then back to `new` |
| `superseded` | another item covers the same control | the duplicate check in `duplicate-convergence` found the sibling | stays closed; cite the survivor |

Rules:

1. Cap the queue at **8 open items** (`new`, `testing`, `parked`). When it is full,
   test or kill one before adding another. A larger queue is a reading list wearing a
   plan's clothes.
2. Cap each source report at **3 variants** here; `disclosure-to-variant` owns the
   deeper variant battery and its own cap.
3. Only target evidence moves an item to `confirmed`. The public report's claim is
   never evidence, and a version match is a hypothesis, not proof.
4. `dead` requires the reason. A dead item reopens only on a new precondition or a new
   target fact, never by re-reading the writeup.
5. An item without a source URL and grade is an idea, not research. An item without an
   evidence pointer in a terminal state is unfinished bookkeeping.

The durable write-back is one `record_fact` for the research intent:

- summary: the decision and the count ("<n> of <N> normalized reports for this stack
  are <class>; <m> have a distinct origin");
- detail: corpus path, dedupe command, query strings, date checked, and the ranked
  queue rows with status, source, grade, and evidence pointer;
- evidence: the one command line and its output line that prove the count;
- confidence: `observed` only when the count came from the file; `inferred` when it
  came from snippets or a single page.

A confirmed item becomes `report_finding`, and its finding id replaces the queue row's
evidence pointer. The worker records facts and findings; the planner converts surviving
queue rows into intents with the fact as parent. Do not claim to have created an intent
you cannot create.

### 8. Stop conditions

Stop mining when any of these is true:

- the queue has enough hypotheses for the current surface;
- every new item repeats the same precondition and root cause;
- the corpus has no report matching your stack or auth model;
- a source adds only claims traced to one already-graded origin;
- two collection passes added no new mechanism;
- the fetch budget is spent, or every open query returns known origins.

Then hand it off: `report-deconstruction` for the schema of each shortlisted report,
`disclosure-to-variant` for transferring a primitive, `program-intelligence` for the
program, `research-provenance` for any claim that will reach a report. Do not keep
collecting to avoid the test.

## Source Index

Grade the page for the fact you take from it, not for its brand. Access is public
pages only.

| Source | Best for | Grade |
| --- | --- | --- |
| [HackerOne Hacktivity](https://hackerone.com/hacktivity) | disclosed report bodies, severity, triager reasoning | B for what the program accepted; C for the researcher's narrative |
| [Bugcrowd CrowdStream](https://bugcrowd.com/crowdstream) | accepted and disclosed submissions | B |
| [PentesterLand writeups](https://pentester.land/writeups) and [JSON](https://pentester.land/writeups.json) | title, author, program, tags, date | C |
| [reddelexc/hackerone-reports](https://github.com/reddelexc/hackerone-reports) | ranked disclosed-report index | C |
| [PortSwigger Research](https://portswigger.net/research) | primary technique research | A when it is the original research |
| [Sam Curry](https://samcurry.net/) | long-form chains and impact narrative | B |
| [ProjectDiscovery Blog](https://projectdiscovery.io/blog) | recon and automation research | B |
| [Assetnote Research](https://www.assetnote.io/resources/research) | enterprise apps, pre-auth chains | B |
| [YesWeHack community](https://www.yeswehack.com/community) | hunter blueprints, program lessons | B or C |
| [Intigriti Bug Bytes](https://www.intigriti.com/researchers/blog) | weekly curated techniques | C |
| [Web Hack List](https://webhacklist.com/) | lineage of technique families, links to originals | C as an index, A when it links the primary |

## Web Hack List: Lineage Map

Web Hack List preserves links, not papers. Use it for the lineage behind a technique
family, not as a test checklist.

| Family | Obsidra skill | Landmark record |
| --- | --- | --- |
| Request framing and desync | `http-request-smuggling`, `http2-desync` | [HTTP Desync Attacks](https://portswigger.net/blog/http-desync-attacks-request-smuggling-reborn) |
| Cache behaviour | `cache-poisoning`, `web-cache-deception` | [Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning) |
| Client-side isolation | `xs-leaks-client-side`, `browser-isolation-side-channels`, `cors-misconfiguration` | [XS-Leaks](https://xsleaks.dev/) |
| Script policy | `csp-bypass`, `xss` | [CSP Is Dead, Long Live CSP](https://research.google/pubs/csp-is-dead-long-live-csp-on-the-insecurity-of-whitelists-and-the-future-of-content-security-policy/) |
| Browser state | `postmessage-security`, `dom-clobbering`, `clickjacking` | [Hijacking service workers via DOM Clobbering](https://portswigger.net/research/hijacking-service-workers-via-dom-clobbering) |
| Injection and parsing | `sql-injection`, `nosql-injection`, `ssti`, `xxe`, `prototype-pollution` | [Server-Side Template Injection](https://portswigger.net/research/server-side-template-injection) |
| Auth and session | `authentication-jwt`, `oauth-oidc-attacks`, `saml`, `session-security` | [OAuth 2.0 Security Best Current Practice](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics) |
| Access control | `idor`, `bola-systematic-enumeration`, `broken-function-level-authorization`, `mass-assignment` | [Finding and Exploiting IDORs](https://portswigger.net/web-security/access-control/idor) |
| Cloud and CI | `ci-oidc-trust`, `cloud-identity-chain`, `cicd-security`, `supply-chain` | [Stealing arbitrary GitHub Actions secrets](https://blog.teddykatz.com/2021/03/17/github-actions-write-access.html) |
| AI systems | `llm-ai-security`, `prompt-injection-defense-bypass`, `mcp-plugin-injection` | [Prompt Injection](https://simonwillison.net/series/prompt-injection/) |

Reading a record:

- **Top 10** entries are the voted techniques for that year; **other nominations** are
  the long tail, where an unusual variant often appears first.
- The title is the researcher's framing, not a test name. Translate it into a fact you
  can observe on the target before loading the skill, and check the affected versions
  before treating it as live behavior.
- Lineage closure: a family is understood when you can state the original mechanism,
  the main defensive response, and the current bypass family of that response. Test
  only after you can state all three.

## Failures This Skill Is Built to Catch

| Failure | Symptom | Fix in this pipeline |
| --- | --- | --- |
| source laundering | a blog cited as if it were the advisory | trace `origin_url` to the primary; grade the claim, not the page |
| snippet arithmetic | a count computed over search snippets | mark `snippets_only` and downgrade the fact to `inferred` |
| class-label dedupe | two different controls merged because both are "IDOR" | dedupe on `mechanism` and target, not `class` |
| queue inflation | more open items than the cap, none tested | enforce the 8-item cap and kill with a reason |
| vague test plan | "test for SSRF on the API" | each item names request sequence, parameter, and control |
| stale version claim | the report's affected range taken as the target's | fingerprint the target; a report range is a hypothesis |
| corpus as evidence | a writeup quoted in a report as proof | only target evidence reaches `confirmed` or `report_finding` |

## Exit Criteria

- `corpus.jsonl`, `corpus.dedup.jsonl`, and their commands exist, and every count cited
  is reproducible from them.
- Every queued item has class, precondition, surface, test plan, source with grade,
  status, and an evidence pointer.
- The queue is at or under 8 open items, and every `confirmed` item has target
  evidence recorded as a fact or finding.
- Every dead or parked item has a reason, not silence.
- One `record_fact` carries the conclusion, the corpus path, the queries, and the
  queue, with `observed` reserved for counts that came from the file.

## Related Skills

- `research-provenance` grades each source before it changes a queue row.
- `report-deconstruction` extracts the testable tuple from a shortlisted report.
- `disclosure-to-variant` transfers the primitive with a variant cap.
- `program-intelligence` decides whether the program pays for the class at all.
- `duplicate-convergence` settles whether a queued item is already covered.
