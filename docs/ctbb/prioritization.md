# CTBB Prioritization & Target-Selection Playbook

**Source:** distilled from `/tmp/ctbb/notes/R1.md`–`R8.md` (CTBB episodes 1–203 + Prompt2Pwn live special; `R2_work/` and `R6.raw.md` skipped; `R5_closing.md` and `R7_message.md` used as cross-checks). Only selection/prioritization evidence is included; harness mechanics, tooling, and bug-pattern catalogues are excluded.

**Citation key:** `Ep N — guest/speaker` = episode and attribution; `R<n> §<section>` = note section; `P2P` = Prompt2Pwn live special. Quoted phrases follow the notes (ASR artifacts and note-taker paraphrase retained).

## The three gates

Selection is three gates in order. Fail any one and the candidate drops:

1. **Payable?** A payout row you can actually reach exists, and the program has a record of paying for that harm.
2. **Greenfield or moat?** The surface is new, hard to reach, weak-threat-model, or otherwise contested by fewer (or less capable) rivals than the obvious main app.
3. **Provable before the dupe window closes?** You hold (or can cheaply acquire) an evidence path to the paid impact, plus a stop rule.

Every rule below is a screening action that operationalizes one of those gates.

---

## 1. Rules

### A. Program selection (1–8)

1. **Rank by the row you can actually prove, not the headline.** Pull the payout table first and name the highest severity you could demonstrate today; keep programs where that row is reachable and where a medium row still pays, since steady medium wins fund the search for the critical. *(Ep 21 — Corben Leo/Justin; Ep 186 — Justin: "mediums pay the mortgage, crits go into savings"; Ep 65 — Sam Curry)*

2. **Sample widely, then concentrate where money and activity coincide.** In a scrape of ~560 HackerOne programs, the top 10% took ~50% of 90-day bounties, the top 25% ~90%, and the bottom 75% (under $10k) ~10–12%; use activity feeds, resolved-report counts, and bounty spikes versus baseline to choose the few programs worth depth. *(Ep 54 — Joel; Ep 49 — Nagli; Ep 56/63 — Justin)*

3. **Price triage speed and responsiveness into expected value.** Filter for payout-speed and response behavior: a responsive, fast-paying team beats a dark-void high payer for pipeline, feedback, and threat-model learning. Use fast-pay, lower-bounty programs deliberately as a harness-validation stage before chasing big tables. *(Ep 48 — Sam Erb; Ep 183/190 — Justin; Ep 180 — Steve Hernandez)*

4. **Screen out programs that mistreat valid findings.** Prefer stable teams with consistent payouts, two-way feedback, and a track record; deprioritize programs that repeatedly downgrade classes, argue "internal AI" already caught it, shift to criticals-only payout windows, or leave no remediation path (shadow-IT/exfil bugs may be unpaid). Anchor only after the program's behavior confirms it deserves the time. *(Ep 93 — Dr. Bouman; Ep 167 — Valeriy; Ep 194 — Salesforce criticals-only window; Ep 186 — Coinbase internal-AI rationale; Ep 144/150 — no-fix shadow-IT exfil; Ep 157 — Hypr)*

5. **Use VDPs deliberately, not by default.** Treat VDPs as training/calibration or relationship plays, not a destination for skilled hours — "if they can't pay at your worst, they don't deserve you at your best" — while remembering a solid VDP find can open a private bounty invite. *(Ep 20 — Justin/Joel; Ep 71 — Keith Hoodlet; Ep 121 — John Deere VDP→BBP invite)*

6. **Pick first-mover lanes: new programs, new scope, acquisitions, tier-3/older products.** Put scope-added feeds and release/version trackers on your portfolio, and deliberately inspect older acquisitions and lower-tier products that big hunters ignore. When an acquisition is in flight, collect evidence at discovery because the asset can vanish before reporting. *(Ep 98 — Sharon Brizinov; Ep 159 — Google Cloud VRP: "hot tip: look into older acquisitions"; Ep 167 — Valeriy)*

7. **Prefer programs where one payload repeats across many instances or apps.** A family of apps sharing auth, APIs, or developers lets findings cross-pollinate; a reusable SaaS misconfiguration across many customers ("one payload works on many orgs") beats a single-instance provider/CDN bug where one vendor fix ends the payout. *(Ep 190 — Justin/Joseph; Ep 108 — Aaron Costello; Ep 66)*

8. **Treat hard access as a moat.** Programs whose scope requires paying for the product, in-country eligibility/KYC, or a long non-technical setup filter out most competitors and most agents; the "extra mile" of access is an edge, so skip it only when the program cannot pay enough to justify the gate. *(Ep 63 — JHaddix/Justin; Ep 91 — Brandyn; Ep 103 — Douglas Day)*

### B. Asset / surface selection (9–17)

9. **Run the 30-minute structural screen before touching endpoints.** Count user types and roles, look for custom permission structures, walk the invite flow, map subscription tiers, and enumerate every authentication method; role-matrix complexity and invite/onboarding flows are where criticals and highs cluster. *(Ep 35 — Douglas Day; Ep 41 — Justin; Ep 44 — Justin/Joel)*

10. **Attack the highest-functionality app and its choke points, not the fringe.** Map the architecture, then choose the app with the most functionality and the single points of failure whose compromise cascades (registrars, ISP routers, transit, vehicle APIs, locks, airlines); difficulty is uncorrelated with company size, so "small" is not automatically easier. *(Ep 65 — Sam Curry)*

11. **Choose scope that other hunters and agents underestimate or avoid.** Aim for tier-0 business value with tier-1/2 hacker interest, and lean into intimidation/friction: obscure assets, enterprise software, hardware, desktop apps, source code, older tech. An obscure asset given a deep dive is the classic path to a critical — "if I'm hitting this wall, every other researcher hit it too, so pushing through narrows the competition." *(Ep 103 — Douglas Day; Ep 30 — Shubs; Ep 98 — Sharon Brizinov; Ep 92 — Joel; Ep 31 — Alex Chapman)*

12. **Point manual depth at the hackbot-avoidance map.** Agents and volume hunters avoid login/logout (bot protections), payments, account creation, SSO/OAuth/Drive connectors, and bot-protected flows; they also fail at races, blind/delayed bugs, program-specific SSRF impact chains, and business logic. Those are the surfaces where manual selection still earns a premium. *(Ep 202 — Vitor: 8–9 manual bugs in a week aiming there; Ep 195 — Frans; Ep 144 — Vitor)*

13. **Go to the newest surface first.** Monitor new scope, changelogs/release notes, JS diffs, feature flags, new AI/agent features, and support/chat widgets (the most common place AI features ship, often unannounced), and ask program managers for alpha/beta access. New surface is least tested and often least hardened. *(Ep 152 — Sasi; Ep 117 — Rez0; Ep 98 — Sharon Brizinov; Ep 145 — Brandyn)*

14. **Make application-layer recon the main event.** Download and beautify JS (including lazy webpack chunks and source maps), read initial-load config/roles/feature flags, enumerate client routes and parsed query params, diff old JS from Wayback, and read docs/release notes/forums/GitHub issues for "cannot"/limits. For modern SPAs this pays more than subdomain enumeration; also use the product like a user ("if you want to hack on Netflix, watch Netflix movies"), exhaust dropdowns/branches, and diff features across roles/tiers. *(Ep 114 — SPA playbook; Ep 37 — 0xLupin; Ep 41 — Justin; Ep 93 — Dr. Bouman; Ep 145 — Brandyn)*

15. **Prefer surfaces where the bug repeats across independent instances.** Look for the same misconfiguration across many tenants/customers, or a class that applies to every instance of a platform, rather than a one-off bug where one vendor fix kills the opportunity. SaaS/enterprise platforms (Salesforce, ServiceNow, Power Pages, AEM) are strong because their access-control mechanics repeat across customers, and legacy/deprecated APIs are often still live ("half the stuff is deprecated but not even disabled"). *(Ep 108 — Aaron Costello; Ep 176 — Jim Green; Ep 66)*

16. **Hunt the weak threat models.** Client-to-client/E2EE apps that validate on the client, device↔cloud "mothership" links on IoT, third-party chat/telecom widgets duct-taped into the main app, browser extensions, mobile APIs that differ from web, desktop/local apps ("binaries are not binary"), and legacy/undocumented APIs all have weaker review than the flagship web app. *(Ep 142 — Meta E2EE path traversal; Ep 98 — Sharon Brizinov; Ep 94 — Ophion; Ep 120 — SpaceRaccoon; Ep 198 — mobile API; Ep 108 — Aaron Costello)*

17. **Run alternative recon for greenfield assets.** Use URLScan/quoted Google/GitHub, Common Crawl, Docker Hub images, GitHub Archive/deleted commits, nameserver pivots, LLM-mined acquisitions invisible to Crunchbase, and IP-allowlist differentials (Newtowner) on huge wildcard programs; set one monitoring pipeline per week so "new endpoint → test that" compounds. *(Ep 109 — Nagli/Rez0; Ep 114 — TruffleSecurity; Ep 121; Ep 102 — Jason Haddix; Ep 127 — Shubs/Assetnote)*

### C. Timeboxing, pivot, and drop (18–25)

18. **Set the no-bug limit by target type.** Use ~3h on small/churn programs, give a new serious target 2–3 days of real attention, and allow 40–60h (up to the ~100h rule) before calling a promising program exhausted; at an LHE, allow one switch and roughly 3× normal time once locked in. *(Ep 21/35 — Douglas Day; Ep 57 — host; Ep 103 — Douglas Day; Ep 144/202 — Vitor; Ep 125 — Justin)*

19. **Apply the four rabbit-hole tests to expensive commitments.** Ask whether it expands scope, matches the threat model and paying impact, has a deterministic path to payoff, and is a destination rabbit hole rather than a hole you die in; two noes mean write the gadget/question down and move on. Cheap probes are exempt — "if it's cheap to try it out, you should try it out." *(Ep 20 — Justin/Joel; Ep 139 — James Kettle)*

20. **Use concrete exit signals, not mood.** Stop after 5–10 loops that reach the same conclusion, when you're brute-forcing every character in Burp's hex editor, or after ~10h on a hardware attempt with no progress; get one second pair of eyes before quitting. *(Ep 22 — Joel/Justin; Ep 48 — Sam Erb; Ep 80 — SinSinology)*

21. **Rank the day's leads by probability × impact once a day.** Step back, list the top leads/ideas/errors, estimate P(success) × impact, and work in that order; when stuck, think assets × questions ÷ time to see whether more attempts or more assets are cheaper. "Don't focus on what's interesting or what's new — focus on what is going to have the higher impact." *(Ep 127 — Joseph; Ep 126 — Kazushi; Ep 156 — Joseph)*

22. **Budget the barrier, then commit or drop.** Signup/paywall/KYC friction, enterprise software, emulation rigs, and hardware purchases are part of selection; if the barrier is what keeps others out, spend the time to pass it — and timebox the setup. Brandyn's rule of thumb: 1–2h of annoying signup/setup "will probably pay off around 90% of the time"; Douglas Day's: spending money makes you money; Costello's: 5–8 hunters can buy a month of an old SaaS license and one critical repays it. *(Ep 91 — Brandyn; Ep 103 — Douglas Day; Ep 108 — Aaron Costello; Ep 92 — Joel; Ep 98/120 — emulation)*

23. **Kill leads that cannot reach a paying impact.** Run "if I succeed, what is the impact?"; drop "medium at most," "victim already pwned," "click 47 things," "needs a pop-under," and unreachable-sink leads. Keep gadget-only findings in notes until delivery exists ("go find delivery"). *(Ep 156 — Joseph; Ep 114 — Justin; Ep 194/198 — Joseph/JD; Ep 150 — Joseph; Ep 128 — Justin)*

24. **Pivot the angle, not the asset — and schedule revisits.** When a direction goes dry, keep the asset but change at least two dimensions (surface, role/tenant, protocol, API version, function/verb, sink/precondition); record the unblocker and park it. Revisit old reports and old attacks when short on time or after a model/patch change; concepts often pay 2–3 months later. *(Ep 40 — So/Justin; Ep 164 — Tommy DeVoss; Ep 101 — Johann Rehberger; Ep 125; R4 §C1)*

25. **Sequence LHE work around the duplicate window.** Don't pre-hack before the scope call; pick one app, spend the first ~2h on high-impact semi-obvious chains, do volume in that app first, and save deep bugs for after the dupe window. Don't collaborate before it ends, "hacking within the dupe window is an absolute must," and don't chase an RCE while low-hanging fruit is being duped. *(Ep 125 — Justin; Ep 143 — Brandyn; Ep 199 — JD/Justin; Ep 140/144)*

### D. Portfolio strategy (26–33)

26. **Run an anchor-plus-satellites portfolio.** Keep one home program where you have deep context and 2–3 active others; without a home program, selection degenerates into "check messages and freeze." Choose private anchors for high high/crit hit-rate, low activity/dupe probability, personal affinity, and a human program team — and only after confirmed behavior. *(Ep 155 — Joseph/Brandyn; Ep 167 — Valeriy; Ep 93 — Dr. Bouman; Ep 203 — Ben's one-program setup)*

27. **Maintain a 30–40 program monitoring pipeline.** Pull wildcard/trusted programs, onboard each into changelog/JS/new-asset monitoring, and add one pipeline per week; the goal is an automated lead flow that pays the bills while you go deep on one target or take engagements. *(Ep 106 — Rez0; Ep 109; Ep 145; Ep 190 — Justin)*

28. **Match portfolio breadth to the dupe market.** As agents flood programs, widen the program set and compete on speed/first-mover while keeping niche scope and program expertise as the durable edge; treat LHEs as less attractive when dupe inflation erodes the depth edge. Don't over-fear the crowd either — "99% of the competition is not actually competition for anybody that has any kind of skill" — but do respect agents on the first step. *(Ep 194 — Justin; Ep 195 — Frans; Ep 186/187 — Justin; Ep 190 — Joseph; Ep 164 — Tommy DeVoss)*

29. **Allocate between churn and depth by playbook.** Some hunters churn 200–300 small programs at a 3h limit and ~$700 average; others spend 20h on high-payout targets and run 30-minute assessments on many 5–7k crit programs before committing. Do the arithmetic on your own averages (~$750 average → 250–300 bugs/yr plus ~20% for NAs/dupes) and don't let megacrit outliers set policy. *(Ep 35 — Douglas Day/Justin; Ep 127 — Kazushi/Justin/Joseph)*

30. **Keep a cash-flow sleeve and a moonshot sleeve.** Mediums and criticals both matter; fast-pay low-bounty programs validate the harness and generate same-week cash, while reserved time for research bets and "internet-melting bugs" is where big wins live. Kettle's "what you should research is what you're afraid of" is a good way to pick the moonshot. *(Ep 186 — Justin; Ep 190 — Justin; Ep 187 — Shubs/Joseph; Ep 139 — James Kettle; Ep 183 — Justin)*

31. **Review your own history to reallocate.** Quarterly, audit which target types, classes, and entry points actually produced accepted findings and payouts; niche toward proven edge and programs where your work is valued. NahamSec's one-program niche and Sam Erb's fast-pay filter both came from tracking their own outcomes. *(Ep 53 — NahamSec; Ep 65 — Sam Curry; Ep 104 — Justin; Ep 48 — Sam Erb)*

32. **Make collaboration a portfolio instrument.** Pair or team by complementary roles (attack-surface spreader, checklist/methodical, weird-vuln specialist, research lead), agree splits before starting, and take a partner's "sketchy" lead seriously; over-/under-contribution averages out across events, and another radar hedges your blind spots. Don't collaborate before the dupe window ends at LHEs. *(Ep 35 — Douglas Day; Ep 37 — 0xLupin; Ep 91 — Justin; Ep 122 — team strategy; Ep 125)*

33. **Invest in a specialization/technology moat.** Pick one app, platform, or technology family and become the world expert; depth compounds, is defensible versus AI, and brings collabs. Valentino found bugs on one app for two years and most came in a ~3-month window once he knew it "like a user"; hardware exposes a niche path to invites. Rebalance periodically so you don't drift into blind spots, and treat 30–35h on a target with only two bug types as too long unless there is a reason. *(Ep 130 — Valentino; Ep 111 — Kevin Mizu; Ep 131 — zer0; Ep 199 — JD hardware invite; Ep 69 — Johan; Ep 40)*

### E. Bug-class-to-target pairing (34–42)

34. **Start from the data/impact objective, not the checklist.** Ask "what kind of data or action do I want, and what's the most exotic way to get it?"; match the class to the program's threat model and paid bucket — a client-side bug at a server-side program is a fight you lose, and "feature working as intended but abused" is Abuse while "not working as intended" is VRP. *(Ep 33 — Inti De Ceukelaire; Ep 188 — Nick Copi; Ep 122 — Justin; Ep 93 — Dr. Bouman)*

35. **Use the CVSS-first screen: where can a 10.0 even happen?** Before investing in an asset/class, check whether unauthenticated or self-registered access can reach maximum impact; if high impact is structurally impossible, choose another scope, then go extremely deep on auth where the ceiling is. *(Ep 48 — Sam Erb)*

36. **Make auth/identity the default first pairing.** Cloud admin/auth bypass, SAML/JWT/mTLS/certificate auth, OAuth, passkeys, partial-auth/guest tokens, and custom auth headers yield more and faster than RCE ("everybody has auth; not everybody has something sketchy enough for RCE"). When scope is tight, go auth; more login mechanisms = more chaos. *(Ep 190 — Justin; Ep 44 — Justin/Joel; Ep 182 — hosts; P2P — Joseph on partial auth; Ep 203 — Ben)*

37. **Pair with AI blind spots and avoid the AI-commoditized first step.** Race conditions, blind/delayed XSS/RCE/SQLi, program-specific SSRF impact chains, business logic, and auth/payment flows still defeat agents; meanwhile on/off IDOR and simple auth bypass are being "purged" by models, so choose the harder class or use speed plus a unique seed (old reports, unique context). *(Ep 195 — Frans; Ep 202 — Vitor; Ep 203 — Ben; Ep 194 — Justin)*

38. **Sniff for blood: pair classes with inputs entering complex environments where the attacker has capability.** DB strings→SQLi; config files→injection; URL grammars→SSRF/open redirect; JSON/XML/protobuf→parser differentials; templates→SSTI; XSLT/RhinoScript/dynamic eval→RCE. Favor the newest or least-reviewed implementation and legacy/deprecated APIs. *(Ep 172 — Shubs/Rafax/FSI via Justin; Ep 108 — Aaron Costello; Ep 120 — SpaceRaccoon)*

39. **Use the archetype table, then pick the 2–3 pairings where you have proof or a stack win.** SaaS/multi-tenant→IDOR/BAC; API/GraphQL→BOPLA and query-argument IDOR; ecommerce→business logic and race; fintech→step-up auth, IDOR, race; cloud→SSRF to metadata/IAM/CI-CD; mobile→mobile-API IDOR/webview; AI→prompt/agent authorization/output handling; Salesforce/ServiceNow/Power Pages/AEM→platform-specific misconfig, legacy widgets, querybuilder/packages. Prefer a class where your own history, tooling, or domain knowledge already gives you evidence. *(R4 §C3; Ep 108 — Aaron Costello; Ep 176 — Jim Green; Ep 91 — Brandyn; Ep 69 — Johan)*

40. **Use the chain-or-skip rule on low-impact primitives.** Open redirect alone, clickjacking without a single high-impact click, self-XSS, standalone HTML/CSS injection, and "victim already pwned" preconditions are leads to chain, not targets to sink hours into; choose classes whose first hit has a credible, provable path to the program's paid impact (ATO, money, PII, tenant takeover). *(Ep 59/60 — open redirect; Ep 106/119 — clickjacking; Ep 156 — Joseph; Ep 114 — Justin; Ep 194 — Joseph)*

41. **New features get old bugs: pair traditional AppSec with the newest AI/agentic surface.** AI features bring delivery → data access → impact models, tool-call SSRF/IDOR (God tokens, custom GraphQL), sandbox escapes, markdown/image/log exfil, and wrapper CSRF/IDOR; prompt injection matters for bounty only when it reaches sensitive data, tool use, or unwanted action. *(Ep 122 — Google AI LHE; Ep 123 — Joseph; Ep 117 — Rez0; Ep 144 — Vitor; Ep 152 — impact-first consensus; Ep 126 — Rez0)*

42. **Select only classes you can prove and reproduce in the environment you have.** "POC or GTFO": class, target, and evidence path go together; if proof is non-deterministic (AI features often take 2–3 attempts) or needs a victim state you cannot create, either budget for retries or choose a deterministic pairing. *(Ep 93 — POC or GTFO; Ep 126 — Rez0; Ep 167 — Valeriy; Ep 194 — Joseph on pre-pwned victims)*

---

## 2. Top 10 highest-leverage selection heuristics

1. **Scope is the edge; friction is the moat.** Finding bugs is easy; finding good scope is hard. Pick tier-0-value scope where access or depth keeps rivals out, and score leads as Impact × Viability ÷ Friction. *(Ep 103 — Douglas Day via Justin; Ep 125 — Justin; Ep 91 — Brandyn; Ep 92 — Joel)*
2. **Payable row first; "where can a 10.0 even happen?"** Rank by the severity you can prove and the program's real payout/triage behavior, not brand or headline. *(Ep 48 — Sam Erb; Ep 21 — Corben Leo; Ep 186 — Justin)*
3. **Buy depth after selection.** 2–3 days of real attention, 40–60h (up to ~100h) before abandoning a promising program; the day-100 expert on a tiny slice finds volume without mutual dupes. *(Ep 57; Ep 103; Ep 144/202 — Vitor; Ep 90 — Justin/Cosmin; Ep 130 — Valentino)*
4. **Run the impact self-test on every lead.** "If I succeed, what is the impact?" If it is medium at most, or needs 47 clicks, a pop-under, or a pre-pwned victim, it is not where the next hour goes. *(Ep 156 — Joseph; Ep 114 — Justin; Ep 195 — Frans)*
5. **Go to the center of the app and the newest surface, not the fringe.** Attack the app with the most functionality and its choke points; first-mover on new scope/features/acquisitions beats perfect tooling on old scope. *(Ep 65 — Sam Curry; Ep 98 — Sharon Brizinov; Ep 152 — Sasi; Ep 159 — Google Cloud VRP)*
6. **Expand scope where others have none.** "Everything is scope now": unique context, hard access, unlisted assets, old reports, deleted commits, or a niche platform are leverage a larger crowd cannot copy. *(Ep 198 — JD; Ep 195 — Frans; Ep 63 — JHaddix; Ep 167 — Valeriy)*
7. **Aim manual depth where agents don't.** Auth, payments, SSO/OAuth connectors, business logic, races, blind/delayed bugs, and program-specific impact chains remain human edges; simple on/off IDOR is being commoditized. *(Ep 202 — Vitor; Ep 195 — Frans; Ep 203 — Ben; Ep 164 — Tommy DeVoss)*
8. **Triage speed and team trust are selection criteria.** Fast-pay responsive programs beat dark-void big tables; anchor on a program only after its behavior confirms it deserves the time. *(Ep 48 — Sam Erb; Ep 183/190 — Justin; Ep 180 — Steve Hernandez; Ep 167 — Valeriy; Ep 93 — Dr. Bouman)*
9. **Manage a portfolio, not a target.** Anchor + 2–3 satellites + 30–40 monitored targets + fast-pay validation slots; reallocate from your own outcome history. *(Ep 155 — Joseph; Ep 106 — Rez0; Ep 203 — Ben; Ep 53 — NahamSec)*
10. **Design for the paid chain and a unique seed.** Report impact early rather than a keyhole; hold a secondary bug until the first is fixed; specialize so AI cannot trivially copy your next move. *(Ep 195 — Frans; Ep 177 — BruteCat; Ep 131 — zer0; Ep 194/198 — Justin)*

---

## 3. Top 5 selection mistakes

1. **Buying the headline / RCE-or-bust.** Picking by brand, top row, or "must be a crit" when the reachable class is saturated or medium-priced; JD chased an RCE for 1.5 weeks while two later bugs duped out of window. *(Ep 48 — Sam Erb; Ep 21 — Corben Leo; Ep 199 — JD; Ep 156 — Joseph)*
2. **Failing to pay the friction tax.** Skipping paywalled, regional, mobile, enterprise, or hardware scope, or backing off at the first barrier, hands the least crowded surface to someone else. *(Ep 91 — Brandyn; Ep 103 — Douglas Day; Ep 108 — Aaron Costello; Ep 92 — Joel)*
3. **Target-hopping before depth — or grinding without an exit.** Two days is nothing, 15-app scopes invite hopping, LHEs allow one switch, and the bookends are 5–10 same-conclusion loops, a 3h churn limit, and the 100h rule. *(Ep 144/202 — Vitor; Ep 125 — Justin; Ep 35 — Douglas Day; Ep 22)*
4. **Joining the AI/crowd on the first step.** Generic "point Claude at it," obvious on/off IDOR and simple auth bypass, same prompts producing the same bugs, and reporting the keyhole the model found get duped in 20 minutes to 4 hours. *(Ep 194 — Justin; Ep 195 — Frans; Ep 203 — Ben; Ep 187 — Justin/Joseph)*
5. **Ignoring the program's threat model and payout brackets.** A client-side bug at a server-side program, an Abuse-shaped finding when you wanted VRP, or hours poured into downgrade-heavy/dark-void/no-fix programs. *(Ep 188 — Nick Copi; Ep 122 — Justin; Ep 146; Ep 157 — Hypr; Ep 156 — Joseph)*

---

## 4. Gaps vs existing generic prioritization skills

The three existing skills are strong on quantitative gates and record parsing (payout bands, saturation thresholds, duplicate grades, freshness, class priors, EV arithmetic). The CTBB heuristics are largely orthogonal and would change decisions at the top of the funnel:

- **Friction/competition moat is priced as cost, not advantage.** `asset-prioritization` treats effort as `C`/`cost_units` and duplicate risk as `D`, but does not score how access friction (paywall, KYC/region, mobile/desktop/enterprise/hardware, multi-hour setup) reduces rivals and AI coverage. Add a friction-moat term or gate favoring hard-to-reach scope. *(Rules 8, 11, 22)*
- **AI-era competition is absent.** Saturation in `program-intelligence`, `program-portfolio-triage`, and `asset-prioritization` comes from disclosures and own outcomes; nothing encodes hackbot-avoidance surfaces, AI blind-spot classes, the 20min–4h dupe race, the "widen programs + speed" response, or the shift from commoditized easy classes to chains/niche seeds. Add these to program/asset scoring and portfolio policy. *(Rules 12, 28, 37; Top 10 #7)*
- **No time-on-target / depth-vs-width or LHE dupe-window policy.** Existing skills have round budgets and stop triggers, but not the 3h churn / 2–3 day new-target / 40–60h–100h commitment floors, "one switch max," first-2h high-impact sprint, volume-then-deep order, or no pre-scope/no pre-dupe-window collaboration. Add a target-class timebox profile and an LHE sequencing mode. *(Rules 18–20, 25)*
- **Portfolio strategy stops at a per-task shortlist.** `program-portfolio-triage` picks one primary and one backup for a task; it has no anchor+satellites portfolio, private-program screening (hit-rate, low activity/dupe probability, affinity, human PM), 30–40 program monitoring pipeline, churn-vs-depth allocation, fast-pay harness-validation slots, or own-history reallocation. Add a standing portfolio inventory alongside task selection. *(Rules 26–33)*
- **First-mover surface lives outside scope rows.** `program-intelligence` handles platform scope-change events well, but CTBB's freshest targets are off-record: support/chat AI features, changelogs/JS diffs, lazy JS/source maps, feature flags, mobile APIs, third-party widgets, acquisitions/tier-3/older acquisitions (evidence at discovery), IP-allowlist differentials, and deleted-commit artifacts. Add discovery lanes feeding asset scoring, and distinguish "bug repeats across instances" from "single-instance fix." *(Rules 6, 7, 13, 15, 17)*
- **Bug-class pairing is a static archetype table; context-driven pairing and chain-or-skip are missing.** `asset-prioritization` maps archetype→top classes and class priors, but not "where can a 10.0 happen," input complexity × attacker capability, AI blind spots, program threat-model/paid-bucket fit (Abuse vs VRP, client vs server), "new features get old bugs," or treating low-impact primitives as chain leads only. Add these as pairing gates before class priors, and add uniqueness-seed / impact-first reporting selection to the pre-hunt plan. *(Rules 34–42; Top 10 #10)*

---

## Primary sources used most

- **Program economics, pay speed, portfolio:** Ep 48 (Sam Erb), Ep 53 (NahamSec), Ep 54 (hosts), Ep 106 (Rez0), Ep 155 (Joseph/Brandyn), Ep 167 (Valeriy), Ep 180 (Steve Hernandez), Ep 183/186/190/203 (Justin, Joseph, Ben).
- **Target selection, depth, choke points:** Ep 35 & 103 (Douglas Day), Ep 57 (LHE host), Ep 65 (Sam Curry), Ep 90 (Justin/Cosmin), Ep 130 (Valentino), Ep 144/202 (Vitor).
- **AI-era selection and dupes:** Ep 194 (Justin), Ep 195 (Frans Rosen), Ep 198 (JD), Ep 199 (LHE rehash), Ep 203 (Ben), P2P special.
- **Friction, weak threat models, alternate recon:** Ep 91 (Brandyn), Ep 92 (Joel), Ep 108 (Aaron Costello), Ep 109, Ep 114, Ep 117 (Rez0), Ep 127 (Newtowner/Shubs), Ep 142/146/176.
- **Bug-class pairing and LHE sequencing:** Ep 44, Ep 122/123 (Google AI LHE), Ep 125 (Justin), Ep 143 (Brandyn), Ep 156 (Joseph), Ep 172 (Shubs/Rafax/FSI).
