---
name: ci-oidc-trust
category: vulnerabilities
aliases: ["github-actions-oidc", "ci-cloud-identity", "workflow-federation-abuse", "pwn-request"]
description: Use when CI workflows can request cloud identity tokens, publish artifacts, or run on pull requests, and the trust between CI and cloud is too broad - role assumption from forked PRs, artifact poisoning, and workflow injection
depends_on: [cicd-security, cloud-identity-chain]
---

# CI OIDC Trust

GitHub Actions (and GitLab/CI equivalents) can mint OIDC tokens identifying
the *workflow* to a cloud provider. The cloud role's trust policy decides
what those tokens are allowed to be — and the misconfiguration catalog is
short, brutal, and everywhere: trusting any repo in the org, any branch, any
sub/actor, or any environment. The payoff is a forked pull request whose CI
run assumes a production role. This skill is the CI-side half;
`cloud-identity-chain` covers the cloud-side chain that follows.

## The Trust Decision (map it first)

Every OIDC-federated role has a trust policy over the token's claims:

| Claim | Loose value | Exploitable when |
|---|---|---|
| `repository` | org-wide or `*` | Any repo (including attacker-forkable or low-value ones) can assume the role |
| `ref` / `branch` | missing or `*` | Pull-request refs qualify (pwn-request) |
| `environment` | missing | Non-protected runs assume env-gated roles |
| `actor` / `sub` | missing | Bot and attacker actors equal |
| `workflow` | missing | Any workflow file in the repo, not just the deployment one |
| `aud` | correct | Get this wrong and the provider rejects — the one claim usually set right |

Forked-PR runs get tokens with `ref: refs/pull/*/merge` and restricted claims
(GitHub zeroes some claims in fork contexts) — but a trust policy that
forgives (wildcards, missing conditions) accepts them anyway.

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | `permissions: id-token: write` + checkout of PR head | `.github/workflows/*.yml` in reachable repos | Token minted in a context influenced by fork content |
| 2 | Cloud role trust with `StringLike` on repository/`sub` | cloud IAM when in scope; or the workflow's `aws: ...`/`azure-login` steps reveal the audience | Wildcard trust patterns |
| 3 | Workflow runs `pull_request_target` with checkout of `refs/pull` | workflow triggers | The pwn-request primitive: secrets + attacker script in one runner |
| 4 | Workflow input interpolated into `run:` steps | `github.event.*` references in script bodies | Command injection into CI with the workflow's permissions |
| 5 | Artifacts published from PR builds and consumed by deploy workflows | workflow YAML | Artifact poisoning across the trust chain |
| 6 | No environment protection on deployment roles | environment configs | Straight-line from PR to prod role |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Injection surface | a PR title/branch/body marker appearing in a `run:` script output (via workflow logs you can read) | marker absent from script inputs | `github.event` interpolation is injectable |
| Token mint reach | open a PR on a repo you control/are permitted to fork, with a harmless workflow-influencing change | change on a non-triggering path | Whether fork context runs mint tokens at all |
| Claim shape | decode the OIDC token your own run receives (log its claims in your fork's CI) | same run on the base repo | Which claims exist/differ in fork context — the trust-policy fit |
| Artifact flow | build an artifact from a PR (your fork) and trace whether a deploy workflow consumes repo artifacts without provenance checks | artifact built on main | Poisoning path exists |
| `pull_request_target` audit | list workflows using it + whether they check out the PR head | workflows without it | The dangerous trigger is in use |

Probes run in repos you own or the engagement authorizes (fork of the target
is fine when its policy allows); never against unrelated orgs.

## Deep Dive: Pwn-Request Anatomy

`pull_request_target` grants the workflow the *base* repository's secrets and
OIDC permissions while checking out *attacker-controlled* merge code. The
attack path in a vulnerable repo:

1. Fork, edit a file the workflow executes (action pinned by ref? script it
   calls? Makefile target?) — the injection point is whatever the
   `pull_request_target` workflow runs from the PR content.
2. The CI run executes attacker code with base-repo rights: read secrets,
   mint the OIDC token, assume the cloud role the workflow normally uses.
3. Proof on your own fork/repo: a marker output plus the token claims dump —
   never exfiltrate real secrets; print claim *names* and non-secret values,
   and mask any secret the platform would expose.
4. In the target repo (authorized), the equivalent evidence is the workflow
   YAML + trigger configuration showing the shape, and at most a benign
   marker echo — no secret access, no role assumption, gated per
   `prerequisite-validation`.

## Deep Dive: Trust-Policy Patterns to Report

When cloud IAM is in scope, dump the trust policies of every OIDC-federated
role and classify:

- `repository: org/*` or absent → any-repo assumption; the report needs a
  repo an attacker can influence (fork-triggered or low-trust repo) to reach
  it.
- `ref` absent → PR refs qualify.
- `sub` matched loosely (`StringLike` with wildcards) → partial claim
  matching; craft the `sub` your own run produces to prove the fit.
- Single role trusting both CI and humans/workload federation → role
  confusion across identity classes (`cloud-workload-federation` overlap).

The role's *permissions* decide severity: read-only metadata vs
`secretsmanager:GetSecretValue` vs `sts:AssumeRole` into production. The
finding statement pairs the loose trust with the worst permission the role
carries.

## Artifact Poisoning Path

CI-to-CI trust: a deploy workflow downloads artifacts built by PR workflows
(`actions/download-artifact` without checksum/provenance). Probe on your
fork: build a differently-named but plausible artifact, confirm the deploy
workflow consumes `latest`/name-matching artifacts, and show the poisoned
content landing in the deploy step's input (marker string in the deploy log).
Proof is the path, not a real poisoned deployment.

## Proof Minimum

- The workflow YAML fragments: trigger (`pull_request_target`), permissions
  (`id-token: write`), the injection/interpolation point.
- The trust policy (when cloud in scope) with the loose claim lines.
- The fork-run evidence: your PR number, the marker echo or claims dump from
  the run, and the run URL/log capture.
- The control: the same content on a non-triggering path doing nothing.
- Impact statement tied to the role's actual permissions — quoted from the
  policy, not assumed.

## Impact Ceiling

Cloud role assumption from public input (secrets read, production mutation
per the role's permissions), CI secret exfiltration, artifact poisoning of
deployment chains, and org-wide pivot when the trust policy is
org-wildcarded.

## Chains

Per `chain-building` (auth-bypass → cloud): fork PR → pwn-request →
`cloud-identity-chain` role walk → `aws`/`azure` skill surfaces for
post-assumption actions (each gated by the engagement's cloud scope).

## False Positives

- `pull_request` (not `_target`) workflows: fork runs get no base secrets and
  no useful OIDC claims — the trigger name is the whole game.
- Trust policy pinning `environment: production` with protection rules
  requiring review: the gate holds unless the protection config is also
  broken.
- Actions pinned by full SHA with no PR-content execution: the dangerous
  trigger with a hardened body is hygiene, not a break.

## Related Skills

- `cloud-identity-chain` (post-assumption walk)
- `cicd-security` (the general CI attack surface)
- `argument-injection` (the `github.event` interpolation mechanics)
- `source-secret-detection` (secrets visible in the workflow files)
