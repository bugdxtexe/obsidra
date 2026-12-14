---
name: cloud-identity-chain
category: vulnerabilities
aliases: ["iam-chain", "role-assumption-chain", "sts-pivot", "confused-deputy-cloud"]
description: Use when a workload, CI job, or user can assume a cloud role through metadata, OIDC, device code, or cross-account trust, and the chain of role assumptions crosses a privilege boundary the operator did not intend
depends_on: [ci-oidc-trust, cloud-workload-federation]
---

# Cloud Identity Chain

A single cloud role is rarely the story; the story is the chain it enables.
Every assumption hop (STS AssumeRole, GCP workload identity, Azure managed
identity) is a trust decision someone configured, and post-exploitation value
comes from walking hops until one lands past a boundary: prod from non-prod,
payer account from workload account, org-management from a member. This skill
is the walk methodology across AWS/GCP/Azure; `ci-oidc-trust` covers getting
the first identity from CI, `cloud-workload-federation` the non-cloud
federation entry.

Extended for the executable per-provider walk by `cloud-credential-path`, which
owns the metadata paths, the IMDSv2 decision and the no-CLI token use; this file
keeps the chain model, the probes and the proof bar.

## Chain Model

```
entry identity ──assume──> role A ──assume──> role B ──...──> boundary target
   (metadata/OIDC/        (its trust policy    (B's trust       (prod/payer/
    user/CI)               decides who)         policy again)    management)
```

Two failure classes:
1. **A role you hold may assume roles it should not** (its permission policy
   allows `sts:AssumeRole` broadly, or the target's trust policy accepts it).
2. **A role trusts principals it should not** (wildcard/any-account trust,
   cross-tenant confusion) — you need one hop to reach it, then it is yours.

## Discovery Signals (per provider)

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | `sts:AssumeRole`/`iam:PassRole` in the held role's permissions | IAM policy documents once a role is held | Pivot permission exists |
| 2 | Trust policies with `Principal: "*"` + conditions absent | target roles' trust docs | Any principal with the right external id (or none) |
| 3 | Non-prod workload with prod-role trust (same account or cross) | role names/trust patterns (env prefixes) | Environment boundary crossable |
| 4 | `iam:PassRole` + a service that accepts roles (EC2/Lambda/SSM) | permissions + service usage | Spawn a privileged workload from a low one |
| 5 | GCP: service accounts with `roles/iam.serviceAccountTokenCreator` held | IAM bindings | Mint tokens for other SAs |
| 6 | Azure: managed identity + `Az role assignment` write scope | ARM permissions | Grant self or others roles |
| 7 | Instance metadata reachable from a workload you control | SSRF inside the workload (see `ssrf`) | Entry identity for free (IMDSv2 gating permitting) |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Role inventory | list/enum roles the held identity can see (its `ListRoles` scope) | reader-only identity | What the assumption landscape looks like |
| Assume reach | `sts:AssumeRole` dry call to each candidate (AccessDenied is data) | call with unheld role | Which hops are permitted *to you* |
| Trust parse | read the target trust policy (when readable) | own-role trust | Why the hop is allowed (wildcard? wrong account?) |
| PassRole spawn | create a Lambda/SSM doc with the passable role, run a benign `whoami`/metadata read | same with unpassable role | Privilege spawn through a service |
| Boundary test | the hop chain reaching a prod/payer-scoped resource *read* (list bucket names, describe instances) — read-only marker | chain stopping before the boundary | The cross actually works |
| Chain length | repeat hops up to the org/payer boundary | — | Longest unintended path |

Every probe is read-only or a self-owned resource; marking evidence
(`GetCallerIdentity` transcripts per hop) is the proof artifact, and any
state-changing test stops at the boundary marker (create nothing in prod).

## Methodology

1. **Fix the entry**: document exactly which identity you legitimately hold
   (the engagement's workload, CI role, or test user) and its
   `GetCallerIdentity`/equivalent output.
2. **Enumerate outward**: role list + own permissions → candidate hops.
   Cloud-specific tooling: `aws iam list-roles` where permitted; GCP
   `gcloud iam service-accounts list` + bindings; Azure role assignments in
   scope. Where listing is denied, pivot to trust-side discovery (roles
   referenced in configs, code, `AssumeRole` calls in repos you can read).
3. **Walk greedily but harmlessly**: at each hop, capture
   `GetCallerIdentity`, re-enumerate, and prefer read-only proof of arrival
   (describe/list) over any write.
4. **Stop at the boundary crossing**: the finding is the hop that reaches
   prod/payer/management scope — capture the read evidence there and stop.
5. **Map the kill**: what breaks the chain (the one trust/policy line) so the
   report is actionable.

## Deep Dive: Boundary Crossing Patterns

- **Non-prod → prod** via shared account: a dev-workload role whose policy
  allows assuming `prod-deploy-*`. The proof: assuming the prod role and
  issuing one read (`aws s3 ls` on a prod bucket) with the transcript.
- **Workload → payer/billing**: `Billing`-read roles trusted by wildcard.
  Evidence: billing describe call returning data, then stop — billing reads
  are the boundary marker with real sensitivity (invoice details).
- **Member → org management** (Azure/GCP org-level): the admin-plane role
  granting cross-subscription/project visibility. One list call as proof.
- **Cross-tenant confusion**: trust policy matching an external account by
  wildcard or forgotten partner ID. Reachable only if the engagement includes
  that tenant; otherwise report the trust misconfiguration itself with the
  wildcard line quoted.

## Proof Minimum

- The hop transcript: each `GetCallerIdentity`/equivalent, in order, from
  entry to boundary.
- The trust/permission lines that permitted each hop (quoted policy
  fragments).
- The boundary marker: one read-only call against a prod/payer/management
  resource with its response captured.
- The control/absence argument: which single policy line, removed, breaks the
  chain.

## Impact Ceiling

Everything the terminal role's permissions allow, reported honestly at the
demonstrated read level plus the permission inventory of the terminal role
(quoted, not assumed): data-plane access, secret reads, and — if the terminal
role has write/PassRole — the escalation statement, gated per
`prerequisite-validation` on not exercising writes in prod.

## Chains

Per `chain-building` (auth-bypass → cloud): SSRF → metadata → entry
identity → this walk. CI OIDC (`ci-oidc-trust`) → first role → this walk.
Terminal role → provider surfaces (`aws`, `azure`) for scoped post-access
enumeration.

## False Positives

- `AssumeRole` allowed but the target trust refusing you: two-sided
  decisions; only a *completed* hop counts.
- Explicitly designed break-glass roles (documented, alerting, protected):
  chain reachability that the org deliberately accepts and monitors.
- Same-env hops (dev→dev): not a boundary crossing; the finding needs the
  scope change.

## Related Skills

- `ci-oidc-trust` (the CI entry)
- `cloud-workload-federation` (non-cloud federation entry)
- `ssrf` (metadata as the entry identity)
- `aws`/`azure`/`kubernetes-misconfiguration` (post-assumption surfaces)
