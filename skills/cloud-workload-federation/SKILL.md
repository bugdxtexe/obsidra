---
name: cloud-workload-federation
category: vulnerabilities
aliases: ["workload-identity-federation", "spiffe-spire", "oidc-workload-federation", "external-idp-federation"]
description: Use when a non-cloud workload, CI job, or partner account can exchange its identity for a cloud role through OIDC/SAML federation or platform workload-identity systems, and the federation's subject/audience checks are looser than intended
depends_on: [cloud-identity-chain, ci-oidc-trust]
---

# Cloud Workload Federation

Federation lets a workload that is *not* in the cloud (a Kubernetes pod with
SPIFFE identity, an on-prem service, a partner tenant, a GitHub Actions job)
swap its own token for a cloud role. Every federation is a bridge controlled
by three checks: which issuer, which subject, which audience. All three are
configured by humans under deadline, and the loose value (any subject from a
trusted issuer, audience omitted, issuer URL matched by prefix) turns the
bridge into a public escalator. This skill covers the federation boundary
itself; once across, `cloud-identity-chain` owns the walk.

## Federation Anatomy

```
external workload (token: iss / sub / aud)
        │  present to cloud STS
        ▼
trust policy: allowed iss? allowed sub? allowed aud?
        │  match
        ▼
cloud role (credentials minted)
```

| Check | Tight value | Loose failure |
|---|---|---|
| Issuer | exact IdP URL | prefix/wildcard match; URL confusion (`evil-idp.example` vs `idp.example`) |
| Subject | exact workload identity (`spiffe://cluster/ns/sa/name`, repo@ref) | any subject of the issuer; `StringLike` wildcards; missing entirely |
| Audience | the cloud's STS audience | absent (any audience accepted); wrong claim compared |
| Token freshness/claims | short-lived, `sub` required | long-lived tokens, subject-less service tokens accepted |

Provider-specific: AWS `sts:AssumeRoleWithWebIdentity` + `Federated`/`StringEquals
on oidc.eks/sub`; GCP Workload Identity Federation with attribute mappings;
Azure AD workload identity federation (subject `system:serviceaccount:...`).
The patterns differ in syntax, not in failure mode.

## Discovery Signals

| # | Signal | Where to Find | Why Vulnerable |
|---|---|---|---|
| 1 | Federation configured for an issuer you can obtain tokens from | repo/workload you control in the trusted domain (any repo on a trusted GitHub org, any SA in a mapped cluster) | You can mint the *entry* token legitimately |
| 2 | Subject condition wildcarded or absent | the role's trust/attribute-condition block | Any workload of that issuer qualifies |
| 3 | Audience check absent | same block | Cross-cloud token replay (token minted for one service, honored here) |
| 4 | Attribute mapping turns attacker-controlled claims into role attributes | GCP `attribute.condition` / AWS `aws:TagKeys` mappings | Claim → privilege confusion (a group name you can join becomes a role selector) |
| 5 | Multiple federations onto one role from different issuers | role trust blocks | Issuer confusion: weakest issuer sets the role's security |
| 6 | Kubernetes projected tokens with audience `api` accepted by cloud STS | cluster ServiceAccount token usage | `api`-audience tokens leak into cloud use when aud unchecked |

## Probes

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Entry mint | obtain a token from the trusted issuer with *your own* workload/repo identity | untrusted issuer token | You hold a legitimate entry token |
| Subject fit | present your token; the STS accepts or denies | a token with a different sub | Whether your subject matches the policy (the difference between any-subject and exact) |
| Audience replay | present a token minted for a different audience | correct-audience token | Audience enforcement absent (cross-service token reuse) |
| Claim-to-role mapping | join an attacker-joinable group/attribute your platform maps; observe which role you receive | unjoined state | The mapping elevates a controllable claim |
| Issuer confusion | register/obtain an issuer URL that prefix-matches (where allowed by the environment) | non-matching issuer | Prefix matching accepts your issuer |
| Long-lived token | replay an old (but unexpired) token | fresh token | Token lifetime policy hygiene |

Probes run with identities the engagement controls: your own repo/workload,
test service accounts, tokens you mint for your own audiences. A partner
tenant you cannot act in is reported from the trust policy alone (the loose
line quoted), not exercised.

## Deep Dive: The Entry-Token Hunt

The hard part is never the cloud call; it is holding *any* token the policy
trusts. Enumerate what you legitimately are:

- **GitHub/GitLab**: the engagement's org — any repo you can create or PR
  into mints Actions OIDC tokens with `sub: repo:org/name:ref:refs/heads/x`.
  The `sub` you get is constrained by what the org lets you do; the probe
  question is whether the trust policy's subject matches *your* shape
  (org-wide sub patterns trust your brand-new repo).
- **Kubernetes**: the cluster you deploy test workloads into — projected
  ServiceAccount tokens (`BoundServiceAccountTokenVolume`) with
  `sub: system:serviceaccount:<ns>:<sa>`. Any namespace you can create a pod
  in gives you a token of that shape.
- **Partner IdP/SAML**: only when the engagement includes the partner side;
  otherwise policy-line reporting.

Then a single `sts assume-role-with-web-identity`/`gcloud auth
login --cred-file` call answers the fit question. Capture the returned
credentials *shape* (never log the secrets themselves) as the arrival
evidence, and immediately prove scope with one read-only call
(`GetCallerIdentity`/equivalent).

## Deep Dive: Claim Mappings (GCP-style)

Federation attribute mappings translate external claims to internal
attributes, and the conditions decide eligibility. Attack shapes: a mapping
of `assertion.groups` to `attribute.googlegroups` where the condition only
checks `attribute.googlegroups exists` (any token with *a* groups claim
passes); or the condition trusts a claim you control the value of (your org
profile's department field mapped to a cost-center role selector). Probe by
minting tokens with differing controlled claims (test IdP or your own SA
annotations) and diffing the roles received.

## Proof Minimum

- The trust/condition block with the loose line (issuer/subject/audience/
  mapping) quoted.
- Your entry token's claims (decoded, as capture) showing it satisfies the
  loose match.
- The STS response evidence: caller-identity read (cloud side) after the
  exchange — with the engagement's cloud scope noted.
- The control: a token with the tight claim (different sub/aud/issuer)
  rejected.

## Impact Ceiling

The union of every role reachable through federations your entry identity
satisfies — walked and reported per `cloud-identity-chain`; the federation
finding itself is the unintended bridge (cross-org, cross-cluster,
partner-anyone), with severity from the terminal roles' permissions.

## Chains

Per `chain-building` (auth-bypass → cloud): CI/entry identity → this
federation bridge → `cloud-identity-chain` walk → provider surfaces. Audience
absent → cross-service token replay chains with `request-signing-replay`
thinking (token audience discipline is the same class everywhere).

## False Positives

- Subject exact-match policies that your identity genuinely fails: the STS
  denial is the control; no bridge.
- Federations documented as intentional partner access (named external
  account, exact subject): the design exists; the finding needs looseness
  (wildcard/any-subject), not mere existence.
- `api`-audience cluster tokens rejected by the cloud STS: audience
  enforcement working.

## Related Skills

- `cloud-identity-chain` (post-bridge walk)
- `ci-oidc-trust` (the CI-shaped entry identity)
- `kubernetes` (projected token minting surface)
- `authentication-jwt` (token claim/audience discipline generally)
