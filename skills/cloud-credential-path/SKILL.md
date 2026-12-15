---
name: cloud-credential-path
category: methodology
description: "Executes the credential half of an SSRF finding on a cloud workload: which metadata path still exists today (AWS IMDSv1 against IMDSv2, GCP under the Metadata-Flavor header, Azure IMDS, ECS, EKS and CI identities), how the read becomes a credential and then a role, how far that role is walked with one bounded read, and what hop transcript, negative control and blocked verdict count as evidence."
depends_on: []
---

# Cloud Credential Path

A metadata read is not the finding. The finding is the credential, the principal it maps to,
and the one read that principal unlocks. This skill owns hops two to n of an SSRF-to-cloud
chain: the provider path as it exists today, the credential, the role it resolves to, the
bounded post-assumption walk, and a transcript per hop. The primitive is `ssrf`, the multi-hop
model is `cloud-identity-chain`, the CI trust decision is `ci-oidc-trust`; added here is the
executable middle, on `curl`, `python3` stdlib `urllib` and `node` only (no `aws`, `gcloud` or
`az` CLI). Skeletons: `references/no-cli-execution.md`.

## When to Use

- A sink is confirmed or suspected to fetch an attacker-chosen internal address on a cloud
  workload: the question is no longer "is it SSRF" but "whose identity answers".
- An SSRF report sits at "I can read the metadata root listing" and the impact must become a
  credential and an identity read, or an honest blocked verdict.
- A token arrived by any route (env, file, CI job, JS bundle, log) and must become a role and
  one bounded read.
- A CI job's OIDC token must be spent on the role it can assume, or a hybrid endpoint (ECS
  task, EKS Pod Identity, IRSA, App Service, Arc, Cloud Run, GKE Workload Identity) is the
  only identity source on the target.

## When Not to Use

- The primitive is unproven. `ssrf` first: server-side origin, control, bypass, impact. A
  metadata probe before the primitive is a guess with a credential attached.
- The trust policy is the question (wildcard `sub`, `aud`-only IRSA, `pull_request` subject):
  `ci-oidc-trust`. Bring the token back here to spend it.
- The entry is not a cloud workload (SAML to a cloud role, OIDC to a SaaS, device code):
  `cloud-workload-federation`.
- The role is assumed and the task is enumeration (`aws`, `azure`, `gcp`); the artifact is a
  leaked long-lived key (`source-secret-detection`); or the subject is Kubernetes exposure
  (`kubernetes-misconfiguration`) or workload spawn (`iam-privilege-escalation`).

## Inputs

- The sink's shape: method, headers you control, redirect following, body echo. It decides
  IMDSv1 GET vs v2 PUT vs a header-gated provider; without it only reachability is provable.
- A provider hypothesis: response headers, user agent, error strings, DNS, certificate, IP
  range, bundle config. It sets probe order; without it, probe by cost, cheapest first.
- The program rule on credential use and on where post-assumption calls may run (your host or
  the workload). Without it, use no-permission identity calls only and state the assumption.
- `traffic_search`, `traffic_get`, `traffic_blob`, `record_fact`: a hop without a stored
  exchange is not evidence.

## Step 1 - Decide the Path

Order probes by cost, not likelihood: plain GET first, PUT plus header next, then a file or env
read.

| Provider | Path today | Unlocked when the sink can | Closed when | Alternative |
|---|---|---|---|---|
| AWS EC2 | v1: `GET http://169.254.169.254/latest/meta-data/`, no header. v2: `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds`, then GET with the token header | v1: plain GET. v2: method plus a header you set | `HttpTokens=required` (v1 401); v2 needs the PUT and hop limit above 1 | v1 if `HttpTokens=optional`; the signed client (`ssrf`); user-data |
| AWS container identity | ECS and Lambda: `169.254.170.2` plus `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI` (Lambda has no IMDS); EKS Pod Identity: `169.254.170.23/v1/credentials` plus `Authorization: <token file>`; IRSA: projected JWT, then `AssumeRoleWithWebIdentity` | a file or env read reveals uuid, token or path; header control for Pod Identity | value unknown: SSRF cannot guess it | two-hop after an env disclosure, or spend the JWT in Step 3 |
| GCP Compute, GKE, Cloud Run | `/computeMetadata/v1/...` with `Metadata-Flavor: Google`; `//` and HTTP/1.0 are bypasses to re-verify | header pass-through, path control, raw HTTP/1.0 | no header control, or a proxy adds `X-Forwarded-For` | none since the v1beta1 shutdown: reachability only |
| Azure VM, VMSS | `/metadata/instance`, `/metadata/identity/oauth2/token` with `Metadata: true` and `api-version` | header control | header-less sink | App Service, Arc, AKS need a separate secret |
| Alibaba, Oracle, DO, Hetzner, Linode, Scaleway | Alibaba `100.100.100.200/latest/meta-data/`; Oracle `/opc/v2/instance/` with `Authorization: Bearer Oracle`; `/metadata/v1.json`; `/hetzner/v1/metadata`; `/v1/`; `169.254.42.42/conf` | plain GET for Alibaba and the no-header group, header control for Oracle | egress filtered; header-less sink on Oracle; Alibaba token enforced | no-header group: best remaining target |
| CI: GitHub, GitLab, AKS, GKE | OIDC token from `ACTIONS_ID_TOKEN_REQUEST_URL`, a job variable or projected file, then an unsigned exchange | code execution in the job | no job access | spend it in Step 3 |

### IMDSv2 is a decision, not a footnote

- Send the v1 probe first anyway. One GET: a 200 ends the decision, a 401 says v2 is required
  and the sink must clear a higher bar: method control (PUT), a header name and value you
  choose, a body read. A URL-proxy sink with attacker headers clears it; URL interpolation
  into a server-side GET does not, so test header pass-through before concluding. IMDS is HTTP
  on port 80 only, so a sink forcing `https://169.254.169.254` fails TLS: "wrong scheme", not
  "no metadata".
- Hop limit is a separate gate: with `HttpPutResponseHopLimit=1` a container's PUT is refused
  while the instance host reads v2 fine. Never report a v2-only instance as unexploitable
  without attributing the cause, and record `Expiration` from the document, not the TTL you
  asked for.
- v2 does not stop an SSRF that can send PUT. It raises the requirement from GET to GET plus
  PUT plus header; report the requirement, not the word "protected".
- The GCP and Azure header is the same gate. `//`, `;` and HTTP/1.0 are bypasses to re-verify on
  the target, never standing rules: the no-header v1beta1 endpoint died in 2020, so probing it
  yields a false negative. A 403 naming `Metadata-Flavor: Google` proves the metadata server
  was reached: a reachability finding with a control, not a credential finding.

## Step 2 - The Metadata Walk

Every hop below the credential carries no secret. Capture each exchange as you go.

1. Reachability: GET the bare root. AWS returns a newline listing, GCP a 403 naming the
   header, Azure a 400 naming the required metadata header. Status plus body is the transcript.
2. Environment identity: AWS `/latest/dynamic/instance-identity/document` (`accountId`,
   `instanceId`, `region`, `privateIp`) and `/latest/meta-data/iam/info`
   (`InstanceProfileArn`); GCP `/project/project-id`, `/project/numeric-project-id`,
   `/instance/zone`; Azure `/metadata/instance?api-version=2021-02-01` (`subscriptionId`,
   `resourceGroupName`, `vmId`).
3. Principal list: AWS `/latest/meta-data/iam/security-credentials/`, one role name per line.
   An empty body means no instance role, so the credential path ends and the finding is
   metadata exposure, capped and stopped. GCP `/instance/service-accounts/` returns emails, and
   `default` is the one with a token endpoint. Azure has no principal list.
4. Credential: AWS `/latest/meta-data/iam/security-credentials/<role>` gives `Code`, `Type`,
   `AccessKeyId`, `SecretAccessKey`, `Token`, `Expiration`; GCP
   `/instance/service-accounts/default/token` gives `access_token`, `expires_in`; Azure
   `/metadata/identity/oauth2/token?api-version=2018-02-01&resource=...` gives `access_token`,
   `expires_on`, `client_id`.
5. Free hints before any call: AWS `/latest/user-data` often carries bootstrap secrets, and GCP
   `/default/scopes` bounds the token.

Per-provider request lines and the field-by-field verdict table are in
`references/metadata-and-token-walk.md`. If an internal address answers with the wrong shape
(HTML 200, synthetic role name), run `honeypot_check` before believing it: a decoy mints a
credential that does nothing.

## Step 3 - Token to Role

The credential is not the role. The role is the identity the provider resolves the credential
to, and the reach is what that identity can read. Prove both before writing an impact sentence.

- AWS: the metadata document already is the role's temporary credentials.
  `sts:GetCallerIdentity` needs no IAM permission, so a denial there means the SigV4 hop is
  wrong, not the role. Its `Arn` is
  `arn:aws:sts::<account>:assumed-role/<role>/<session>`; record `Arn`, `Account`, `UserId`, and
  no data has been touched. Then attempt the permission inventory
  (`iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`); a denial bounds only the policy
  read, so infer nothing and go to the bounded read.
- GCP and Azure: GCP's token is opaque, so the no-permission identity read is
  `GET https://oauth2.googleapis.com/tokeninfo?access_token=<token>` for scope and expiry, plus
  the service-account email from metadata; a 400 is not credential failure. Azure's token is a
  JWT: base64url-decode the payload locally for `oid`, `appid`, `idtyp`, `tid`, `aud`, `exp`,
  any `groups` or `roles`. Zero calls, principal named, and `aud` says which plane the token may
  be spent on.
- The minimal over-reach read is name-level, not object-level: bucket, container or project
  names, queue and function names, resource metadata, or the policy inventory itself. Choose it
  before the call so the result cannot tempt a second read.
- The negative control is three transcripts, not an assertion: the same call with the
  credential header removed fails 401 or 403; with one character altered it fails a signature
  or token check, proving the success came from this credential and not a cache or proxy; one
  action the role lacks fails with an access denial, which bounds the role and gives the
  allowed read meaning.

## Step 4 - The Post-Assumption Walk

The first read after identity is the last read the finding needs: identity, permission
inventory, name-level enumeration, one metadata read, stop.

- Choose the read for what it proves, not what it returns. A bucket listing proves data-plane
  control and returns no object; an object body puts customer data in your notes. Take the empty
  result.
- Stop rule: the first read that crosses the boundary is the final read. No writes, no key or
  user creation, no policy change, no persistence, no chain beyond the one that proves the
  boundary, no downloading a bucket; deeper enumeration is a separate authorisation and skill.
  The credential is compromised the moment it is read, so say so with the read timestamp.
- Redaction: the secret never reaches a note, a report or another tool. Keep the key id, client
  id or service-account email, the role ARN, account or project id, the expiry, and a SHA-256
  of the secret material, which is what a defender can match without the value spreading.

## Step 5 - CI and Hybrid Identity

The CI hop is token to role, not metadata: the token proves a workflow's identity and the
role's trust policy decides whether that identity may act. `ci-oidc-trust` owns the policy
diff; this skill spends the token and walks the result.

- Token sources: GitHub `ACTIONS_ID_TOKEN_REQUEST_URL` plus `ACTIONS_ID_TOKEN_REQUEST_TOKEN`, a
  GitLab `id_tokens` variable, an IRSA projected file, a GCP workload identity pool file, an
  AKS projected token with `AZURE_FEDERATED_TOKEN_FILE`. All are exchanged with an unsigned
  call (`AssumeRoleWithWebIdentity`, `sts.googleapis.com/v1/token`, Microsoft's
  `client_assertion` grant): no prior cloud credential is needed, which is what makes a CI
  token a cloud path.
- One reusable gap to hand over rather than analyse: an IRSA trust policy checking only
  provider and `aud` identifies the cluster and audience but not the namespace or service
  account. Decode the token's `sub` and note the missing condition; `ci-oidc-trust` owns the
  finding.
- Hybrid endpoints each need a secret the plain sink cannot supply: an App Service or Container
  Apps `IDENTITY_HEADER`, an Arc secret file, an EKS Pod Identity token file, an ECS
  relative-URI uuid. Record "identity endpoint requires a secret the sink cannot set", not
  "metadata blocked": the two have different owners and report value.

## Step 6 - No-CLI Execution

The three calls below are the whole minimum; the SigV4 signer for STS and IAM, the unsigned STS
exchange, the bounded reads and error triage are in `references/no-cli-execution.md`.

```python
import json, urllib.request
def get(url, headers):
    return urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=5).read()
# AWS IMDSv2: PUT the token, then GET with it
tok = urllib.request.urlopen(urllib.request.Request(
    "http://169.254.169.254/latest/api/token", method="PUT",
    headers={"X-aws-ec2-metadata-token-ttl-seconds": "21600"}), timeout=5).read().decode()
base = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
role = get(base, {"X-aws-ec2-metadata-token": tok}).decode().strip()
creds = json.loads(get(base + role, {"X-aws-ec2-metadata-token": tok}))
# GCP: the header is the gate; omitting it is the negative control
gcp = json.loads(get("http://metadata.google.internal/computeMetadata/v1/instance/"
                     "service-accounts/default/token", {"Metadata-Flavor": "Google"}))
# Azure: Metadata header plus api-version, resource mandatory
az = json.loads(get("http://169.254.169.254/metadata/identity/oauth2/token"
                    "?api-version=2018-02-01&resource=https%3A%2F%2Fmanagement.azure.com%2F",
                    {"Metadata": "true"}))
```

`curl` equivalents are one line each (`-X PUT -H`, `-H "Metadata-Flavor: Google"`,
`-H "Metadata: true"`) and belong in the report as the replayable form. When the sink is the
only egress, encode the request into it and read the echoed body; the reference gives the
encodings. A GET-only sink cannot send the IMDSv2 PUT: Step 1 restated as transport.

## Step 7 - Evidence and Safety

The evidence bar, five lines, each an artefact:

1. One transcript per hop: request line with method, host, path and the name of the gating
   header; response status; the identity-bearing field names; the UTC timestamp of the stored
   exchange.
2. The credential fingerprint: key id, client id or service-account email, role ARN, account or
   project id, expiry, and a SHA-256 of the secret material. Never the secret or the token.
3. The identity call with its own transcript: `GetCallerIdentity`, GCP tokeninfo, or the
   decoded Azure claims, so "who" is a provider answer and not your reading of a JSON key name.
4. The over-reach: the single bounded read transcript plus the permission line that allowed it
   when the policy was readable, or the denial that bounds it when it was not.
5. The control: the same call without the credential failing 401 or 403, plus every closed-path
   attempt (v2 401, GCP 403 naming the header, Azure 400, unknown ECS uuid) quoted, so the
   report states what is open and what is not.

When egress is filtered (a timeout, or a distinct body from an egress proxy) or the path is
closed by default (v2 with no PUT, GCP header without pass-through, Azure header, unknown uuid,
missing hybrid secret), the finding is reachability to an internal address: the credential claim
is removed. `record_fact` the block, cite the failing transcript, do not soften it.

## Worked Example: Blind SSRF to Role to One Read

A PDF renderer takes `url=` and echoes the fetched body in its 500 page.

1. Reachability: `url=http://169.254.169.254/latest/meta-data/` returns a newline listing.
   AWS, v1 open. Control: `127.0.0.1:22` is refused while an external URL succeeds, so a filter
   exists and the internal read is the bypass.
2. Environment: the instance-identity document gives `accountId`, `region`, `instanceId`; this
   alone is metadata exposure, no secret. The principal list then returns one role name; an
   empty list would stop the chain there.
3. Credential: the role document returns an `ASIA`-prefixed key id, secret, session token and
   expiry. Fingerprint only; the secret stays in memory.
4. Role: a host-side SigV4 `GetCallerIdentity` returns the assumed-role ARN and account, one
   identity call needing no permission. `iam:ListAttachedRolePolicies` returns AccessDenied,
   recorded as a denial, not as no reach.
5. Over-reach: one `s3:ListAllMyBuckets` returns three bucket names. Names only, no object, no
   key listing. Stop: rotation statement and read timestamp, no object read, no policy change,
   report at "credential theft plus name-level enumeration", bucket contents as the ceiling.
   Hops 1 to 5 and the control are the report; deeper enumeration is owned by `aws`.

## Anti-Patterns

- Reporting critical metadata exposure on a 200 root listing with no credential and no
  identity.
- Calling a v2-only instance exploitable because the v1 GET returned 200: v2 is what blocks
  that GET. On GCP, calling a 403 a failure is the same mistake, when it is reachability plus a
  control, the strongest artefact a header-gated target can produce.
- Reading an object body or dumping a bucket to prove a role a bucket name already proved.
- Treating a decoded token as a role: decoding proves claims, the exchange proves the role.
  Same for shelling out to a CLI that is not in the image, or writing steps that cannot be
  replayed.
- Walking on after the bounded read to map blast radius, or reviving the dead GCP v1beta1
  probe, or treating `//` and HTTP/1.0 as universal bypasses without re-verifying them.

## Handoff

- `ssrf`: the primitive, bypass families, blind OOB, the HTTP-layer control; return with a
  proven sink. `cloud-identity-chain`: the chain model after the first identity and boundary
  crossing, of which this skill is the executable first hop.
- `ci-oidc-trust`: the trust-policy diff and wildcard catalogue; this skill returns the
  post-assumption read that shows the policy's effect. `source-secret-detection`: liveness and
  ownership of a long-lived key or leaked service-account file, where the entry is not metadata.
- `proof-of-impact`: the impact ceiling and report language, fed by the transcript, fingerprint
  and permission line. `aws`, `azure`, `gcp`: post-assumption enumeration once the role is
  authorised. `hunting-decision-logic`, `coverage-and-stops`: budget the chain and record a
  blocked verdict.
- Platform tools: `program_intel` for the credential-use rule, `recon_run` and `js_pipeline` for
  provider hints, `traffic_search`, `traffic_get` and `traffic_blob` for hop transcripts,
  `record_fact` and `list_facts` for role, account and expiry, `bind_finding_traffic`,
  `report_finding`, `chain-building`, `oob_create` and `oob_hits` for the blind first hop,
  `honeypot_check` before trusting a decoy, `add_intent` and `node_detail`.
