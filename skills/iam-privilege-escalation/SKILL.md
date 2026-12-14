---
name: iam-privilege-escalation
category: vulnerabilities
aliases: ["iam_privesc", "cloud_privilege_escalation", "aws_privesc"]
description: Cloud IAM permissions that let a principal escalate to admin or another identity
depends_on: []
---

# IAM Privilege Escalation

IAM privilege escalation is a permission that lets a principal change its own
effective permissions or assume a more powerful identity. It is not a missing
auth check; the caller is authenticated and allowed to call the API. The bug
is the permission graph: a combination of rights that, together, reach admin.

## When This Applies

Use this file when any of these are true:

- A cloud role, user, or service account has write permissions on IAM.
- A CI job, Lambda, container, or VM has an instance role.
- A user can pass a role to a compute service.
- A role trust policy allows a broad principal.
- A policy uses `*` on actions or resources.
- A platform has a "create access key" or "reset password" API.

## Mechanics and Parser Model

Cloud authorization is a graph. A principal has policies; a policy allows
actions on resources; a role trust policy allows principals to assume it. An
escalation exists when the caller can add an edge to a more privileged node.

AWS evaluation order:

1. Explicit deny.
2. Organizations SCP.
3. Permissions boundary.
4. Identity policy.
5. Resource policy.
6. Session policy.

A permission is effective only if every layer allows it. An escalation often
bypasses a boundary by creating a new principal without the boundary.

Escalation primitives:

| Permission | Escalation |
| --- | --- |
| `iam:CreatePolicyVersion` | Create a new admin policy version |
| `iam:SetDefaultPolicyVersion` | Activate an existing admin version |
| `iam:AttachUserPolicy` | Attach admin to your user |
| `iam:PutUserPolicy` | Inline admin policy on your user |
| `iam:AddUserToGroup` | Join an admin group |
| `iam:CreateAccessKey` | Create a key for another user |
| `iam:UpdateLoginProfile` | Reset another user's password |
| `iam:PassRole` + `lambda:CreateFunction` | Run code as a role |
| `iam:PassRole` + `ec2:RunInstances` | Run an instance as a role |
| `iam:PassRole` + `cloudformation:CreateStack` | Deploy with a role |
| `iam:UpdateAssumeRolePolicy` | Let yourself assume a role |
| `lambda:UpdateFunctionCode` | Replace code in a privileged function |
| `ssm:SendCommand` | Run a command on an instance with a role |
| `sts:AssumeRole` | Directly become another role |

GCP:

- `resourcemanager.projects.setIamPolicy` grants any role.
- `iam.serviceAccounts.actAs` plus compute deploy runs as the SA.
- `iam.serviceAccountKeys.create` mints a persistent key.
- `iam.serviceAccounts.getAccessToken` mints a short-lived token.
- `cloudfunctions.deploy` with an SA runs code.

Azure:

- `Microsoft.Authorization/roleAssignments/write` grants Owner.
- Managed identity + `runCommand` on a VM.
- Automation account runbooks with a privileged identity.

Policy language notes:

- `Action` and `Resource` are lists; `*` is the wildcard.
- `Condition` narrows by `aws:SourceArn`, `aws:PrincipalArn`,
  `aws:MultiFactorAuthPresent`, or `aws:SourceAccount`.
- `NotAction` and `NotResource` are easy to misread; an allow with
  `NotAction: iam:*` still allows everything else.
- A role trust policy is a resource policy; it names `Principal` and
  `Condition`.
- A permissions boundary is an allow-list; a policy outside the boundary is
  ineffective.

Cross-cloud differences:

- AWS separates identity and resource policies; `PassRole` is unique.
- GCP uses one policy per resource; `setIamPolicy` is the master key.
- Azure uses role assignments and managed identities; `roleAssignments/write`
  is the master key.
- Kubernetes uses RBAC; `bind` and `escalate` are the primitives.

Simulation caveat: `simulate-principal-policy` does not evaluate every SCP,
boundary, or condition. A simulated allow can still fail in a real call. Use
the simulator to rank edges, then confirm the smallest one with a real API
call.

The AWS primitive list is not a checklist to run. Pick the edge that matches
the permissions you actually have, prove one, and stop. A full chain against
production is an incident, not a report.

## Target Signals

- The caller can list IAM resources or read policies.
- A role has `iam:*` or `*`.
- A CI job has an instance role with broad rights.
- A user can pass a role to a compute service.
- The error says "not authorized" for a specific action; enumerate the gap.
- The cloud provider returns a policy simulator result.

## Probes

Use an authorized test account and a read-only enumeration first.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Enumerate | `aws iam list-attached-user-policies` | own policies | The caller's permissions |
| Simulate | `aws iam simulate-principal-policy` | a denied action | The effective policy |
| Create policy version | `iam:CreatePolicyVersion` | read-only | The caller can rewrite a policy |
| Attach policy | `iam:AttachUserPolicy` | read-only | The caller can attach admin |
| Pass role | `iam:PassRole` + compute | compute without role | The caller can delegate a role |
| Access key | `iam:CreateAccessKey` for another user | own key | The caller can mint credentials |
| Assume role | `sts:AssumeRole` | own identity | The trust policy allows it |
| Update function | `lambda:UpdateFunctionCode` | read-only | The caller can run code as a role |
| SSM | `ssm:SendCommand` | read-only | The caller can run on an instance |
| Trust policy | `iam:UpdateAssumeRolePolicy` | read-only | The caller can widen trust |

Do not run the final escalation against production. Prove the permission, then
show the smallest action that demonstrates the edge.

Test plan:

1. Identify the caller and its attached policies.
2. Simulate one IAM action.
3. Confirm the action with a read-only call.
4. Prove one escalation edge, not a full chain.
5. Record the new identity or permission.
6. Stop; do not exfiltrate data.

## Payload Variants

```bash
# Enumerate
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name "$USER"
aws iam list-user-policies --user-name "$USER"
aws iam simulate-principal-policy --policy-source-arn "$ARN" \
  --action-names iam:CreatePolicyVersion

# Create an admin policy version
aws iam create-policy-version --policy-arn "$POLICY" \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' \
  --set-as-default

# Attach admin
aws iam attach-user-policy --user-name "$USER" \
  --policy-arn arn:aws:iam::aws:policy/AdministratorAccess

# Pass a role to Lambda
aws lambda create-function --function-name x --runtime python3.12 \
  --role "$ROLE" --handler index.handler --zip-file fileb://code.zip

# Assume a role
aws sts assume-role --role-arn "$ROLE" --role-session-name test
```

GCP:

```bash
gcloud projects get-iam-policy "$PROJECT"
gcloud iam service-accounts keys create key.json --iam-account "$SA"
gcloud auth activate-service-account --key-file key.json
```

Azure:

```bash
az role assignment list --assignee "$ID"
az role assignment create --assignee "$ID" --role Owner --scope /subscriptions/$SUB
```

## Deployment Matrix

| Cloud | Escalation primitive | Notes |
| --- | --- | --- |
| AWS | IAM write + PassRole | The largest public privesc list |
| GCP | setIamPolicy, actAs | Project-level often |
| Azure | roleAssignments/write | Subscription or resource group |
| Kubernetes | RBAC bind/escalate | ClusterRole binding |
| CI | OIDC trust | A broad `sub` claim |

## Proof Minimum

A triager accepts this class only with:

1. The caller's identity and the exact permission.
2. A control action that is denied.
3. The escalation edge: the policy change, the role assumption, or the key.
4. The new identity or permission, and one action it enables.
5. The audit log entry, if available.
6. The environment and the blast radius.

A policy simulator result is a lead; an actual new permission is proof.

## False-Positive Traps

- **The permission is denied by SCP.** The simulator may allow it; the SCP
  denies it. Test the real call.
- **The boundary blocks it.** A permissions boundary caps the new policy.
- **The role trust rejects you.** `sts:AssumeRole` fails even with
  `iam:PassRole`.
- **The key is already rotated.** A created key may be disabled.
- **The account is a sandbox.** A test account with no data is low impact.
- **The policy is read-only.** `iam:Get*` is not escalation.

## Impact Ceiling

This class reaches:

- Full account admin.
- Cross-account access through a role.
- Persistent access through a new key or user.
- Compute execution as a privileged role.
- Data exfiltration from every service the role can read.

It is often the highest-severity cloud finding; the account is the ceiling.

Blast radius:

- A single-account role reaches that account.
- A cross-account role reaches another tenant or production.
- A CI role reaches every deployment.
- A key is persistent after the session ends.
- A trust policy change affects every principal in the account.
- A new access key is persistent and may outlive the incident response.
- A role assumption can be repeated until the trust policy changes.

## Chains

- **PassRole -> Lambda -> admin.** Create a function with an admin role, run
  it, and use the credentials.
- **CreateAccessKey -> persistence.** Mint a key for another user, then use
  it after the original session ends.
- **UpdateAssumeRolePolicy -> assume.** Add your principal to the trust
  policy, then assume.
- **SSM -> instance role.** Run a command on an instance with a role.
- **CI OIDC -> deploy role.** A broad `sub` claim lets any branch assume the
  deploy role.

## Disclosed Anchors

- CWE-269: Improper Privilege Management.
- CWE-732: Incorrect Permission Assignment for Critical Resource.
- CWE-862: Missing Authorization.
- AWS IAM privilege escalation research (Rhino Security Labs): the primitive
  list.
- Pacu, PMapper, and enumerate-iam: the standard tooling.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **SCP.** The organization denies the action.
- **Boundary.** The new policy is capped.
- **Trust policy.** The role does not trust your principal.
- **MFA.** A sensitive action requires MFA.
- **Approval.** A change requires a ticket or a second approver.
- **Audit.** CloudTrail alerts on IAM writes.
- **Policy simulator.** The simulation allows it but the real call is denied
  by a condition.
- **Organization.** The account is in an organization with a deny SCP.
- **Condition.** The policy requires `aws:SourceArn` or MFA.
- **Approval.** A second approver is required for IAM changes.
- **Session policy.** The assumed session is scoped down.
- **Deny list.** An explicit deny overrides every allow.
- **Resource policy.** The target role does not trust the new principal.
- **Hard deny.** An SCP denies `iam:*` for the workload account.
- **Organization guardrail.** A control policy blocks policy changes.
- **Alerting.** A real-time alert disables the key before the edge is used.

## When Not to Use

- The caller has only read permissions.
- The account is a sandbox with no data.
- The program excludes cloud or IAM testing.
- The only role is a test role with no permissions.
- The escalation requires an out-of-scope account.

## Tooling and Lab Setup

```bash
# Enumerate the caller
aws sts get-caller-identity
aws iam list-attached-user-policies --user-name "$USER"

# Enumerate permissions
enumerate-iam --access-key "$AK" --secret-key "$SK"

# Graph the account
pmapper graph create
pmapper query "who can do iam:CreatePolicyVersion"

# Scan the account
scoutsuite aws --profile test
```

Use a dedicated test account with a low-privilege user. Do not run Pacu
exploits against production.

## Detection Details

Look for:

- A policy version with `Action: *` or `Resource: *`.
- `iam:PassRole` followed by a compute creation.
- `sts:AssumeRole` from a new principal or a new IP.
- A new access key for an existing user.
- A login profile change for another user.
- A role trust policy change.
- A policy version with a new `Action: *` statement.
- A compute resource created with a role it never used before.
- A policy attached to a user outside the normal deploy window.
- A new role with `Action: *` created by a CI job.
- A key used from a new region or a new ASN.
- A role assumption from a CI runner with a broad OIDC claim.
- A policy version created outside the deploy pipeline.
- A role trust policy that names a whole account instead of a principal.
- A policy change made by a human outside change management.

Correlate the API call with the caller's normal baseline. A support user who
suddenly calls IAM is a signal even if the call is allowed.

## Detection Engineering

- CloudTrail `CreatePolicyVersion`, `AttachUserPolicy`, `CreateAccessKey`,
  `UpdateAssumeRolePolicy`, `PassRole` events.
- A role assumption from a new principal or a new IP.
- A Lambda or VM launched with a privileged role.
- A policy version with `Action: *`.
- A key created for a user who did not request it.

## Remediation

- Remove IAM write permissions from workloads; use a deployment role.
- Use permissions boundaries and SCPs.
- Require MFA for sensitive IAM actions.
- Restrict `iam:PassRole` with a condition on the role.
- Alert on IAM writes and role assumptions.
- Rotate keys and review access after an incident.
- Use a permission boundary on every workload role.
- Restrict `iam:PassRole` to a named role; use a condition.
- Require MFA for human IAM actions.
- Use a deployment role with a narrow `PassRole` list.
- Review CloudTrail for IAM writes weekly.

## Case Shapes

- **CI runner.** A GitHub Actions OIDC role trusts `repo:*`; any branch can
  assume the deploy role.
- **Lambda.** A function role has `iam:CreatePolicyVersion`; a code update
  escalates.
- **Support user.** A support account can reset a password for an admin; the
  reset is the escalation.
- **Cross-account.** A role trusts an entire account; any principal in it can
  assume the role.
- **Terraform apply.** A CI role can create IAM resources; a PR changes the
  policy to admin.
- **SSO permission set.** A permission set has `AdministratorAccess` and is
  assigned to a large group.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| SCP denies IAM | Use PassRole + compute | The compute role is not IAM |
| Boundary on user | Create a new role without the boundary | If allowed |
| MFA on IAM | Use a role assumption | Different API |
| Trust policy | Update the trust policy | If allowed |
| Key rotation | Create a new key | If allowed |

## Operator Checklist

1. Identify the caller and its policies.
2. Enumerate IAM and compute permissions.
3. Map one escalation edge; do not chain in production.
4. Prove the edge with the smallest action.
5. Record the identity, the permission, and the new access.
6. Stop before data exfiltration.
7. Record the audit event if the provider returns it.
8. Check the SCP and boundary before claiming the edge.
9. Record the policy diff and the new identity.
10. Stop before data access.
11. Record the time and the caller ARN.
12. Check the deny list and the trust policy.
