---
name: iac-misconfiguration
category: vulnerabilities
aliases: ["iac", "terraform_misconfig", "cloudformation_misconfig", "helm_misconfig"]
description: Terraform, CloudFormation, Helm, and Kubernetes misconfigurations that reach production
depends_on: []
---

# Infrastructure-as-Code Misconfiguration

IaC is the source of the cloud. A public bucket, an open security group, an
IAM wildcard, or a privileged container is a line of code that becomes a
production resource. The finding is the deployed resource, not the scanner
alert; the code is the map.

## When This Applies

Use this file when any of these are true:

- The target has a Terraform, CloudFormation, Pulumi, Helm, or Kustomize repo.
- A Kubernetes manifest is deployed from a chart.
- A CI/CD pipeline runs `terraform apply` or `kubectl apply`.
- A state file, a plan file, or a template is exposed.
- A resource is public, open to the internet, or over-privileged.
- A container runs as root or mounts the host.

## Mechanics and Parser Model

IaC layers:

| Layer | Example | Risk |
| --- | --- | --- |
| Provider resource | `aws_s3_bucket` | Public ACL, no encryption |
| Module | `terraform-aws-modules/s3-bucket` | Defaults changed |
| Variables | `var.public` | A default flips exposure |
| State | `terraform.tfstate` | Secrets and resource IDs |
| Plan | `tfplan` | The exact change |
| Chart | `values.yaml` | Image, service type, security context |
| Manifest | `deployment.yaml` | Privileged, hostPath, capabilities |

A plan is the bridge between code and the account. `terraform plan` shows the
change; a public bucket in the plan is a finding if it is applied. The state
contains the current values and often secrets.

Common misconfigurations:

- S3 bucket with a public ACL or a policy that allows `*`.
- Security group with `0.0.0.0/0` on 22, 3389, 5432, or 6379.
- IAM policy with `Action: "*"` and `Resource: "*"`.
- RDS publicly accessible, no encryption, no backup.
- Kubernetes pod with `privileged: true`, `hostPath: /`, or `hostNetwork`.
- Service type `LoadBalancer` with no auth.
- Image tag `latest` or an unsigned image.
- Secrets in env, state, or a ConfigMap.
- No network policy; all pods can talk to all pods.
- CI applies on a pull request without approval.

State and plan:

- The state file records the deployed values and often secrets.
- A plan shows what will change; a plan with a public bucket is a finding if
  applied.
- Drift between state and the cloud means a manual change; check both.
- A remote backend may be readable by a broader group than the repo.

A scanner reads code; the plan reads the change; the cloud reads reality. A
finding should name which of the three you used.

## Target Signals

- A repo with `.tf`, `.yaml`, `Chart.yaml`, or a CloudFormation template.
- A state file or a plan artifact in CI.
- A public bucket name in a response or a DNS record.
- A Kubernetes API or a dashboard reachable.
- A CI job with `apply` permissions.
- A security group or a load balancer with an open port.
- A container image from an untrusted registry.

## Probes

Use the repository and a read-only cloud account. Do not apply changes.

| Probe | Source | Control | What it proves |
| --- | --- | --- | --- |
| Public bucket | `aws_s3_bucket_acl` | private ACL | The bucket is public |
| Open SG | `ingress` 0.0.0.0/0 | restricted CIDR | The port is open |
| IAM wildcard | `Action: "*"` | scoped action | The role is admin |
| Public DB | `publicly_accessible` | private | The database is exposed |
| Privileged pod | `securityContext` | restricted | The pod is root |
| HostPath | `hostPath: /` | no hostPath | The host is mounted |
| Latest tag | `image: app:latest` | pinned digest | The image is mutable |
| Secret in env | `env` value | secretRef | The secret is in the manifest |
| No network policy | namespace | a policy | All pods communicate |
| Public state | backend config | private backend | The state is readable |
| Mutable image | `tag: latest` | digest | The image can change |

A scanner hit is a lead. The proof is the deployed resource.

Test plan:

1. Identify the repo, the pipeline, and the account.
2. Run the scanner and the plan.
3. Check the deployed resource with a read-only API.
4. Compare the plan with the state; note drift.
5. Prove one exposure; do not apply a change.
6. Record the resource ID and the account.

## Payload Variants

Terraform:

```hcl
resource "aws_s3_bucket" "public" {
  bucket = "example-public"
  acl    = "public-read"
}

resource "aws_security_group_rule" "ssh" {
  type        = "ingress"
  from_port   = 22
  to_port     = 22
  protocol    = "tcp"
  cidr_blocks = ["0.0.0.0/0"]
}

resource "aws_iam_policy" "admin" {
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "*", Resource = "*" }]
  })
}
```

Kubernetes:

```yaml
securityContext:
  privileged: true
volumeMounts:
  - mountPath: /host
    name: host
volumes:
  - name: host
    hostPath:
      path: /
```

```yaml
service:
  type: LoadBalancer
image:
  tag: latest
```

CloudFormation:

```yaml
PublicAccessBlockConfiguration:
  BlockPublicAcls: false
  BlockPublicPolicy: false
```

## Deployment Matrix

| Tool | Default | Practical difference |
| --- | --- | --- |
| Terraform | Provider defaults | A module may change them |
| CloudFormation | Resource defaults | A parameter can expose |
| Helm | Chart defaults | `values.yaml` overrides |
| Kustomize | Base plus overlay | The overlay may expose |
| Pulumi | Code defaults | A variable can flip |
| Docker Compose | Ports and env | A public port |

## Proof Minimum

A triager accepts this class only with:

1. The code or the deployed resource.
2. The actual state: the bucket policy, the SG rule, the pod spec.
3. A control resource with the secure setting.
4. The environment and the account.
5. The impact: public data, open port, admin role, host access.
6. For a scanner hit, the deployed evidence, not just the alert.

A repo line is a lead; the deployed resource is proof.

## False-Positive Traps

- **The code is not applied.** A vulnerable module in a repo may not be
  deployed.
- **The provider blocks it.** An organization policy or an SCP prevents the
  public setting.
- **The bucket is intentionally public.** A static site bucket is public by
  design; the data is not sensitive.
- **The port is open but filtered.** A security group allows it; a NACL or a
  firewall blocks it.
- **The pod is privileged in a test namespace.** A test cluster is lower.
- **The scanner is wrong.** A rule may not understand a module default.

## Impact Ceiling

This class reaches:

- Public data exposure.
- Network access to internal services.
- Admin cloud access.
- Host access from a container.
- Supply chain through a mutable image.

It does not always reach RCE. A privileged pod or an admin role is the chain;
prove the host or the data access.

Severity depends on the resource and the data. A public static site is low; a
public bucket with PII is high; an admin role or a host mount is critical.

A public bucket is the most common bounty finding. Check the object list, not
just the bucket ACL; a bucket can be private but a prefix can be public via a
policy.

An open port is only a finding if the service is reachable and has no auth.
A database port with TLS and a strong password is lower than an unauthenticated
Redis. Check the service, not just the port.

## Chains

- **Public bucket -> data leak.** Read the bucket, then find PII.
- **Open SG -> database.** Connect to the exposed port, then dump.
- **Admin role -> account takeover.** Use the role to create a key.
- **Privileged pod -> host.** Mount the host, read the kubelet credentials.
- **Latest tag -> supply chain.** Push a malicious image, wait for a pull.

## Disclosed Anchors

- CWE-1188: Insecure Default Initialization of Resource.
- CWE-732: Incorrect Permission Assignment for Critical Resource.
- CWE-284: Improper Access Control.
- OWASP Kubernetes Security Cheat Sheet.
- CIS Benchmarks for AWS, Kubernetes, and Terraform.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Not applied.** The code is a branch, not production.
- **Policy.** An SCP or an admission controller blocks the resource.
- **Private subnet.** The resource is not reachable from the internet.
- **Encryption.** The data is encrypted and the key is separate.
- **Approval.** The change requires a review that rejects it.
- **Runtime.** The pod is privileged but the node is isolated.
- **State drift.** The code is fixed but the deployed resource is still
  public.
- **Policy as code.** A guardrail rejects the apply.
- **Account block.** S3 public access block overrides the bucket ACL.
- **VPC.** The resource is in a private subnet with no route.
- **NACL.** The subnet NACL blocks the port even when the SG allows it.
- **Admission.** A Kubernetes admission controller rejects the pod.
- **Policy gate.** A plan gate blocks the change before apply.
- **Backup.** The public bucket contains only backups with no sensitive
  data.
- **No deploy.** The branch is not merged or applied.
- **Object-level block.** The bucket blocks public objects despite the ACL.
- **Auth proxy.** The service is behind an identity-aware proxy.
- **Private link.** The service is reachable only through a private link.
- **Encryption.** The bucket is public but the objects are encrypted with a
  key the caller lacks.

## When Not to Use

- The repo is a demo with no deploy.
- The resource is intentionally public and the data is public.
- The program excludes infrastructure or cloud testing.
- The environment is a sandbox with no data.
- The only finding is a scanner warning with no deployed resource.

## Tooling Details

```bash
# Terraform plan and scan
terraform plan -out tfplan
terraform show -json tfplan | jq '.resource_changes[]'
tfsec .
checkov -d . --framework terraform

# Kubernetes
kubectl get pod -A -o json | jq '.items[] | select(.spec.containers[].securityContext.privileged==true)'
kubectl get svc -A -o wide
trivy k8s --report summary cluster

# CloudFormation
cfn-lint template.yaml
```

A plan JSON is easier to diff than a HCL file. Scan the plan when the repo
uses modules.

A scanner's severity is not the finding's severity. A public bucket with no
objects is lower than an open database with rows. Check the data.

## Tooling and Lab Setup

```bash
# Terraform
terraform init
terraform validate
terraform plan
tfsec .
checkov -d .

# Kubernetes
kubectl get pods -A -o yaml
kube-score score deployment.yaml
trivy config .

# CloudFormation
cfn-lint template.yaml
```

Use a test account and a plan, not an apply. A scanner gives you the map; the
plan gives you the change.

## Detection Engineering

- A public bucket policy change.
- A security group rule with `0.0.0.0/0`.
- A pod with `privileged: true` or a hostPath.
- An IAM policy with `*`.
- A new load balancer with no auth.
- A deploy from a branch that did not pass review.
- A plan that changes a public access setting.
- A new role with `Action: *` in the plan.
- A pod spec with a hostPath or a privileged context.
- A bucket policy that allows a principal outside the account.
- A security group rule added outside the pipeline.
- A plan with a resource that is public by default.
- A Helm release with `latest` and `LoadBalancer`.
- A bucket policy that allows a wildcard principal.
- An SG rule with a `0.0.0.0/0` CIDR.
- A public bucket in the plan but a block in the account policy.
- A security group open in code but closed by a NACL.
- A privileged pod rejected by admission.
- An object-level policy that denies the public read.
- A runtime WAF rule that blocks the exposed service.
- A resource that is public in code but never created.

## Remediation

- Use secure module defaults; override only with a reason.
- Block public access at the account level.
- Use a private subnet and a bastion or a VPN.
- Apply least privilege to every role.
- Pin images by digest and sign them.
- Enforce a pod security standard and a network policy.
- Run `plan` in CI and require review for sensitive resources.
- Store state in an encrypted backend with restricted access.
- Add a policy-as-code gate for public access and admin roles.
- Scan the plan, not just the source.
- Pin module versions and review their defaults.
- Encrypt state and restrict the backend.

## Case Shapes

- **Static site bucket.** A bucket is public for a site, but the same bucket
  holds invoices; the prefix is the boundary.
- **Open staging SG.** A staging SG allows `0.0.0.0/0` on 5432; the database
  has production data.
- **Helm chart.** The chart defaults to `LoadBalancer` and `latest`; every
  install exposes the service.
- **CI apply.** A PR can change a policy and the pipeline applies on merge
  without a plan review.
- **Kubernetes.** A pod mounts the host and runs as root; the node's
  credentials are reachable.
- **Terraform state.** A state file in a public bucket contains database
  passwords and resource IDs.
- **Helm dependency.** A subchart defaults to a public service; the parent
  chart does not override it.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Scanner rule | A module default not scanned | Scan the plan |
| Public access block | A bucket policy that allows a principal | Account-level block |
| Network ACL | An open SG behind a permissive NACL | Check both |
| Pod security | A privileged namespace exception | Check the namespace |
| Image policy | An unsigned image from an allowed registry | Check the digest |

## Operator Checklist

1. Find the IaC repo and the deploy pipeline.
2. Run a scanner and a plan.
3. Confirm the deployed resource in the cloud.
4. Prove one exposure with a read-only request.
5. Record the account, region, and resource ID.
6. Stop; do not apply a change.
7. Record the plan diff and the deployed resource.
8. Check the object list, not just the ACL.
9. Check the service auth, not just the port.
10. Record the code, the plan, and the deployed state.
11. Check the data behind the resource.
12. Stop; do not mutate the resource.
13. Record the account, region, and resource ID.
14. Note the difference between code, plan, and state.
