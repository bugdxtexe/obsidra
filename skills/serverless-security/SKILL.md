---
name: serverless-security
category: vulnerabilities
aliases: ["serverless", "lambda_security", "cloud_function_security"]
description: Serverless function URLs, event injection, execution roles, and gateway authz gaps
depends_on: []
---

# Serverless Security

Serverless moves the perimeter: there is no host to scan, but there is an
event, a function, an execution role, and a gateway. The bugs are
authorization at the gateway, trust in the event, over-broad roles, and
secrets in the environment. The function is often reachable directly even when
the gateway looks protected.

## When This Applies

Use this file when any of these are true:

- A URL points to a function URL, API Gateway, Cloud Functions, Azure
  Functions, or a Cloudflare Worker.
- The app reacts to S3, SNS, SQS, EventBridge, Pub/Sub, or a webhook.
- A Lambda has an execution role with access to S3, DynamoDB, or Secrets
  Manager.
- The function code is deployed from a repository or a layer.
- The function reads an event field as a trusted value.
- The app has a `*.lambda-url.*.on.aws`, `*.cloudfunctions.net`, or
  `*.workers.dev` host.

## Mechanics and Parser Model

A serverless request has two perimeters:

1. **The gateway.** API Gateway, a function URL, a load balancer, or an
   identity-aware proxy. It may authenticate, authorize, rate-limit, and
   transform the request.
2. **The function.** It receives an event object and runs with an execution
   role. It may trust fields the gateway added, or fields the client supplied.

The event is untrusted input with a schema. A REST event has headers, path,
query, and body; an S3 event has a bucket and key; an SQS event has a message
body. If the function trusts `event.headers['x-user-id']` because the gateway
usually sets it, a direct function URL bypasses the gateway and sets it too.

Execution roles are the blast radius. A function that reads one table should
not have `s3:*` or `secretsmanager:*`. A compromised function with a broad
role is a cloud pivot.

Environment variables are configuration and often secrets. A function that
returns `process.env` in an error, or a debug endpoint that lists them, leaks
the role's credentials and the app's keys.

Event source matrix:

| Source | Trusted field | Attack |
| --- | --- | --- |
| API Gateway | `requestContext.authorizer` | Set the header directly |
| Function URL | none | Public or IAM |
| S3 | bucket, key | Forged key or bucket |
| SNS | message, signature | Unsigned message |
| SQS | body | Arbitrary message |
| EventBridge | detail | Forged event |
| Cron | schedule | Not attacker-controlled |

The function must validate the event shape and the source. A `requestContext`
that the gateway normally adds is not present on a direct invocation; a
function that reads it without checking is trusting the gateway that may not
have run.

Secrets deserve their own check. Environment variables are visible to the
function and often to a debug endpoint; a layer may contain a key; a build
log may print it. A secret in an env var is not automatically a finding if
the function cannot be invoked, read, or made to leak it.

## Target Signals

- `x-amzn-requestid`, `x-amz-apigw-id`, `x-amzn-trace-id`, or
  `server: cloudflare` headers.
- A function URL host or a `/prod/` API Gateway stage.
- An error page that includes a Lambda request ID or a stack trace.
- CORS `*` on a function URL.
- The function accepts an event-shaped body (S3, SNS, SQS).
- A repository or a layer name in an error.
- The same path works with and without an API key.

## Probes

Use a test function or a staging stage. Do not invoke a production function
with a destructive event.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Direct function URL | call the function host, no API key | gateway path | The function is public |
| Gateway bypass | call the origin/stage directly | gateway with auth | Auth lives only at the gateway |
| Header trust | set `x-user-id: victim` | no header | The function trusts a client header |
| Event injection | send an S3/SQS-shaped body | normal JSON | The function processes attacker events |
| Path traversal | `?key=../other` | own key | The event key is not scoped |
| Env leak | trigger an error with debug | normal error | Secrets are in the response |
| Role scope | use the function to read another bucket | own bucket | The execution role is broad |
| Cold start | time a first request | warm request | Timing leaks deployment details |
| Secret in env | error or debug endpoint | normal error | The environment is exposed |

A function that returns 200 to a direct call is not proof by itself. Show the
data or the action the gateway was supposed to protect.

Test plan:

1. Call the gateway path with a valid token; record the response.
2. Call the function URL directly; compare.
3. Set the gateway's identity header; check whether the function trusts it.
4. Send one forged event in a test stage.
5. Read the execution role or env if the function exposes them.
6. Stop at one protected action; do not invoke destructive events.

## Payload Variants

```http
POST /prod/function HTTP/1.1
Host: abc.lambda-url.us-east-1.on.aws
Content-Type: application/json

{"path":"/admin","httpMethod":"GET","headers":{"x-user-id":"admin"}}
```

```json
{"Records":[{"s3":{"bucket":{"name":"victim"},"object":{"key":"../secret"}}}]}
```

```json
{"Records":[{"body":"{\"action\":\"refund\",\"amount\":100}"}]}
```

```text
GET /?key=../../other-tenant/file
GET /?bucket=victim&key=secret
```

## Deployment Matrix

| Stack | Gateway | Practical difference |
| --- | --- | --- |
| AWS Lambda function URL | Built-in | `AuthType: NONE` is public |
| API Gateway | REST/HTTP API | Authorizer may be route-specific |
| GCP Cloud Functions | IAM or public | `allUsers` invoker is public |
| Azure Functions | Function key | Keys are shared secrets |
| Cloudflare Workers | Routes | Auth is code, not platform |
| Vercel / Netlify | Edge | Preview URLs may be public |
| S3 event | Bucket notification | The event can be forged if the bucket is writable |

## Proof Minimum

A triager accepts this class only with:

1. The exact request and the function host.
2. The gateway path and the direct path, with the auth difference.
3. The data or action the function performed.
4. The event field that was trusted.
5. The execution role or secret exposed, if relevant.
6. The environment and whether the action was destructive.

A direct 200 is not proof. Show the protected data or the mutation.

## False-Positive Traps

- **The function is public by design.** A public webhook or a status endpoint
  is not a bug; the protected action is.
- **The gateway authorizer runs on the function URL too.** A 401 is the
  control.
- **The event is signed.** SNS/S3 events may have a signature; a forged event
  is rejected.
- **The role is scoped.** A read-only role on one bucket limits the pivot.
- **The error is generic.** A stack trace in a test stage may not reflect
  production.
- **The test function is a stub.** A mock with no data is not a finding.

## Impact Ceiling

This class reaches:

- Unauthenticated function invocation.
- Cross-tenant data through a broad role.
- Event injection into downstream queues or buckets.
- Secret exposure through env or errors.
- Cloud pivot through the execution role.

It does not reach host-level access by itself. A function with a shell or a
layer vulnerability is a chain; prove the code execution separately.

Severity depends on the role and the data. A public status function is low; a
public function with a role that reads a production bucket is high; a role
that can write IAM or secrets is critical.

A secret is only a finding if it is live and the caller can use it. Redact the
value in the report and show the API call that proves access. An expired key
is a hygiene issue, not a critical finding.

## Chains

- **Public function -> role -> data.** Invoke the function, read another
  bucket with the role.
- **Header trust -> admin action.** Set the gateway header and perform an
  admin operation.
- **Event injection -> queue poisoning.** Forge an SQS/SNS event that another
  function consumes.
- **Env leak -> cloud pivot.** Read a key, then use it against the account.
- **Path traversal -> object read.** Use the event key to escape the prefix.

## Disclosed Anchors

- OWASP Serverless Top 10: function event injection, over-privileged roles,
  insecure secrets.
- CWE-862: Missing Authorization.
- CWE-441: Confused Deputy.
- AWS Lambda security documentation: function URLs and execution roles.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Authorizer on every route.** The direct call is also protected.
- **IAM invoker.** The function requires an identity token.
- **Event signature.** The forged event is rejected.
- **Role scope.** The role can only read its own bucket.
- **Network egress.** The function cannot reach the metadata service or the
  internet.
- **WAF.** The gateway blocks the payload before the function sees it.
- **Event validation.** The function checks the source ARN or a signature.
- **Resource policy.** The bucket or queue denies the role.
- **VPC egress.** The function cannot reach the metadata service or the
  internet.
- **Secret rotation.** The leaked key is already rotated; the finding is the
  exposure window.
- **Stage isolation.** A dev stage is public by design; production may be
  protected.
- **Function version.** An old version may be public while the current one
  is not.

## When Not to Use

- The function is public and the data is public.
- The gateway authorizer covers the function URL and the control passes.
- The program excludes cloud or serverless testing.
- The only function is a health check or a stub.
- The event source is not reachable from the test scope.
- The function URL requires IAM auth and the test identity is not authorized.
- The role is scoped to one resource the caller already owns.
- The function returns no data and performs no action.
- The execution role has no permissions beyond the caller's own.

## Detection Engineering

- A function URL called without an API key.
- A gateway route that bypasses the authorizer.
- A forged S3/SQS event in a test stage.
- An execution role that reads another bucket.
- An env leak in an error.
- A cold-start timing difference.

## Remediation

- Require auth on the function URL and the gateway.
- Validate the event source and the signature.
- Scope the execution role to one resource.
- Use a secret manager, not env.
- Add a direct-invocation test.
- Add an event-validation test.

## Tooling and Lab

```bash
curl https://abc.lambda-url.us-east-1.on.aws/
curl https://api.example.com/prod/function
```

Use a test stage and a test role.

## Case Shapes

- **Function URL.** `AuthType: NONE` exposes the function.
- **Gateway.** The authorizer is on one route, not the function URL.
- **Header trust.** The function trusts `x-user-id`.
- **Event.** A forged SQS message triggers a refund.
- **Role.** The function reads a production bucket.

## Operator Checklist

1. Find the function URL and the gateway.
2. Call both with and without auth.
3. Set the identity header.
4. Send one forged event in a test stage.
5. Record the data or action.
6. Stop at one proof.

## Variant Notes

- **Public by design.** A webhook is public; the protected action is not.
- **Authorizer.** A 401 is the control.
- **Signature.** A forged event is rejected.
- **Role.** A scoped role is the control.
- **Env.** A secret is a finding if live.

## Evidence Details

- The request and the host.
- The gateway and the direct path.
- The data or action.
- The event field.
- The role and secret.

## Event Review

- Which event source? API, S3, SQS, SNS, cron.
- Does the function validate the source?
- Does it trust a gateway header?
- Does it validate the event shape?
- Does it check the object key?
- Does it check the bucket?

## Role Review

- What can the execution role read?
- What can it write?
- Can it assume another role?
- Can it read secrets?
- Is the role shared across functions?

## Final Checks

- The function URL is protected.
- The gateway authorizer covers it.
- The event is validated.
- The role is scoped.
- The secret is not in env.

## Remediation Examples

```yaml
# Function URL auth
AuthType: AWS_IAM
```

```yaml
# Scoped role
Policies:
  - S3ReadOnly: arn:aws:iam::aws:policy/.../bucket
```

## Lab Notes

Use a test stage and a test role. Call the function URL and the gateway path.

## Field Notes

- A public webhook is not a finding.
- A 401 is the control.
- A scoped role is the control.
- A secret in env is a finding if live.
- An event signature is a control.

## Limits

- One protected action is enough.
- One role read is enough.
- One secret is enough.

## Final Checklist

- The function URL is protected.
- The gateway authorizer covers it.
- The event is validated.
- The role is scoped.
- The secret is not in env.
- The direct path is tested.
- The forged event is tested.

## Evidence

- The request and the host.
- The gateway and the direct path.
- The data or action.
- The event field.
- The role and secret.
- A public webhook is not a finding.
- A 401 is the control.
- A scoped role is the control.
- A secret is a finding if live.
- An event signature is a control.
- A direct path is the test.
- A forged event is the test.
- A role read is the impact.
- A public webhook is not a finding.
- A 401 is the control.
- A scoped role is the control.
- A secret is a finding if live.
- A public webhook is not a finding.
- A 401 is the control.
- A public webhook is not a finding.
- A 401 is the control.
