---
name: aws-lambda
category: technologies
description: "AWS Lambda attack surface: function URL auth, IAM role scope, env secrets, layer trust"
depends_on: []
---

# AWS Lambda

Lambda is the compute plane behind API Gateway, Function URLs, S3 events, and event-driven jobs. The useful questions are who can invoke a function without IAM, what the execution role can reach, and whether secrets or layers cross a trust boundary.

## When to Use

- The target fingerprints as AWS Lambda and you can reach the relevant endpoint with an authorized identity.
- You need a class-specific test plan, not a version banner: every claim below ends in a concrete observation or a kill.

## Version Fingerprint

- `x-amzn-requestid`, `x-amz-apigw-id`, or a host ending in `.lambda-url.<region>.on.aws`.
- API Gateway `401`/`403` JSON such as `{"message":"Forbidden"}` or `{"message":"Missing Authentication Token"}`.
- Runtime Interface Emulator response `2015-03-31` when a container image is exposed directly.
- Function URL response headers and `x-amz-*` identifiers; do not treat a generic `Server` header as proof.

A banner or asset name is **not** proof of a vulnerable version. Record the exact version and the file/header that disclosed it, then check current advisories for that version.

## High-Value Tests

### 1. Function URL without IAM

Request the function URL with no `Authorization` header and compare with a signed/authorized request.

```bash
curl -i https://<url-id>.lambda-url.<region>.on.aws/
```

A `200` with function output proves public invocation. A `403` with `{"Message":"Forbidden"}` is the expected auth control; do not report it as a finding.

### 2. API Gateway route auth type

Find routes from the JS bundle or API docs and test each without a token. Distinguish `AWS_IAM`, `NONE`, and authorizer-backed routes. A route that returns data without a token is the finding; a route that returns `Missing Authentication Token` is not.

```http
GET /api/orders HTTP/1.1
Host: <api-id>.execute-api.<region>.amazonaws.com
```

Repeat with a low-privileged token to establish the negative control.

### 3. Execution-role blast radius

Only after you have credentials from an authorized SSRF, leaked environment, or test identity, enumerate allowed actions with `aws sts get-caller-identity` and a read-only policy simulation. Do not brute-force IAM actions. Prove one concrete read or write that the role should not have (for example, reading another bucket) and capture the policy statement that grants it.

### 4. Environment and layer exposure

Look for secrets in error traces, `/proc/self/environ` via a proven code-execution primitive, or public layers. A public layer is only a finding if the function consumes it without integrity verification and you can show a modified layer would execute. A secret-looking environment variable must be validated with a read-only call, never by using it for destructive access.

### 5. Host-header trust behind API Gateway

Send a forged `Host` or `X-Forwarded-Host` to a route that builds redirects or absolute URLs. Prove the response uses the attacker-controlled host in a security-relevant way (password-reset link, redirect, cache key). A reflected host in a debug header is not enough.

## Proof and Negative Control

Show an unauthenticated invocation returning function output, or an authenticated low-privilege identity performing an action outside its intended role. Capture the request, response, identity, and the exact IAM action/resource. The negative control is the same request with no credentials (for the auth finding) or with a scoped-down role (for the role finding).

Do not report a function URL or an IAM role name as a finding. The consequence must be invocation, data access, or privilege movement.

## False Positives / Kill Criteria

- Function URLs are intentionally public for webhooks or public APIs; check the program's design before calling it a bug.
- A `403` from API Gateway, WAF, or the function's own auth layer is a control working, not a bypass.
- An over-broad role name (`Admin`, `FullAccess`) is not proof; the attached policy and a successful action are.
- A version banner or runtime identifier alone is an observation.

## Impact Ceiling

Highest: unauthenticated invocation of a function that reads or mutates sensitive data, or role credentials that reach another account's resources. Medium: cross-tenant function invocation or secret disclosure with a demonstrated read. Low/observation: public function URL, layer name, or runtime disclosure without consequence. DoS is out of scope unless the program explicitly allows it.

## Exit Criteria

- Record the exact request/response pair and the identity used.
- State the demonstrated consequence in one sentence; if it is only "version disclosed" or "endpoint exists", kill it or downgrade to an observation.
- Re-run the same test with a lower-privileged or unauthenticated identity as the negative control.
- Stop after the first proven consequence; do not enumerate unrelated data to inflate impact.

## Related Skills

`aws`, `ssrf`, `api-security`, `information-disclosure`
