---
name: grpc-vulnerabilities
category: vulnerabilities
aliases: ["grpc", "grpc-web", "protobuf"]
description: gRPC and gRPC-Web authorization, reflection, metadata trust, and streaming abuse
depends_on: []
---

# gRPC Security

gRPC is HTTP/2 plus protobuf plus a method path. The protocol changes how you
enumerate and how you authenticate, but the security questions are familiar:
which methods exist, who may call them, what metadata is trusted, and what a
stream lets you do that a single request does not.

## Tooling Reality (this image)

`grpcurl`, `grpcui` and `protoc` are NOT installed in this image (no apt package, no
`go install` in the build, no pip). Treat every `grpcurl` line below as an
operator-environment command: the release binary on an operator host, or
`go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest` where the Go
toolchain exists. The shipped path is:

- `traffic_search`/`traffic_get` for the `/package.Service/Method` method inventory,
  the `grpc-status`/`grpc-message` trailers and the `content-type: application/grpc*`
  headers. A gateway path in a recorded flow is the cheapest enumeration.
- Schema-less decode of a captured frame with Python: 5-byte gRPC frame header
  (compression flag + 4-byte big-endian length), then protobuf varints and tags
  `(field_number << 3) | wire_type`. The procedure is owned by
  `client-protocol-reversing`; this file does not restate it.

If neither the binary nor any schema is available, record
`blocked: no grpcurl/protoc and no schema` rather than leaving the class untested
silently.

## When This Applies

Use this file when any of these are true:

- The target exposes `content-type: application/grpc`,
  `application/grpc-web`, or `application/grpc-web+proto`.
- A mobile or SPA client talks to a backend through a gRPC gateway.
- The service has a reflection endpoint or a public `.proto` file.
- An API gateway proxies gRPC-Web to a backend that assumes the gateway
  authenticated the caller.
- A microservice accepts metadata such as `x-user-id`, `x-tenant-id`, or
  `authorization` and trusts it.

## Mechanics and Parser Model

A gRPC call is an HTTP/2 POST to:

```text
/package.Service/Method
```

The body is a length-prefixed protobuf message. Metadata is HTTP/2 headers.
Status is carried in `grpc-status` and `grpc-message` trailers, not only in the
HTTP status. Streaming methods keep the request or response open:

- Unary: one request, one response.
- Server streaming: one request, many responses.
- Client streaming: many requests, one response.
- Bidirectional: both sides stream.

Three trust boundaries matter:

1. **Transport.** TLS or mTLS. A gateway may terminate TLS and forward plain
   gRPC internally.
2. **Application auth.** An interceptor checks a token or a metadata claim.
   The backend must not assume the gateway already did it.
3. **Message authz.** The method checks the caller, and the object ID in the
   protobuf belongs to that caller. This is BOLA/BFLA in protobuf clothing.

Reflection (`grpc.reflection.v1alpha.ServerReflection`) returns the service
and method descriptors. If it is enabled without auth, enumeration is free.
If it is disabled, a leaked `.proto`, a mobile app, or a gRPC-Web bundle
still gives you the schema.

Status codes are part of the oracle:

| Code | Name | What it usually means |
| --- | --- | --- |
| 0 | OK | The call ran |
| 7 | PermissionDenied | Auth passed, role or object check failed |
| 12 | Unimplemented | The method or reflection is absent |
| 13 | Internal | The request reached code and failed |
| 16 | Unauthenticated | The interceptor rejected the caller |

A `PermissionDenied` from a user token is more interesting than an
`Unauthenticated`; it means the method exists and the caller reached the
authorization check. A `12` on reflection is not proof that the service is
small; try the leaked schema.

## Target Signals

- Response headers contain `grpc-status`, `grpc-message`, or
  `content-type: application/grpc`.
- The server advertises HTTP/2 (`h2`) and responds to a POST with a binary
  body.
- A gateway path such as `/api/grpc/...` or a `grpc-web` content type appears
  in the SPA bundle.
- Error messages name a service, method, or protobuf field.
- The mobile app contains `.proto` strings or generated classes.
- Reflection responds to `grpcurl -plaintext host:443 list` (operator-install
  only; without grpcurl, the reflection method path shows up in recorded
  traffic as `grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo`).
- The gateway forwards `grpc-status` in a trailer while the HTTP status is
  200; a client that only checks HTTP will miss every error.
- The service returns `Unimplemented` for reflection but `PermissionDenied`
  for a guessed method. That difference is the enumeration oracle.

## Probes

Use `grpcurl` or `grpcui` for reflection and unary calls when an operator host
has them; neither is installed in this image, so start from recorded traffic
plus the schema-less decoder (see Tooling Reality). Keep a control call with a
valid token for the same method.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Reflection | `grpcurl -plaintext host:port list` | same with TLS | The schema is exposed without auth |
| Method inventory | `grpcurl host:port list package.Service` | no reflection | Methods are enumerable from a leaked proto |
| Unauthenticated call | call a method with no metadata | same with token | The interceptor is missing |
| Per-method authz | call an admin method as a user | call a user method | The method checks authentication but not role |
| Object authz | call `GetUser` with another user's id | own id | BOLA in protobuf |
| Metadata trust | set `x-user-id: victim` | omit header | The backend trusts a gateway header |
| Streaming abuse | open a server stream and count events | unary equivalent | The stream leaks more than the unary call |
| Deadline | set `grpc-timeout: 1n` | normal timeout | Deadline handling leaks or drops work |
| gRPC-Web proxy | POST to the web path with `application/grpc-web+proto` | native gRPC | The proxy applies different auth |

A method can be authenticated but not authorized. Test both: the first is a
missing interceptor, the second is a missing object or role check.

## Payload Variants

Tooling:

```bash
grpcurl -plaintext target:50051 list
grpcurl -plaintext target:50051 list package.Service
grpcurl -plaintext target:50051 describe package.Service.Method
grpcurl -plaintext -d '{"id":"1"}' target:50051 package.Service/GetUser
grpcurl -H 'authorization: Bearer <token>' -d @ target:50051 package.Service/Method
grpcui -plaintext target:50051
evans --host target --port 50051 repl
```

Metadata variants:

```text
authorization: Bearer <token>
x-user-id: victim
x-tenant-id: other-tenant
x-forwarded-user: admin
x-api-key: <leaked key>
grpc-timeout: 1n
te: trailers
```

Message variants:

- Object IDs as strings, integers, and bytes; protobuf JSON accepts all three.
- Repeated fields with one valid and one victim ID.
- `oneof` variants that hit a different code path.
- Empty message versus omitted field; defaults can bypass validation.
- Unknown fields preserved by the server; a proxy may trust them.
- Large repeated fields for resource limits; keep the budget small.

Streaming variants:

- Send a client stream with no messages and hold it open.
- Send alternating valid and invalid messages; some servers process the valid
  prefix before failing.
- Reconnect with the same stream ID or resume token.
- Use a server stream to enumerate events across tenants.

## Deployment Matrix

| Stack | Behavior | Practical difference |
| --- | --- | --- |
| Go `grpc-go` | Interceptors per server | Missing `UnaryInterceptor` is a common unauth path |
| Java gRPC | `ServerInterceptor` | Reflection service is separate; check both |
| Python `grpcio` | Interceptors and `add_insecure_port(...)` | Insecure port may be internal-only |
| Node `@grpc/grpc-js` | Interceptors | Gateway may add metadata the backend trusts |
| Envoy gRPC-Web | Translates web to gRPC | Auth can be enforced at the edge only |
| grpc-gateway | REST to gRPC | REST auth and gRPC auth can drift |
| mTLS mesh | Identity from the sidecar | A direct pod call may skip the mesh |
| Cloud run / API Gateway | Managed gRPC | Health and reflection may be public by default |
| Istio / Linkerd | Sidecar identity | Direct pod access may bypass mTLS policy |
| Kong / Tyk | gRPC proxy | Auth plugin may apply only to REST routes |

Check whether reflection is exposed on the same port as the service. A
separate admin port is still reachable if the network allows it.

## Proof Minimum

A triager accepts this class only with:

1. The exact method path and the request message.
2. A control call with a valid token or the caller's own object.
3. The response message containing another principal's data, or an admin
   action performed by a non-admin.
4. For reflection, the service list and one method descriptor; reflection
   alone is usually informational unless it exposes an internal service.
5. For metadata trust, the proxy request that sets the header and the backend
   response that acts on it.
6. For streaming, the event that the unary call does not return.

A screenshot of grpcurl output is acceptable if it includes the method and the
response; a raw transcript is better.

## False-Positive Traps

- **Health and reflection are public by design.** A public
  `grpc.health.v1.Health/Check` is not a finding. A public reflection service
  that exposes only health is low.
- **The gateway authenticated.** If the backend trusts `x-user-id`, the finding
  is the trust boundary, not "no auth". Show the request that reaches the
  backend directly or through the gateway with a forged header.
- **The method returns an empty message.** An empty response can mean "no
  data", not "authorized".
- **TLS error mistaken for auth.** A handshake failure is not an authz result.
- **Reflection disabled but proto leaked.** Enumeration from a leaked proto is
  a finding only if the methods are callable.
- **Test account confusion.** A call that returns your own data is the
  control, not the finding.

## Impact Ceiling

This class reaches:

- Unauthenticated access to internal methods.
- Cross-tenant or cross-user object reads and writes.
- Admin or maintenance methods exposed without role checks.
- Metadata spoofing when a gateway is the only auth layer.
- Resource exhaustion through streams, large messages, or expensive methods.

It does not reach code execution by itself. Protobuf deserialization bugs are
a separate class; do not claim RCE from a method call unless you have the
sink.

## Chains

- **Reflection -> unauthenticated admin method.** Enumerate, find a method
  that mutates state, call it, and show the state change.
- **Metadata trust -> tenant pivot.** Forge `x-tenant-id`, read another
  tenant's objects, then show the object owner.
- **gRPC-Web gateway -> backend drift.** Call the REST path with a user token
  and the gRPC path without one; the difference is the finding.
- **Streaming -> bulk data exposure.** A server stream may return all events
  while the unary method paginates; show the extra records.

## Disclosed Anchors

- CWE-306: Missing Authentication for Critical Function.
- CWE-639: Authorization Bypass Through User-Controlled Key.
- OWASP API Security Top 10: API1 BOLA and API5 BFLA apply unchanged to gRPC.
- gRPC security guide: interceptors, TLS, and reflection configuration.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **mTLS or mesh identity.** A direct call without the client certificate is
  rejected; the finding may be a network path, not an authz bug.
- **Reflection off.** Use a leaked proto or the mobile app's generated code.
- **Gateway strips headers.** Forged metadata may be removed; test the
  backend path or a different gateway route.
- **Rate limits and stream quotas.** Keep streams short and avoid resource
  exhaustion unless it is the finding.
- **Error mapping.** A `PermissionDenied` can come from the gateway or the
  method; the distinction decides whether the bug is real.
- **Protobuf defaults.** An omitted field may be treated as zero or empty; a
  validation bypass can look like a missing object.

## When Not to Use

- The endpoint is REST/JSON with no gRPC path.
- The service is behind mTLS and no authorized client certificate is available.
- Reflection is disabled and no schema can be obtained.
- The only reachable method is health or reflection with no sensitive data.
- The program excludes infrastructure or internal service testing.

## Detection Engineering

- A `grpcurl` or `grpcui` user agent on a public endpoint.
- A reflection request from a non-admin client.
- A method call without `authorization` metadata.
- A metadata header such as `x-user-id` from an external client.
- A stream opened for a method the caller never used.
- A `PermissionDenied` from a user token.

## Remediation

- Require auth on every service, including reflection.
- Authorize each method and each object; do not rely on the gateway.
- Strip client-supplied identity metadata at the edge.
- Disable reflection in production or require admin auth.
- Use mTLS for internal services.
- Add a test that calls an admin method as a user.

## Tooling and Lab

```bash
# Operator-install only: grpcurl and grpcui are not in this image
# Reflection
grpcurl -plaintext target:50051 list
grpcurl -plaintext target:50051 describe package.Service

# Call
grpcurl -plaintext -d '{"id":"1"}' target:50051 package.Service/GetUser

# UI
grpcui -plaintext target:50051

# Proxy
# Envoy or a gRPC-Web proxy
```

Shipped alternatives, in this image: `traffic_search`/`traffic_get` for the method
path and trailer inventory, and a Python frame decoder for the message bodies
(procedure owned by `client-protocol-reversing`).

A local Go or Python gRPC server with reflection and two roles is enough to
test the authz paths; it needs a host with the language toolchain, since this
image ships Python but no gRPC server dependency.

## Case Shapes

- **Reflection.** A public service lists an `AdminService`; an unauthenticated
  call mutates state.
- **Gateway.** A gRPC-Web gateway authenticates at the edge; the backend
  trusts `x-user-id`.
- **Object authz.** `GetUser` checks the token but not the object; a user reads
  another tenant.
- **Streaming.** A server stream returns all events; the unary method
  paginates.
- **Internal port.** The service is exposed on a pod IP with no auth.

## Operator Checklist

1. Check reflection and the service list.
2. Call one method with and without auth.
3. Test an admin method as a user.
4. Test an object ID for another tenant.
5. Record the method, metadata, and response.
6. Stop at one proof.

## Variant Notes

- **gRPC-Web.** A browser path may use a different auth check.
- **Health.** A public health service is not a finding.
- **Reflection.** A public reflection service is informational unless it
  exposes an internal service.
- **Metadata.** `x-forwarded-user` and `x-api-key` are common trust headers.
- **Streaming.** A stream can leak more than a unary call.
- **Deadlines.** A short deadline can hide a slow method; use a normal one.

## Evidence to Capture

- The method path and the request message.
- The metadata and the token.
- The response message and the transaction.
- The control call.
- The service version.

## Protocol Review

- Is reflection enabled? On which port?
- Is the service behind a gateway? Does the backend trust the gateway?
- Are methods authenticated by an interceptor or by the app?
- Is the object ID in the message checked against the caller?
- Are streams authorized per stream or per session?
- Is mTLS enforced or optional?

## Method Inventory

```text
package.Service/GetUser
package.Service/ListUsers
package.Service/UpdateUser
package.Admin/DeleteUser
package.Admin/Export
```

A method name with `Admin`, `Delete`, `Export`, or `Update` is a priority.
Call it as a user before you call it without auth.

## Evidence Details

- The method path, metadata, and message.
- The response message and the status code.
- The control call with a user token.
- The object owner and the tenant.
- The gateway path and the backend path.
- The service version.

## Field Notes

- A `PermissionDenied` from a user token is more interesting than
  `Unauthenticated`; the caller reached the authz check.
- A gateway that strips `x-user-id` is a control; a gateway that forwards it
  is the finding.
- A stream that returns all events is a data leak even if the unary method is
  scoped.
- A method with no object ID is a candidate for mass action; test it.
- A health service is not a finding; an admin service is.

## Remediation Examples

```go
// Do not trust a gateway header
userID, ok := metadata.FromIncomingContext(ctx)
if !ok { return status.Error(codes.Unauthenticated, "no token") }
```

```java
// Authorize the object, not just the method
if (!ticket.getOwner().equals(caller)) {
  throw Status.PERMISSION_DENIED;
}
```

## Lab Notes

Use a local server with two roles and a reflection service. Test the gateway
path and the direct path separately.
- A method with no object ID is a mass-action candidate.
