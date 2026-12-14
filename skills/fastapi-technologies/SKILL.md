---
name: fastapi-technologies
category: technologies
description: "FastAPI attack surface: pydantic validation gaps, OpenAPI exposure, dependency injection auth bypass"
depends_on: []
---

# Fastapi

FastAPI generates OpenAPI specs automatically (typically `/docs`, `/openapi.json`). Pydantic validates body schemas but optional fields are easily missed. Dependency-injection auth (`Depends(get_user)`) must be applied per-route.

## Common Bug Classes

- Missing `Depends(get_current_user)` on endpoints — IDOR or unauth access
- Pydantic `Optional` fields accepting nulls that bypass downstream validation
- OpenAPI spec exposing internal endpoints, schemas, role enums
- Mass assignment when endpoints accept `**kwargs` or full Pydantic models with privileged fields
- JWT validation in middleware but not in `Depends` — inconsistent paths
- CORS open via `allow_origins=["*"]` with credentials

## Probe Targets

- Always pull `/openapi.json` / `/docs` / `/redoc` first
- Enumerate all paths from openapi.json, probe each unauth and per role
- Send full request body including suspected privileged fields (role, isAdmin, organizationId)
- Test `OPTIONS` for permissive CORS

## Cross-References

`api-security`, `broken-function-level-authorization`, `mass-assignment`, `cors-misconfiguration`

## Validation Requirements

- Reproduce findings with at least one alternate principal where authz is involved
- Verify version disclosure aligns with the CVE list before claiming version-specific impact
- Distinguish "tech detected" from "tech vulnerable" — many fingerprints just identify the stack

## Architecture

FastAPI is Starlette plus Pydantic plus dependency injection. The pieces that
matter for security:

- **Routing.** Path, query, body, header, cookie parameters.
- **Pydantic models.** Validation and serialization; `extra` behavior.
- **Dependencies.** `Depends()` for auth, DB sessions, and tenant scope.
- **Middleware.** CORS, trusted hosts, sessions, auth.
- **Docs.** `/docs`, `/redoc`, `/openapi.json`.
- **Background tasks.** Code after the response.
- **WebSockets.** A separate auth path.

## Routing and Parameters

- A path parameter is typed; a string path can still traverse.
- A query parameter is not validated unless the type or a model says so.
- A body model validates fields; a `dict` body does not.
- A header/cookie parameter is trusted only if the app validates it.
- A catch-all route can shadow the auth dependency.

## Dependency Injection

- `Depends(get_current_user)` is the common auth pattern.
- A dependency can be overridden in tests; check the override.
- A dependency that returns `None` on failure is a bug.
- A dependency that is missing on one route is an auth gap.
- A dependency that runs after the body is parsed can be bypassed by a
  malformed body.

## Pydantic Models

- `extra="allow"` accepts unknown fields; a model that is passed to the ORM
  can mass-assign.
- `extra="ignore"` drops them; safer.
- A `dict` body bypasses the model.
- A nested model can include a field the UI never sends.
- A response model can hide a field; it does not protect it.

## Auth Patterns

- OAuth2 password bearer, JWT, API key, session cookie.
- `HTTPBearer` does not validate the token; the dependency must.
- A JWT decode without signature verification is a bypass.
- A token without an audience check is reusable across services.
- A session cookie without `HttpOnly`/`Secure` is weaker.

## Docs Exposure

- `/docs`, `/redoc`, and `/openapi.json` are on by default.
- The schema lists every route and model.
- A public schema is a map; an admin route in the schema is a target.
- Disable docs in production or require auth.

## Middleware

- CORS: `allow_origins=["*"]` with credentials is invalid; a reflect origin
  is a bug.
- Trusted hosts: a missing list allows host header attacks.
- Sessions: a signed cookie needs a strong key.
- HTTPS redirect: a missing redirect leaks cookies.

## Common Issues

- Auth dependency missing on one route.
- `extra="allow"` plus ORM spread.
- CORS reflect with credentials.
- Public docs with admin routes.
- Path traversal in a file route.
- SSRF in a URL parameter.
- SQLi in a raw query.
- Template injection in Jinja2.

## Probes

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| No auth | call a route without a token | with token | The dependency is missing |
| Extra field | add `role` to a body | normal | Mass assignment |
| Docs | `/openapi.json` | `/` | The schema is public |
| CORS | `Origin: https://evil` | same origin | The origin is reflected |
| Path | `../` in a file route | normal | Traversal |
| SSRF | a URL parameter | internal | The server fetches |

## Code Review

- Search for `Depends(` and list the routes without it.
- Search for `extra="allow"`.
- Search for `allow_origins=["*"]`.
- Search for `FileResponse` and `open(`.
- Search for `requests.get(` and `httpx.`.
- Search for `text(` and `execute(`.

## Case Shapes

- **Admin route.** `/admin/users` has no auth dependency.
- **Mass assignment.** A `UserUpdate` model allows `role`.
- **CORS.** The API reflects any origin with credentials.
- **Docs.** The OpenAPI schema lists an internal route.
- **SSRF.** A `url` parameter is fetched without an allowlist.

## Checklist

1. Fetch the OpenAPI schema.
2. List routes and auth dependencies.
3. Try a body extra field.
4. Check CORS.
5. Check docs exposure.
6. Check file and URL routes.

## Remediation

- Add the auth dependency to every route.
- Use `extra="forbid"` or an explicit allowlist.
- Restrict CORS to known origins.
- Disable docs or require auth.
- Validate paths and URLs.
- Use parameterized queries.

## Evidence

- The route and the request.
- The response.
- The control.
- The schema.
- The version.

## Lab

Use a local FastAPI app with a public and an admin route. Test the auth
dependency and the extra field.

## Auth Deep Dive

```python
from fastapi import Depends, HTTPException
from fastapi.security import HTTPBearer

bearer = HTTPBearer()

def current_user(creds=Depends(bearer)):
    user = verify(creds.credentials)
    if not user:
        raise HTTPException(401)
    return user

@app.get("/admin")
def admin(user=Depends(current_user)):
    if user.role != "admin":
        raise HTTPException(403)
```

A route without `Depends(current_user)` is public. A dependency that returns
`None` is a bug. A role check only in the UI is a bug.

## Pydantic Deep Dive

```python
class UserUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str
    email: EmailStr
```

`extra="allow"` accepts `role`, `is_admin`, or `tenant_id`. A model that is
passed to `user.update(**data.dict())` writes them.

## CORS Deep Dive

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example"],
    allow_credentials=True,
    allow_methods=["*"],
)
```

`allow_origins=["*"]` with credentials is rejected by browsers. A reflected
origin is a bug. A `null` origin is a bug.

## Middleware Deep Dive

- `TrustedHostMiddleware` blocks host header attacks.
- `SessionMiddleware` needs a strong `secret_key`.
- `HTTPSRedirectMiddleware` protects cookies.
- A custom middleware that sets `user` from a header is a trust bug.
- A middleware that catches exceptions can hide auth errors.

## Testing

```python
from fastapi.testclient import TestClient

def test_admin_requires_auth(client):
    assert client.get("/admin").status_code == 401
```

Add tests for no token, a user token, and an admin token. Add a test for an
extra field in the body.

## More Cases

- **Admin route.** No dependency.
- **Mass assignment.** `extra="allow"`.
- **CORS.** Reflected origin with credentials.
- **Docs.** Public schema.
- **SSRF.** URL parameter.
- **Traversal.** File route.
- **SQLi.** Raw query.
- **Jinja2.** Template from a query.

## More Remediation

- A global dependency on the router.
- `extra="forbid"`.
- An origin allowlist.
- Docs auth.
- URL allowlist.
- Path normalization.
- Parameterized SQL.
- Autoescape templates.

## More Evidence

- The OpenAPI schema.
- The route and the dependency.
- The request and the response.
- The control.
- The version.

## More Field Notes

- The schema is the map.
- The dependency is the gate.
- The model is the filter.
- The middleware is the perimeter.
- The docs are a target list.

## Final Checklist

- Every route has auth.
- Every model forbids extras.
- CORS is an allowlist.
- Docs are protected.
- Files are normalized.
- URLs are allowlisted.
- Queries are parameterized.
- Templates autoescape.

## Routing Deep Dive

- `@app.get("/users/{id}")` is a path parameter.
- `@app.get("/files/{path:path}")` accepts slashes; normalize it.
- A catch-all route can shadow a more specific route.
- A router-level dependency applies to every route on the router.
- A route added after the auth middleware may bypass it.

## File and URL Routes

```python
@app.get("/file")
def file(name: str):
    return FileResponse(os.path.join(BASE, name))
```

A `name` with `../` escapes the base. Normalize and check the prefix.

```python
@app.get("/fetch")
def fetch(url: str):
    return httpx.get(url).text
```

A `url` with `file://` or an internal host is SSRF. Allowlist schemes and
hosts.

## SQL and Templates

```python
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
```

A formatted query is SQLi. Use a parameter.

```python
templates.TemplateResponse("page.html", {"request": request, "name": name})
```

Jinja2 autoescapes HTML by default; `|safe` disables it.

## More Probes

- `/openapi.json` for the schema.
- A route without a token.
- A body with `role`.
- `Origin: https://evil`.
- `../` in a file route.
- `file:///etc/passwd` in a URL.
- A quote in a query.

## Final Notes

- FastAPI is not secure by default; the developer adds auth.
- The schema is public unless disabled.
- Pydantic is a filter, not an authz check.
- A dependency is the gate.
- A raw query is a sink.

## More Cases

- **Admin route.** No dependency.
- **Mass assignment.** `extra="allow"`.
- **CORS.** Reflected origin.
- **Docs.** Public schema.
- **SSRF.** URL parameter.
- **Traversal.** File route.
- **SQLi.** Raw query.
- **Jinja2.** User template.

## More Remediation

- Router-level auth.
- `extra="forbid"`.
- Origin allowlist.
- Docs auth.
- URL allowlist.
- Path normalization.
- Parameterized SQL.
- Autoescape.

## Final Checklist

- Every route has auth.
- Every model forbids extras.
- CORS is an allowlist.
- Docs are protected.
- Files are normalized.
- URLs are allowlisted.
- Queries are parameterized.
- Templates autoescape.
- FastAPI is not secure by default.
- The schema is public unless disabled.
- Pydantic is a filter, not authz.
- A dependency is the gate.
- A raw query is a sink.
- A file route is a traversal sink.
- A URL parameter is an SSRF sink.
- A template is an XSS sink.
- FastAPI is not secure by default.
- The schema is public unless disabled.
- Pydantic is a filter, not authz.
- A dependency is the gate.
- FastAPI is not secure by default.
- The schema is public unless disabled.
- Pydantic is a filter, not authz.
- A dependency is the gate.
- FastAPI is not secure by default.
- The schema is public unless disabled.
- Pydantic is a filter, not authz.
- FastAPI is not secure by default.
- The schema is public unless disabled.
- Pydantic is a filter, not authz.
