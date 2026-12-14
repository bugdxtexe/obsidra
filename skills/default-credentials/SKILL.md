---
name: default-credentials
category: vulnerabilities
aliases: ["default_password", "default_login", "cwe-1392"]
description: Vendor default and install-time credentials on admin panels, databases, and services
depends_on: []
---

# Default Credentials

A default credential is a vendor or installer value that was never changed.
It is the oldest bug and still reaches production: `admin/admin` on a
management panel, `postgres/postgres` on a database, `guest/guest` on a
message broker, or an anonymous endpoint with no login at all. The finding is
access, not the string.

## When This Applies

Use this file when any of these are true:

- A login page belongs to a vendor product: Jenkins, Grafana, Tomcat, Jupyter,
  RabbitMQ, Kafka UI, Elasticsearch, Kibana, phpMyAdmin, Webmin, or a router.
- A database port is reachable: PostgreSQL, MySQL, MongoDB, Redis, CouchDB.
- A message broker or a queue UI is exposed.
- A Kubernetes dashboard or an API server is reachable.
- A CI/CD tool or a container registry has a login page.
- A device or an appliance has a web UI.

## Mechanics and Parser Model

Default credentials come from:

| Source | Example |
| --- | --- |
| Vendor documentation | `admin/admin`, `root/root` |
| Installer | A generated password printed once |
| Docker image | `ELASTIC_PASSWORD=changeme` |
| Helm chart | `adminPassword: password` |
| Environment file | `POSTGRES_PASSWORD=postgres` |
| Anonymous access | No login, or a default token |

Some services have no auth by default: Redis, Elasticsearch (older), MongoDB
(older), etcd, and many internal admin ports. "Default credential" includes
"no credential".

The impact depends on the service. A Grafana admin can read dashboards and
data sources; a Jenkins admin can run code; a Redis with no auth can write
files and execute commands; a database can dump data.

Why defaults survive:

- The installer prints a password once and the operator copies it to a wiki.
- A Docker image or a Helm chart uses a known value for convenience.
- A service starts with auth disabled and the operator forgets to enable it.
- A staging environment is copied from a tutorial.
- A device vendor ships a shared support account.

The common thread is convenience. The fix is a first-boot secret, a forced
change, or auth-by-default. A scanner that only tries `admin/admin` misses the
installer-generated value in the deploy logs.

Product map:

| Product | Default / no-auth | First check |
| --- | --- | --- |
| Jenkins | `admin/admin` or none | `/script` console |
| Grafana | `admin/admin` | `/api/datasources` |
| Tomcat | `tomcat/tomcat` | `/manager/html` |
| Jupyter | no token | `/api/contents` |
| RabbitMQ | `guest/guest` | `/api/overview` |
| Redis | no auth | `PING` |
| Elasticsearch | no auth | `GET /` |
| Kibana | no auth | `/api/status` |
| MongoDB | no auth | `listDatabases` |
| Docker | TCP API | `/version` |

How to verify safely:

- Use one credential, not a list.
- Check a read-only admin page first.
- Do not change settings, create users, or run commands.
- Record the response and the product version.
- Stop if the account locks; a lockout is a defense.

## Target Signals

- A login page with a vendor fingerprint.
- A service banner: `Server: Jetty`, `X-Jenkins`, `grafana`, `tomcat`.
- A database port open with a default banner.
- A Docker or Kubernetes management UI.
- A `/login` page with a default username hint.
- A service that returns data without a login.

## Probes

Use one or two attempts per service; do not lock accounts. Use a test host
or an authorized scope.

| Probe | Target | Control | What it proves |
| --- | --- | --- | --- |
| Admin panel | `admin/admin` | a wrong password | The default works |
| Database | `postgres/postgres` | a wrong password | The DB accepts the default |
| Redis | `PING` with no auth | AUTH required | No auth |
| Elasticsearch | `GET /` with no auth | 401 | Anonymous access |
| Jenkins | `admin/admin` | wrong | The instance is open |
| Grafana | `admin/admin` | wrong | The admin is open |
| RabbitMQ | `guest/guest` | wrong | The broker is open |
| Jupyter | no token | token page | The notebook is open |
| Docker API | `GET /version` | 403 | The API is open |
| Kubernetes | anonymous `GET /api` | 401 | Anonymous auth is on |

A login success is not proof by itself. Show an admin action or data.

Test plan:

1. Fingerprint the product and version.
2. Try the vendor's documented default once.
3. Check anonymous access.
4. Verify an admin-only page or a data query.
5. Record the response and the environment.
6. Stop; do not spray or lock accounts.
7. Record the product, version, and the exact credential.
8. Check whether the value is a documented default or an installer secret.
9. Record the admin page or data that proves access.
10. Stop; do not run the product's RCE feature without scope.
11. Check the environment and whether the data is production.
12. Record the exact URL and port.
13. Do not change settings or create users.

## Payload Variants

```text
admin/admin
admin/password
admin/admin123
root/root
root/toor
guest/guest
postgres/postgres
mysql/mysql
mongodb/mongodb
elastic/changeme
```

```text
# Redis
redis-cli -h target PING

# Elasticsearch
curl http://target:9200/

# MongoDB
mongosh "mongodb://target:27017"

# RabbitMQ management
curl -u guest:guest http://target:15672/api/overview
```

Do not spray a large list. The vendor's documented default is the first
attempt; a second generic value is enough.

## Deployment Matrix

| Product | Default | Impact |
| --- | --- | --- |
| Jenkins | `admin/admin` or no auth | Script console RCE |
| Grafana | `admin/admin` | Data sources, dashboards |
| Tomcat manager | `tomcat/tomcat` or none | WAR deploy |
| Jupyter | no token | Notebook code execution |
| RabbitMQ | `guest/guest` | Queue data, plugins |
| Redis | no auth | File write, RCE via modules |
| Elasticsearch | no auth (older) | Data, scripts |
| Kubernetes dashboard | skip login | Cluster access |

## Proof Minimum

A triager accepts this class only with:

1. The exact URL, port, and credential.
2. A control attempt with a wrong credential.
3. The admin page or data the credential unlocks.
4. The service and version.
5. The environment: production or staging.
6. For no-auth, the request and the data returned.

A login page is not proof. Show the admin action or the data.

## False-Positive Traps

- **The page is a decoy.** A login form that accepts anything but shows no
  data is not access.
- **The service is a honeypot.** A default login on a honeypot is a trap; use
  scope and judgment.
- **The environment is a lab.** A test instance with defaults is lower.
- **The credential is read-only.** A read-only default still counts, but the
  ceiling is data, not admin.
- **The account is locked.** A lockout is the defense.
- **The banner is spoofed.** A fake `Server` header does not mean the product.

## Impact Ceiling

This class reaches:

- Admin access to a management panel.
- Database read or write.
- Message broker data.
- CI/CD code execution.
- Container or Kubernetes control.
- Network device configuration.

It can reach RCE through the product's own features (Jenkins script console,
Tomcat WAR, Redis modules). That is a chain with its own proof.

Data at risk depends on the product: dashboards, metrics, queues, databases,
secrets, and cluster control. A read-only default on a metrics service is low;
an admin default on a CI controller is critical.

A default on a service with a known RCE feature is a code-execution chain. Do
not run the feature unless the program authorizes it; the admin access is
already the finding. Report the access and the feature as a chain, not as an
exploited command.

A default on a read-only replica is still data access; the replica may hold
the same PII as production. Check the replica role before calling it low.

## Chains

- **Grafana admin -> data source -> database.** Read the data source, then
  query it.
- **Jenkins admin -> script console -> RCE.** Run a command on the controller.
- **Redis no auth -> file write -> RCE.** Write a cron or an SSH key.
- **RabbitMQ guest -> queue data.** Read messages with tokens.
- **K8s dashboard -> service account.** Use the dashboard token against the
  API.

## Disclosed Anchors

- CWE-1392: Use of Default Credentials.
- CWE-798: Use of Hard-coded Credentials.
- CWE-306: Missing Authentication for Critical Function.
- OWASP WSTG-ATHN-02: Testing for default credentials.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Changed password.** The default is rotated; the login fails.
- **Network ACL.** The port is internal-only.
- **MFA.** A second factor blocks the default login.
- **Lockout.** The account locks after a few attempts.
- **WAF.** The login endpoint is rate-limited.
- **Honeypot.** The service is a trap; the default is intentional.
- **Anonymous access disabled.** A 401 is the defense.
- **Network policy.** The port is reachable only from an allowlisted host.
- **First-boot secret.** The installer generates a unique password.
- **Forced change.** The default login redirects to a change form and nothing
  else.
- **Read-only account.** The default has no admin rights.
- **Product hardening.** The installer requires a unique password.
- **VPN.** The management UI is reachable only through a VPN.
- **Audit.** A login triggers an alert and the account is disabled.
- **Unique account.** The default account is removed at install.
- **Read-only replica.** The account can read but not write; the data is
  still exposed.

## When Not to Use

- The service is a test instance with no real data.
- The default is documented as a required first-login change and enforced.
- The program excludes credential testing.
- The port is not in scope.
- The login is behind SSO and the default is disabled.

## Tooling Details

```bash
# Jenkins
curl -s -u admin:admin http://target:8080/api/json

# Grafana
curl -s -u admin:admin http://target:3000/api/datasources

# RabbitMQ
curl -s -u guest:guest http://target:15672/api/overview

# Redis
redis-cli -h target PING

# Elasticsearch
curl -s http://target:9200/_cat/indices

# Docker
curl -s http://target:2375/version
```

Do not run a full wordlist. One documented default per product is enough; a
second generic value only if the first is inconclusive.

## Tooling and Lab Setup

```bash
# Docker lab instances (do not expose them)
docker run -d -p 3000:3000 grafana/grafana
docker run -d -p 8080:8080 jenkins/jenkins:lts
docker run -d -p 6379:6379 redis

# Check a login
curl -s -o /dev/null -w "%{http_code}" -u admin:admin http://localhost:3000/login
```

Use isolated instances with no real data. A local lab is the place to learn
the product's default behavior.

## Anonymous Access

Some services have no login at all:

- Redis before ACLs.
- Elasticsearch before security.
- MongoDB before auth.
- etcd without client certs.
- Kubernetes API with anonymous auth enabled.
- Docker API on a TCP port.
- A metrics endpoint with no auth.

Test the protocol's first command, not a login form. A `PING` to Redis or a
`GET /` to Elasticsearch is enough. The finding is the data or the write.

## Detection Engineering

- A successful login from a new IP to a management panel.
- A login with a default username.
- A database connection from an unexpected host.
- A request to a management port from the internet.
- A service banner on an external port.
- A management UI login from a new ASN.
- A successful login with a username that is also the product name.
- A login from a host that is not in the admin network.
- A management port open to the internet.
- A database connection with no TLS from an external host.
- A default account used from more than one IP.

## Remediation

- Force a password change on first login.
- Disable default accounts; create named accounts.
- Require auth on Redis, Elasticsearch, MongoDB, and management ports.
- Put management ports behind a VPN or an allowlist.
- Scan the deploy for default env values.
- Rotate installer-generated secrets and store them in a vault.
- Add a startup check that refuses to run with a known default.
- Use a unique admin account per operator; no shared support login.
- Log the first login and alert on a default username.
- Remove anonymous access from search, cache, and database services.
- Put a default-credential check in the deploy pipeline.

## Case Shapes

- **Grafana staging.** A staging Grafana is public with `admin/admin`; the
  data source contains a production read-only database.
- **Jenkins controller.** A Jenkins instance is exposed with no auth; the
  script console runs a command.
- **Redis cache.** A Redis port is open with no auth; an attacker writes a
  cron file.
- **Kubernetes dashboard.** The dashboard skips login and has a cluster-admin
  service account.
- **RabbitMQ management.** `guest/guest` is enabled from a non-localhost
  address; queues contain PII.
- **Tomcat manager.** `tomcat/tomcat` deploys a WAR; the WAR runs code.
- **MongoDB.** No auth on a public port; a dump exposes user records.
- **Docker API.** A TCP socket with no TLS; the API starts a privileged
  container.
- **Kibana.** No auth; the saved objects include internal credentials.
- **etcd.** No client cert; the keys contain cluster secrets.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Default disabled | Use an installer-generated secret | Check the deploy logs |
| Password changed | Use a leaked env file | Another finding |
| Network ACL | Use SSRF to the internal port | SSRF chain |
| MFA | Use a service account token | Different auth path |
| Rate limit | Use a single correct default | No brute force needed |

## Operator Checklist

1. Fingerprint the product and version.
2. Try the vendor's documented default once.
3. Check for anonymous access.
4. Verify the admin page or data.
5. Record the service, version, and environment.
6. Stop; do not spray or lock accounts.
7. Record the product, version, and the exact credential.
8. Check whether the value is a documented default or an installer secret.
9. Record the admin page or data that proves access.
10. Stop; do not run the product's RCE feature without scope.
11. Check the environment and whether the data is production.
12. Record the exact URL and port.
13. Do not change settings or create users.
