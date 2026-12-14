---
name: orm-injection
category: vulnerabilities
aliases: ["hql_injection", "jpql_injection", "orm_sqli", "cwe-564"]
description: SQL injection through ORM query builders, raw fragments, and unsafe order/limit handling
depends_on: []
---

# ORM Injection

An ORM is a query builder, not a sanitizer. It is safe when values are bound
and dangerous when a user string becomes query text: `whereRaw`, `$queryRaw`,
`createQueryBuilder`, `order`, `limit`, or an HQL/JPQL concatenation. The
payload is SQL (or HQL), but the path is the ORM abstraction.

## When This Applies

Use this file when any of these are true:

- The stack uses Hibernate/JPA, Sequelize, Prisma, TypeORM, SQLAlchemy,
  ActiveRecord, or Django ORM.
- A filter, sort, or search parameter is passed to a query builder.
- A code path uses a raw query method or a literal fragment.
- The API accepts a `sort`, `order`, `limit`, or `filter` parameter.
- A report or admin table builds a dynamic query from user input.
- The ORM error appears in a response or a log.

## Mechanics and Parser Model

Safe binding:

```python
session.query(User).filter(User.name == name)
```

Unsafe concatenation:

```python
session.query(User).filter(text("name = '" + name + "'"))
```

The ORM passes the second string to the database as SQL text. The first is a
bound parameter.

Unsafe surfaces by ORM:

| ORM | Unsafe call | Notes |
| --- | --- | --- |
| Hibernate | `createQuery("... " + input)` | HQL, not SQL |
| JPA | `createNativeQuery("... " + input)` | Native SQL |
| Sequelize | `whereRaw`, `literal`, `order: [[input]]` | Order/limit are common |
| Prisma | `$queryRawUnsafe`, `$executeRawUnsafe` | The `Unsafe` suffix is literal |
| TypeORM | `where("... " + input)`, `orderBy(input)` | QueryBuilder strings |
| SQLAlchemy | `text("... " + input)`, `order_by(text(input))` | `text()` is raw |
| ActiveRecord | `where("name = '#{input}'")`, `order(params[:sort])` | String conditions |
| Django | `.raw()`, `.extra(where=[...])`, `.order_by(input)` | Raw paths |

Three injection contexts:

1. **Value context.** The input lands inside a quoted literal.
2. **Identifier context.** The input becomes a column, table, or alias. This
   is common in `order` and `select` parameters and cannot be fixed with
   value binding.
3. **Limit/offset context.** The input becomes a number; some ORMs interpolate
   it.

HQL/JPQL add entity names and joins. A HQL injection can traverse
relationships the endpoint never exposed.

HQL is not SQL. The payload uses entity names (`User`, not `users`) and
property names (`name`, not `name_column`). A SQL payload often fails with a
parser error; a HQL payload works on the entity model. Read the error to
learn which language the string reaches.

Operator injection is a sibling. Some ORMs accept a JSON object as a filter
and interpret keys like `$ne`, `$gt`, or `$regex`. If the endpoint forwards a
JSON filter without casting it, an object where a string is expected becomes
a query operator. That is not string injection; the fix is schema validation.

Order and limit are identifier contexts. Value binding does not protect a
column name. The only safe pattern is an allowlist.

Code review shortcuts:

- Search for `whereRaw`, `literal`, `$queryRaw`, `$executeRaw`, `text(`,
  `createQuery`, `createNativeQuery`, `createQueryBuilder`, `.extra`, `.raw`,
  and string interpolation in `where`.
- Check whether the raw call receives a user value or a constant.
- Check the sort/limit path separately; it is often a different function.
- Look for a JSON filter that is passed through without a schema.

## Target Signals

- A `sort`, `order`, `orderBy`, `filter`, `q`, or `limit` parameter.
- Error text names Hibernate, Sequelize, Prisma, TypeORM, or the database
  driver.
- A stack trace includes a query builder method.
- The response changes when a quote or a comma is added to a sort value.
- The API accepts a column name rather than a fixed enum.
- A report builder lets the user choose fields and filters.

## Probes

Use a test account and a read-only query. Record the control.

| Probe | Request shape | Control | What it proves |
| --- | --- | --- | --- |
| Quote error | `filter=alice'` | `alice` | The value reaches SQL text |
| Boolean | `filter=alice' OR '1'='1` | `alice` | The predicate changes |
| Sort column | `sort=name` vs `sort=(select 1)` | fixed enum | Identifier injection |
| Sort direction | `sort=name desc, (select 1)` | `name` | Comma injection |
| Limit | `limit=1; SELECT ...` | `1` | Numeric interpolation |
| HQL entity | `filter=x' or 1=1 or '` | normal | HQL traversal |
| Raw endpoint | a `query` or `raw` parameter | normal | Raw SQL is exposed |
| JSON field | `filter={"$ne":null}` | string | Operator injection |

An error that names the database or the ORM is a signal, not proof. A
boolean difference or extracted data is proof.

Test plan:

1. Identify the ORM from errors, headers, or the stack.
2. Send a quote in each filter; compare with the control.
3. Test the sort column with a benign and a suspicious value.
4. Test a limit/offset with a number and a separator.
5. Try a raw query path if the API exposes one.
6. Stop at a boolean difference or a data read.

## Payload Variants

SQL value context:

```text
alice'
alice' OR '1'='1
alice' AND (SELECT 1 FROM users LIMIT 1)='1
alice' UNION SELECT null,version()--
```

HQL/JPQL:

```text
alice' or 1=1 or '
alice' or (select count(*) from User)>0 or '
```

Identifier context:

```text
name
name desc
name, (select 1)
(select 1 from users limit 1)
```

Sequence and JSON:

```json
{"sort":"name","order":"asc"}
{"sort":"(select 1)","order":"asc"}
{"filter":{"$ne":null}}
```

## Deployment Matrix

| ORM | Safe pattern | Unsafe pattern |
| --- | --- | --- |
| Hibernate | `setParameter` | `createQuery` with `+` |
| JPA | `setParameter` | `createNativeQuery` with `+` |
| Sequelize | `where: {name}` | `whereRaw`, `literal`, dynamic `order` |
| Prisma | `where: {name}` | `$queryRawUnsafe` |
| TypeORM | `where("name = :name", {name})` | `where("name = '" + name + "'")` |
| SQLAlchemy | `filter(User.name == name)` | `text("... " + name)` |
| ActiveRecord | `where(name: name)` | `where("name = '#{name}'")` |
| Django | `filter(name=name)` | `.raw`, `.extra` |

## Proof Minimum

A triager accepts this class only with:

1. The exact request and the parameter.
2. A control request with a benign value.
3. The SQL/HQL error or the extracted data.
4. The ORM and database, if visible.
5. The injection context: value, identifier, or limit.
6. For identifier injection, the column or expression that changed the
   result.

A generic 500 is not proof. Show the query error or the data.

## False-Positive Traps

- **The ORM binds.** A quote returns the same result; the value is a
  parameter.
- **The error is validation.** A schema or type error before the query is not
  injection.
- **The sort is an enum.** A fixed list of columns prevents identifier
  injection; the control shows the same result.
- **The raw method is unused.** A code path with `$queryRaw` may not be
  reachable from the endpoint.
- **The database is read-only.** The injection still reads; the write ceiling
  is lower.
- **The test account is the victim.** A row you own is the control.

## Impact Ceiling

This class reaches:

- Read access to tables the ORM user can see.
- Write access through a raw query or a stacked statement.
- Authentication bypass through a predicate change.
- Data exfiltration through UNION or blind extraction.
- HQL traversal into related entities.

It does not bypass database permissions. The ORM's database user is the
ceiling.

Severity depends on the data and the user. A read-only replica with public
data is low; a multi-tenant table is high; a write path that changes a role
or a balance is critical. State the table and the user.

## Chains

- **Boolean injection -> credential dump.** Extract a hash or a token, then
  use it.
- **Sort injection -> blind extraction.** Use a subquery in `order by` to
  leak a value through the ordering.
- **Raw query -> write.** Update a role or a balance, then read it back.
- **HQL -> relationship traversal.** Read entities the endpoint never
  exposed.
- **ORM error -> schema map.** Use the error to find the next table.

## Disclosed Anchors

- CWE-89: SQL Injection.
- CWE-564: SQL Injection: Hibernate.
- CWE-943: Improper Neutralization of Special Elements in Data Query Logic.
- OWASP WSTG-INPV-05: SQL injection, including ORM paths.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Bound parameters.** The ORM uses placeholders; the quote is data.
- **Allowlisted identifiers.** The sort column is an enum.
- **Read-only user.** The injection reads but cannot write.
- **WAF.** SQL keywords are blocked; encoded forms may pass.
- **Query timeout.** A blind extraction is slow; use a small oracle.
- **ORM version.** An older ORM may interpolate a value that a newer one
  binds.
- **Database user.** The user may only see one schema; the injection is
  bounded.
- **Query cache.** A repeated query may return a cached result.
- **Connection pool.** A read-only connection rejects a write.

## When Not to Use

- The query is fully parameterized and the sort is an enum.
- The raw method is unreachable from the endpoint.
- The target has no database or ORM.
- The program excludes SQL injection testing.
- The only query is a static report with no user input.
- The filter is a bound parameter and the sort is an enum.
- The raw method is not reachable from the endpoint.

## Blind and Error-Based Techniques

- **Error-based.** A quote or a type error returns the database message. Use
  a syntax error near the payload to confirm the query text.
- **Boolean.** `' AND 1=1--` vs `' AND 1=2--` changes the result set.
- **Time.** A `SLEEP` or a heavy subquery changes the response time. Use a
  small delay and repeat.
- **Out-of-band.** A database-specific DNS or HTTP function is the cleanest
  blind proof, but it depends on the engine and the network.

For identifier injection, use a subquery in `order by` and observe the order:
`order by (select case when ... then 1 else 2 end)`.

## Real-World Case Shapes

- **Admin table.** A support console sorts by a user-supplied column. The
  column is interpolated into `order by`; a subquery leaks a token.
- **Search filter.** A product search concatenates `q` into a `where` clause.
  A quote breaks out and a UNION returns the user table.
- **Report builder.** A tenant chooses fields and filters; the query is built
  as a string. The report runs with a read-only role that sees all tenants.
- **Legacy HQL.** A Java service builds HQL with `+` and exposes a filter. The
  injection traverses an entity relationship.
- **GraphQL resolver.** A GraphQL argument reaches a raw query in the
  resolver; the schema looks safe, the resolver is not.
- **CSV export.** An export builds a query from a filter and writes the
  result; the injection is in the export path.
- **Search microservice.** A service accepts a `where` string from another
  service that already "validated" it; the trust boundary is internal.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Blocks quotes | Use a numeric context or an identifier | `order by` |
| Blocks `OR` | Use `||` or a comment | Engine-specific |
| Blocks spaces | Use comments or tabs | `/**/` |
| Blocks UNION | Use blind boolean or time | Slower but works |
| Read-only user | Use a subquery in `order by` | No write needed |
| WAF keyword | Encode or split | The database decodes |

## Blind Extraction Notes

Blind ORM injection is slower than SQL injection because the ORM may wrap the
query, but the same techniques apply:

- Boolean: change a predicate and compare the result set size.
- Time: use a database-specific sleep through the raw path.
- Order: use a subquery in `order by` and observe the row order.
- Error: force a type error that includes a value.

Keep the oracle small. A report with a 10-request extraction is easier to
validate than a 10,000-request dump.

## Tooling and Lab Setup

```bash
# H2 / HSQLDB for a local Hibernate lab
java -cp h2.jar org.h2.tools.Shell

# SQLite for a Sequelize/Prisma lab
sqlite3 /tmp/test.db

# Log the SQL
# Hibernate: hibernate.show_sql=true
# Sequelize: logging: console.log
# Prisma: DEBUG="prisma:query"
```

Build a table with a canary row and a low-privilege user. Test the safe and
unsafe paths separately; the difference is the finding.

Useful commands:

```bash
# See the SQL a query builder emits
# Sequelize: logging: console.log
# Hibernate: hibernate.show_sql=true, hibernate.format_sql=true
# Prisma: DEBUG="prisma:query"
# SQLAlchemy: echo=True
```

A query log is the fastest way to confirm whether a value is bound or
interpolated.

## Detection Engineering

- SQL text with user input in the query log.
- A query error from a user-controlled filter.
- A sort column that is not in the allowlist.
- A raw query method called from an HTTP handler.
- A database user that reads a new table.
- A query template that changes after a user request.
- A sort column outside the allowlist.
- A raw query call from an HTTP handler in the logs.
- A JSON filter object where the schema expects a string.
- A sort parameter that is not one of the documented columns.

## Data at Risk

Prioritize the tables that change the impact:

- Users and credentials: hashes, reset tokens, emails.
- Sessions and API keys: a token is account takeover.
- Payments and balances: a write is financial loss.
- Tenants and ownership: a cross-tenant read is a boundary breach.
- Audit logs: a write can erase evidence.

A read-only injection into a public catalog is low; the same injection into
a tenant table is high.

## Remediation

- Bind every value; never concatenate query text.
- Allowlist identifiers (sort, table, direction); do not accept free-form
  column names.
- Avoid `$queryRawUnsafe`, `whereRaw`, `text()`, and `.extra` for user input.
- Use a read-only database user for report and search paths.
- Log the query template and the parameters separately.
- Validate JSON filters with a schema; do not pass objects to the ORM.
- Add a regression test with a quote and a sort payload.
- Treat internal service filters as untrusted; the boundary is the database,
  not the caller.

## Operator Checklist

1. Find the filter, sort, and limit parameters.
2. Send a quote and a boolean; compare with the control.
3. Try an identifier payload in `sort`.
4. Check the raw/query endpoint for direct SQL.
5. Record the ORM, database, and error.
6. Stop at read access unless write is authorized.
7. Record the query, the parameter, and the error.
8. Repeat with a second payload to confirm the parser.
