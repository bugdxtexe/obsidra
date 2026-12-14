---
name: dns-cache-poisoning
category: vulnerabilities
aliases: ["dns_poisoning", "cache_poisoning_dns", "kaminsky"]
description: DNS cache poisoning through resolver cache, bailiwick, transaction ID, and DNSSEC gaps
depends_on: []
---

# DNS Cache Poisoning

DNS cache poisoning is making a resolver store an answer that the domain
owner never published. The classic attack races the legitimate response and
guesses the transaction ID and source port; the modern variants abuse
bailiwick, delegation, fragmentation, or a resolver that does not validate
DNSSEC. The impact is traffic redirection, certificate issuance, and mail
interception.

## When This Applies

Use this file when any of these are true:

- The target runs a recursive resolver (BIND, Unbound, dnsmasq, PowerDNS,
  Windows DNS, CoreDNS).
- A resolver allows recursion from an untrusted network.
- DNSSEC is not enforced.
- A domain uses a delegated zone or a CNAME to another zone.
- The target has an internal resolver used by employees or applications.
- A DNS cache serves a certificate authority or a mail gateway.

## Mechanics and Parser Model

A recursive resolution:

1. The client asks the resolver for `www.example.com`.
2. The resolver asks a root server, then the `.com` server, then the
   `example.com` authority.
3. The authority returns an answer or a delegation.
4. The resolver caches the answer for the TTL.
5. The client receives the answer.

Poisoning vectors:

| Vector | What it abuses |
| --- | --- |
| Transaction ID | 16 bits; guess or race |
| Source port | 16 bits; guess or race |
| Bailiwick | A response for one zone includes another zone |
| Delegation | A fake NS or glue record |
| Fragmentation | A fragmented UDP response is reassembled incorrectly |
| 0x20 encoding | Case randomization is not checked |
| DNSSEC | Missing or not enforced |
| Cache snooping | The resolver answers for any client |

The Kaminsky attack races the resolver with many queries for a random
subdomain, so the attacker gets many chances to guess the ID and port. Modern
resolvers randomize both and use a source port range; the attack is harder but
not impossible on a weak or a misconfigured resolver.

Bailiwick is the subtle one. A resolver should accept an answer only for the
zone it asked about. A response for `example.com` that includes an A record
for `bank.com` is out of bailiwick and must be ignored. A resolver that accepts
it can be poisoned without guessing the ID.

DNSSEC is the defense. A signed zone with a validated chain lets the resolver
reject a forged answer. A resolver that does not validate, or a zone that is
not signed, is vulnerable.

Resolver configuration notes:

- `recursion yes` with an ACL is safe; `recursion yes` without one is open.
- `dnssec-validation auto` in Unbound validates; `no` disables.
- BIND `dnssec-validation` defaults vary by version.
- dnsmasq has a small cache and no DNSSEC by default in some builds.
- CoreDNS `forward` does not validate; `dnssec` plugin does.
- A forwarder trusts its upstream; poisoning the upstream is a different
  target.

Record types that matter: A/AAAA (traffic), MX (mail), NS (delegation), CNAME
(alias), TXT (verification), and CAA (certificate policy). A poisoned NS is
the most powerful; a poisoned A is the most direct.

Race mechanics:

- The attacker triggers a query for a random subdomain the resolver has not
  cached.
- The attacker sends many forged responses with different IDs and ports.
- The resolver accepts the first response that matches its outstanding query.
- The forged answer is cached for the TTL.
- A short TTL limits the window; a long TTL makes the poison last.

Modern resolvers randomize the ID, the source port, and the query name case
(0x20). A race needs many attempts or a weakness in one of the three.

Bailiwick is the strongest modern vector. The resolver asks for
`sub.example.com`; the response includes an A for `bank.com`. A resolver that
does not check the zone accepts it. The fix is to accept only records that
are in or below the zone the resolver asked about.

Why DNS trusts: clients do not authenticate an answer. A resolver is the
trust anchor; if it caches a forged answer, every client behind it receives
it. DNSSEC is the only cryptographic defense, and it only works if the zone
is signed and the resolver validates.

Resolver ACL is the first control. A recursive resolver should answer only
clients in its network; an open resolver is both a poisoning target and a
reflection amplifier.

## Target Signals

- The resolver version is in a CHAOS TXT record (`version.bind`).
- Recursion is open (`dig +recurse` from an untrusted host).
- DNSSEC is not advertised (`+dnssec` returns no RRSIG).
- The resolver answers for a domain it does not own.
- The resolver caches a response for a long TTL.
- The resolver is on a network segment the attacker can reach.

## Probes

Use a test resolver and a test domain you control. Do not poison a
production resolver.

| Probe | Request | Control | What it proves |
| --- | --- | --- | --- |
| Version | `dig CH TXT version.bind @resolver` | no answer | The resolver version |
| Recursion | `dig +recurse example.com @resolver` | `+norecurse` | Recursion is open |
| DNSSEC | `dig +dnssec example.com @resolver` | no RRSIG | DNSSEC is validated |
| Cache snoop | `dig internal.example @resolver` | a public name | The cache answers for internal names |
| Bailiwick | a response with an out-of-zone record | in-zone | The resolver accepts it |
| ID/port | a race with a controlled authoritative server | slow response | The resolver's randomness |
| 0x20 | a response with the wrong case | matching case | The resolver checks case |
| Fragmentation | a fragmented response | unfragmented | The resolver reassembles |
| Delegation | a fake NS or glue | real delegation | The resolver accepts it |
| CNAME chain | a CNAME to another zone | direct A | The chain is followed out of zone |

A cache snoop is not poisoning. It proves the cache is shared; the poisoning
proof needs a forged answer the resolver accepts.

Test plan:

1. Identify the resolver and its recursion policy.
2. Check DNSSEC and bailiwick behavior.
3. Test cache snooping for an internal name.
4. Test a controlled zone with a forged record.
5. Record the TTL and the affected clients.
6. Stop; do not poison a production resolver.

## Payload Variants

```bash
# Version and recursion
dig CH TXT version.bind @resolver
dig +recurse example.com @resolver

# DNSSEC
dig +dnssec example.com @resolver
dig +dnssec +cd example.com @resolver

# Cache snooping
dig internal.example.com @resolver
```

```python
# Scapy: a forged response skeleton (lab only)
from scapy.all import *
ip = IP(dst="resolver", src="authority")
udp = UDP(sport=53, dport=33333)
dns = DNS(id=0x1234, qr=1, qd=DNSQR(qname="example.com"),
          an=DNSRR(rrname="example.com", rdata="192.0.2.1"))
send(ip/udp/dns)
```

A lab authoritative server you control is required to test the race. Do not
send forged DNS to a production resolver.

## Deployment Matrix

| Resolver | Default | Practical difference |
| --- | --- | --- |
| BIND 9 | Random ID and port | `dnssec-validation` may be off |
| Unbound | Random ID and port | DNSSEC by default |
| dnsmasq | Random ID, limited port | Small cache, local network |
| PowerDNS Recursor | Random ID and port | DNSSEC validation |
| Windows DNS | Random ID and port | DNSSEC support depends |
| CoreDNS | Plugin-dependent | The forward plugin may not validate |
| Cloud resolver | Managed | Hardened; not a target |

## Proof Minimum

A triager accepts this class only with:

1. The resolver and the client network.
2. The forged response and the answer the resolver cached.
3. A control query before and after.
4. The vector: ID, port, bailiwick, fragmentation, or DNSSEC.
5. The TTL and the affected clients.
6. A lab reproduction, not a production poisoning.

A cache snoop is not proof. Show the forged answer being served.

## False-Positive Traps

- **The resolver is a forwarder.** It may forward to a validating resolver;
  the forgery is rejected upstream.
- **DNSSEC is enforced.** A signed zone rejects the forged answer.
- **The cache is per-client.** A snoop that only works from the same host is
  not shared.
- **The response is not cached.** A TTL of 0 means no persistence.
- **The resolver is not recursive.** A stub resolver does not cache.
- **The network blocks forged packets.** A local lab may not reflect
  production.

## Impact Ceiling

This class reaches:

- Traffic redirection to an attacker host.
- Certificate issuance through a poisoned domain validation.
- Mail interception through MX redirection.
- Credential phishing on a trusted name.
- Internal service discovery poisoning.

It does not reach code execution. The ceiling is the protocol that trusts
DNS: HTTP, TLS, mail, and service discovery.

Severity depends on the name. A marketing domain is medium; a bank or a
certificate authority domain is critical; an internal service name is high
for lateral movement.

A poison that survives a TTL of 0 is not persistent; a 24-hour TTL is.

A poisoned NS or MX is more impactful than a single A; it redirects a whole
zone or a mail path. A poisoned TXT can break a domain verification or a
SPF/DKIM check. A poisoned CAA can block certificate issuance.

## Chains

- **DNS -> certificate.** Poison the domain validation, then obtain a
  certificate.
- **DNS -> mail.** Redirect MX, then intercept a password reset.
- **DNS -> internal service.** Poison an internal name, then reach the
  attacker's service.
- **DNS -> cache -> clients.** A long TTL keeps the poison after the race.

## Disclosed Anchors

- CVE-2008-1447: the Kaminsky DNS cache poisoning vulnerability.
- CWE-345: Insufficient Verification of Data Authenticity.
- CWE-350: Reliance on Reverse DNS Resolution for a Security-Critical Action.
- RFC 5452: mitigations for cache poisoning.

No public program report with a verifiable id was available when this file was
written. The probes and proof patterns are practitioner experience.

## Failure Modes

- **Randomization.** The resolver uses a strong ID and port.
- **DNSSEC.** The zone is signed and validated.
- **Bailiwick.** The resolver rejects out-of-zone records.
- **Rate limit.** The resolver rate-limits responses.
- **Network.** The attacker cannot reach the resolver's egress.
- **Forwarder.** A validating forwarder rejects the forgery.
- **Rate limit.** The resolver rate-limits the response flood.
- **Cache TTL.** A short TTL limits the persistence.
- **0x20.** The resolver checks the query-name case.
- **Source port.** The resolver uses a wide random port range.
- **Bailiwick.** The resolver rejects out-of-zone records.
- **Forwarder validation.** The forwarder validates upstream answers.
- **Client pinning.** The client uses a pinned resolver or DoH.
- **Response rate limit.** The resolver drops a flood of responses.
- **Port randomization.** The source port is unpredictable.
- **0x20.** The query-name case is checked.

## When Not to Use

- The resolver is a managed cloud resolver with DNSSEC.
- The program excludes DNS or network testing.
- The target has no recursive resolver.
- The only resolver is a stub on the client.
- The test would require forging traffic on a production network.

## Tooling Details

```bash
# Resolver version
dig CH TXT version.bind @resolver

# Recursion and DNSSEC
dig +recurse example.com @resolver
dig +dnssec example.com @resolver

# Cache snooping
dig internal.example.com @resolver

# Query a specific authoritative server
dig @ns1.example.com example.com A +norecurse
```

A local authoritative server (NSD, Knot, or a Python UDP server) lets you
test bailiwick and the race without touching a production resolver.

## Tooling and Lab Setup

```bash
# A local Unbound with a test zone
unbound -d -c unbound.conf

# Query the local resolver
dig @127.0.0.1 example.test

# Capture DNS
tcpdump -i any -n udp port 53

# Scapy
python -c "from scapy.all import *; print(DNS)"
```

Use a lab resolver and a zone you control. Test the bailiwick and the DNSSEC
behavior before attempting a race.

## Detection Engineering

- A response with an out-of-bailiwick record.
- A sudden change in an A or MX record for a domain.
- A resolver answering for internal names from an external client.
- A high rate of DNS responses to one query.
- A DNSSEC validation failure.
- A response with a record for a zone the resolver did not ask about.
- A TTL change for a sensitive name.
- A response with a mismatched query-name case.
- A resolver that answers for an internal name from an external client.
- A response with an NS or MX record for another zone.
- A resolver that answers with a different TTL than the authority.
- A client that receives an answer from an unexpected resolver.
- A cache entry with a suspiciously long TTL.
- A DNSSEC validation failure for a signed zone.

## Remediation

- Enforce DNSSEC validation.
- Randomize source ports and transaction IDs.
- Apply bailiwick checks.
- Disable open recursion; allow only known clients.
- Rate-limit responses and use a local root.
- Monitor for record changes and validation failures.
- Use a validating resolver in front of every forwarder.
- Restrict recursion to known clients and networks.
- Use a local root and a validating resolver.
- Alert on DNSSEC validation failures and record changes.
- Use a response-rate limit on the resolver.

## Case Shapes

- **Open resolver.** A university resolver allows recursion from the
  internet; a race poisons a bank domain.
- **Internal resolver.** An employee resolver is reachable from a compromised
  host; an internal name is poisoned.
- **Forwarder.** A CoreDNS forward plugin does not validate DNSSEC; the
  upstream answer is trusted.
- **Mail gateway.** An MX record is poisoned; password reset emails go to the
  attacker.
- **Certificate issuance.** A DNS-01 challenge is poisoned; the CA issues a
  certificate for the attacker.
- **Internal resolver.** An employee resolver is reachable from a compromised
  host; an internal admin name is poisoned.

## Bypass Matrix

| Control | Bypass | Note |
| --- | --- | --- |
| Random ID | Many queries in a race | Kaminsky |
| DNSSEC | An unsigned zone | The chain does not cover |
| Bailiwick | A delegation in the same zone | In-bailiwick |
| Rate limit | Distributed queries | A botnet or many hosts |
| Forwarder | Poison the forwarder's upstream | A weaker resolver |

## Resolver Hardening Checklist

- Recursion is limited to known clients.
- DNSSEC validation is on and the chain is anchored.
- Source ports and transaction IDs are randomized.
- Bailiwick checks reject out-of-zone records.
- The resolver does not answer for internal names from external clients.
- Response-rate limiting is on.
- The resolver version is patched.
- The resolver is monitored for record changes.

## Operator Checklist

1. Identify the resolver and its recursion policy.
2. Check DNSSEC validation.
3. Test cache snooping.
4. Test the bailiwick with a controlled zone.
5. Record the version and the cache TTL.
6. Do not poison a production resolver; use a lab.
7. Record the resolver version and the DNSSEC state.
8. Check the TTL and the client scope.
9. Test the bailiwick with a controlled zone.
10. Record the forged answer and the TTL.
11. Check the resolver ACL and the DNSSEC chain.
12. Record the client network and the cache scope.
