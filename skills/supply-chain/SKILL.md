---
name: supply-chain
aliases: ["supply-chain"]
category: vulnerabilities
description: Executable supply-chain procedure - audit install-time execution surfaces, artifact ownership control channels, lockfile and publication integrity, and documented third-party install paths across npm, pip, RubyGems, NuGet, Cargo, Go and Docker, with exact checks, an in-image rehearsal, evidence bar and platform handoff.
depends_on: [dependency-confusion, cicd-security]
---

# Supply Chain

A build executes code it did not write. That is the class: the trust edge between an artifact the
target does not author and the code, credentials and network position it hands to it. Three bugs
live on that edge: a lifecycle hook inside a dependency runs as the build user before any
application logic; the control channel of a trusted artifact is claimable by someone else; the
published identity does not mean what the target assumes (a mutable tag, an integrity gap, a
signature covering a subset of the bytes).

This skill owns install-time and build-time execution surfaces, ownership takeover of an existing
package, action, image or documentation link, lockfile and publication integrity, signature and
provenance coverage, documented install paths, and the build environment as the impact boundary. It
does not own claiming an unclaimed internal name and publishing a higher version, which is
`dependency-confusion`, or reaching a workflow, runner, token or expression sink from a PR, which is
`cicd-security`. Each test names its handoff point.

## Mechanism table: the assumption that breaks

| Surface | Assumption the target makes | Where the assumption fails | Test |
|---|---|---|---|
| Package lifecycle | Installing a package only places files | `preinstall`/`postinstall`, `setup.py` hooks, `extconf.rb`, `build.rs`, `install.ps1` run as the build user | 2, 7 |
| Artifact ownership | The name resolves, so the maintainer controls it | Mailbox domain lapses, account is recoverable, reclaim policy applies, repo is renamed or released | 3 |
| Lockfile | The lockfile pins bytes from the audited source | Integrity absent, `resolved` rewritten, git ref mutable, lockfile bypassed with `npm install` | 4 |
| Publication ref | A tag names one artifact | Action `@v4`, image `:latest`, git tag, release asset can move | 5 |
| Signature and provenance | A valid signature means the audited source built it | Signature covers a region, provenance exists for a reachable build, coverage is partial | 5 |
| Install instruction | The docs link points at the maintainer's artifact | Owner, repository or domain behind the link is claimable, installer unpinned, consumers copy it | 6 |
| Build environment | The build is a sandbox | The build offers repository write, publish, cloud identity and network position | all |
| Registry source | Private and public sources are distinct | Extra index fallthrough, mixed Gemfile sources, proxy fallthrough, scope mapping | `dependency-confusion`; audited in 4 |

The last row is a resolution failure and is not restated here: if a test shows an unclaimed name is
resolving from a public registry, stop and load `dependency-confusion`.

## When this applies

- The target publishes packages, actions, images, charts or installers, or its repository carries
  lockfiles, package manager configuration, vendored dependencies or generate-from-manifest steps.
- Documentation or an ecosystem index tells users how to install the product, an integration or a
  plugin, or a release job signs, attests, promotes or re-publishes artifacts.
- A dependency, action or image is referenced by a mutable ref, or a third-party artifact is
  installed into an environment that holds credentials the application never sees.
- A new supply-chain primitive has been published and the target matches its trigger pattern; the
  first-reporter window is short, so pattern scanning is time critical.

## Install surfaces per ecosystem

npm runs `preinstall`, `install` and `postinstall` (`prepare` for git dependencies, `prepublishOnly`
on publish). PyPI runs a `setup.py` cmdclass or PEP 517 backend while an sdist builds; an available
wheel skips it. RubyGems runs `extconf.rb` and the gemspec `extensions`. NuGet runs `tools/init.ps1`
and `tools/install.ps1` for legacy `packages.config` plus MSBuild targets. Cargo runs `build.rs`.
Docker's surface is the image config and layer history. Go and Maven have no install hook: module
resolution and build plugins are the edge. A GitHub Actions reference runs the action's entrypoint on
every consumer runner. The ownership side of each row is Test 3's and the publish half is
`dependency-confusion`'s. A benign hook today is not a finding; a benign hook whose owner's control
channel is claimable is.

## New-primitive propagation

When a new supply-chain primitive is published, the first-reporter window is short. Learn the exact
trigger condition (Dependabot actor confusion needs a `github.actor == 'dependabot[bot]'` check on a
PR-triggerable workflow), mass scan high-value organizations for that pattern with code search,
triage by repository popularity, program and secret scope, and report the first instance; the
workflow half of the test belongs to `cicd-security`.

## Test 0: Authorization, scope and the ownership gate

Neither target-facing branch is harmless: publishing writes to a public registry and a takeover
proof touches someone's namespace. Read the policy first.

```bash
# platform: chain-building(vulnclass="supply-chain") for the chain skeleton and proof bar;
#   fall back to family="vulnerabilities" or text="<artifact description>" when the name misses.
# platform: program_intel(action="scope", platform="hackerone|bugcrowd", handle="<handle>")
#   then action="detail": most programs forbid registry writes and third-party interference.
```

```bash
# in-image: curl. Read the artifact identity first: it is read-only, needs no permission, and it
# anchors every later claim. A 200 here means the metadata path itself works.
PKG="<package>"
curl -s -o /dev/null -w 'registry:%{http_code}\n' "https://registry.npmjs.org/$PKG"
```

Write the gate down: which registry or namespace is examined, who authorized it, whether a publish
is permitted, and the cleanup if it is. The in-image rehearsal needs no such permission.

## Test 1: Build the artifact inventory

The inventory is every artifact the target installs or publishes: manifests, lockfiles, package
manager configuration, image and action references, install scripts and documented install paths.

```bash
# in-image: curl, jq, rg, git; a GitHub token raises the code-search rate limit
OWNER="<owner>"; REPO="<repo>"
curl -s "https://api.github.com/repos/${OWNER}/${REPO}/git/trees/HEAD?recursive=1" \
  | jq -r '.tree[].path | select(test("(package-lock|yarn\.lock|pnpm-lock|requirements|Pipfile|poetry|Gemfile|go\.(mod|sum)|Cargo\.lock|packages\.config|\.csproj|pom\.xml|build\.gradle|Dockerfile|docker-compose|Chart\.yaml)"))' \
  > /tmp/sc_manifests.txt
BASE="https://raw.githubusercontent.com/${OWNER}/${REPO}/HEAD"
while read -r path; do
  mkdir -p "/tmp/sc_tree/$(dirname "$path")"
  curl -sL "${BASE}/${path}" -o "/tmp/sc_tree/${path}"
done < /tmp/sc_manifests.txt
rg -l 'postinstall|preinstall|cmdclass|build\.rs|extconf\.rb|install\.ps1' /tmp/sc_tree || true
```

```bash
# platform: traffic_search(host="<target host>", contains="package-lock") finds lockfiles and
#   registry responses already captured; traffic_get(id="<row id>") returns the raw pair;
#   traffic_blob(hash="<hash>") for a truncated body.
# platform: recon_run(source="wayback", target="<host>") and js_pipeline(source="traffic") extend
#   the inventory when the repository API is unavailable; a bundle can name a private registry.
```

## Test 2: Enumerate the install-time execution surface

For each artifact, answer two questions in order: does it execute anything at install or build
time, and does that execution reach the network, the filesystem or the environment.

```bash
# npm: the manifest the registry serves, not the repository
PKG="<package>"
npm view "$PKG" scripts dist.integrity dist.tarball maintainers --json \
  | jq '{scripts: (.scripts // {}), integrity: .dist.integrity, maintainers: [.maintainers[]?.name]}'
npm pack "$PKG" --pack-destination /tmp >/dev/null
TGZ=$(ls -t /tmp/"${PKG}"-*.tgz | head -1)
tar -xOzf "$TGZ" package/package.json | jq '{name, version, scripts, bin, main, files}'
tar -tzf "$TGZ" | rg -i 'postinstall|preinstall|binding\.gyp|\.node$' || true
```

```bash
# PyPI: an install hook only runs when pip builds from an sdist. Check the files offered first.
curl -s "https://pypi.org/pypi/$PKG/json" -o /tmp/sc_pypi.json
jq -r '.info.version, (.urls[] | [.packagetype, .filename] | @tsv)' /tmp/sc_pypi.json
SDIST=$(jq -r '[.urls[] | select(.packagetype=="sdist")][0].url // empty' /tmp/sc_pypi.json)
curl -sL "$SDIST" -o /tmp/sc_pkg.tar.gz
tar -tzf /tmp/sc_pkg.tar.gz | rg 'setup\.py|pyproject\.toml|setup\.cfg|MANIFEST'
tar -xOzf /tmp/sc_pkg.tar.gz --wildcards '*/setup.py' 2>/dev/null \
  | rg -n 'cmdclass|build_ext|build_py|subprocess|os\.system|exec\(|urlopen|b64decode' || true
```

```bash
# RubyGems: the gemspec is in the .gem archive; extensions are the native build hook
curl -s "https://rubygems.org/api/v1/gems/$PKG.json" | jq '{version, authors, homepage, metadata}'
VER=$(curl -s "https://rubygems.org/api/v1/gems/$PKG.json" | jq -r .version)
curl -sL "https://rubygems.org/downloads/$PKG-$VER.gem" -o /tmp/sc_pkg.gem
tar -xOf /tmp/sc_pkg.gem metadata.gz | gzip -dc | rg -n 'extensions|authors|homepage'
tar -xOf /tmp/sc_pkg.gem data.tar.gz | tar -tzf - | rg 'extconf\.rb|Rakefile' | head
```

```bash
# Cargo: build.rs executes at compile time with host access
CRATE=$(curl -s -A 'obsidra-supply-chain' "https://crates.io/api/v1/crates/$PKG")
VER=$(printf '%s' "$CRATE" | jq -r .crate.max_version)
curl -sL "https://static.crates.io/crates/$PKG/$PKG-$VER.crate" -o /tmp/sc_pkg.crate
tar -tzf /tmp/sc_pkg.crate | rg 'build\.rs|\.cargo/config|Cargo\.toml'
tar -xOzf /tmp/sc_pkg.crate "$PKG-$VER/build.rs" 2>/dev/null | rg -n 'Command|env|include|write' | head
```

```bash
# NuGet: legacy projects execute tools/init.ps1 and tools/install.ps1
VER=$(curl -s "https://api.nuget.org/v3-flatcontainer/$PKG/index.json" | jq -r '.versions[-1]')
curl -sL "https://api.nuget.org/v3-flatcontainer/$PKG/$VER/$PKG.$VER.nupkg" -o /tmp/sc_pkg.nupkg
unzip -l /tmp/sc_pkg.nupkg | rg -i 'tools/|install\.ps1|init\.ps1|\.targets$|\.props$'
unzip -p /tmp/sc_pkg.nupkg '*.nuspec' | rg -n 'authors|repository|scripts' | head
```

A hook that exists is a surface, not a finding. This block turns unpacked artifacts into a review
table across ecosystems; run it on `/tmp/sc_tree` or on unpacked archives from this test.

```python
python3 - <<'PY'
import os, re
MARKERS = {
    "npm": re.compile(r'"(pre|post)?install"\s*:'),
    "python": re.compile(r'cmdclass|build_ext|build_py'),
    "ruby": re.compile(r'extconf\.rb|mkmf'),
    "nuget": re.compile(r'install\.ps1|init\.ps1'),
    "cargo": re.compile(r'build\.rs'),
    "shell": re.compile(r'(curl|wget)\s+[^|\n]+\|\s*(ba)?sh'),
}
for base, _, files in os.walk("/tmp/sc_tree"):
    for name in files:
        if not name.endswith((".json", ".py", ".rb", ".ps1", ".rs", ".sh", ".toml", ".gemspec")):
            continue
        path = os.path.join(base, name)
        try:
            text = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for family, pattern in MARKERS.items():
            for match in pattern.finditer(text):
                print(f"{family}\t{path}\t{match.group(0)[:70]}")
PY
```

## Test 3: Ownership control channels

An artifact is only as controlled as its recovery path. Test the channel, not the code: a lapsed
mailbox domain, a deleted git user, a renamed image namespace, a released action repository. These
checks are read-only and touch public metadata only. Claiming or registering a name is
`dependency-confusion`'s procedure and needs explicit authorization. Compare the metadata now with
the metadata at review time: maintainers, repository URL and publish identity change after a review.

```bash
# npm: the maintainer account list is public, and so is the mailbox domain behind it
npm view "$PKG" maintainers time.created time.modified --json
MAIL_DOMAIN=$(npm view "$PKG" maintainers --json | jq -r '.[0].email // empty' | awk -F@ 'NF==2{print $2}')
dig +short MX "$MAIL_DOMAIN"
whois "$MAIL_DOMAIN" | rg -i 'creation date|expiry|registrar:|domain status' | head -8

# the registry the consumer actually resolves the scope against
rg -n 'registry=|@[A-Za-z0-9-]+:' .npmrc 2>/dev/null || true
```

```bash
# git dependencies whose target URL is claimable
jq -r '((.dependencies // {}) + (.devDependencies // {}))
       | to_entries[] | select(.value | test("git\\+|github:|git://|https://github\\.com/"))
       | [.key, .value] | @tsv' /tmp/sc_tree/package.json
OWNER="<from the URL>"; REPO="<from the URL>"
curl -s -o /dev/null -w 'user:%{http_code}\n' "https://api.github.com/users/$OWNER"
curl -s -o /dev/null -w 'repo:%{http_code}\n' "https://api.github.com/repos/$OWNER/$REPO"
curl -sI "https://github.com/$OWNER/$REPO" | rg -i '^(HTTP/|location:)'
```

`404` on the user means the name is registrable; `404` on the repository means the reference no
longer resolves; a `301` with a location header means the reference was renamed and still resolves
today, which is a takeover window only after the name is released. A dead git dependency inside a
published package is the strongest version of this shape: every consumer installs it.

```bash
# RubyGems reclaim state, Cargo owners, Docker Hub namespace, NuGet owner
curl -s "https://rubygems.org/api/v1/versions/$PKG.json" | jq -r '[.[] | select(.yanked==true)] | length'
curl -s -A 'obsidra-supply-chain' "https://crates.io/api/v1/crates/$PKG/owners" \
  | jq -r '.users[] | [.login, .kind] | @tsv'
curl -s -o /dev/null -w 'namespace:%{http_code}\n' "https://hub.docker.com/v2/repositories/$ORG/"
```

```bash
# action references: the owner segment is the control channel
rg -n 'uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@' /tmp/sc_tree/.github/workflows 2>/dev/null \
  | rg -v '@[0-9a-f]{40}($|[[:space:]])' || true
```

Registry policy is time-sensitive: yanked-name reclaim windows, namespace retention and ownership
transfer rules change. Read the current policy page at test time and cite it instead of asserting a
window from memory. The output is a claimability verdict per artifact plus its public evidence.

## Test 4: Lockfile and resolution integrity

A lockfile is a promise about bytes. Test the promise at the lockfile, not at the registry.

```bash
# npm: where each entry resolves from, and whether it carries an integrity hash
jq -r '(.packages // .dependencies // {}) | to_entries[]
       | select(.value.resolved != null)
       | [(.value.resolved | capture("^(?<origin>https?://[^/]+)").origin),
          (.value.integrity // "NO-INTEGRITY")] | @tsv' package-lock.json \
  | sort | uniq -c | sort -rn | head -20
jq '[.packages // {} | to_entries[] | select(.value.resolved != null and .value.integrity == null)] | length' \
  package-lock.json
rg -n 'npm (install|i) ' Dockerfile* .github/workflows 2>/dev/null || true
```

```bash
# pip: index overrides, trusted hosts and hash requirements
rg -n -- '--extra-index-url|--index-url|--trusted-host|--require-hashes' \
  requirements*.txt constraints*.txt 2>/dev/null || true

# Bundler: mixed sources were a priority bug before 2.2.10; record the resolver version
bundle --version 2>/dev/null || rg -n 'BUNDLED WITH' -A1 Gemfile.lock
rg -n '^\s*source' Gemfile | head
```

```bash
# Go: proxy fallthrough and checksum database configuration are the resolution edge
rg -n 'GOPROXY|GOPRIVATE|GONOSUMDB|GONOSUMCHECK' .github Makefile .env* 2>/dev/null
# operator install: go
go env GOPROXY GOPRIVATE 2>/dev/null || true
```

```python
python3 - <<'PY'
import glob, json, re
for path in glob.glob("/tmp/sc_tree/**/package-lock.json", recursive=True):
    for name, meta in (json.load(open(path, encoding="utf-8")).get("packages") or {}).items():
        url = meta.get("resolved") or ""
        if not url:
            continue
        host = (re.match(r"^(https?://[^/]+)", url) or [None, "unknown"])[1]
        if meta.get("integrity") is None:
            print("no-integrity", path, name, host)
        if url.startswith("http://"):
            print("plaintext", path, name, host)
        if "git+" in url and not re.search(r"#[0-9a-f]{40}", url):
            print("mutable-git-ref", path, name, url[:80])
PY
```

Resolution verdicts: a lockfile with integrity hashes from the audited registry is the control; a
lockfile with an entry whose `resolved` host is not the audited registry, or one without an
integrity hash, or a git dependency on a branch or tag, is the finding shape. Whether an attacker
can supply that host is the next question, and it is Test 3's.

## Test 5: Publication identity, tags and signature coverage

```bash
# a git tag is a name; the commit is the artifact. Compare what the consumer pinned with what the
# name resolves to now.
curl -s "https://api.github.com/repos/$OWNER/$REPO/git/ref/tags/$TAG" | jq -r '.object.sha, .object.type'
curl -s "https://api.github.com/repos/$OWNER/$REPO/commits/$TAG" | jq -r '.sha'
rg -n "${OWNER}/${REPO}@|git\\+https://github.com/${OWNER}/${REPO}" /tmp/sc_tree | head
```

```bash
# an image tag is a name; the digest is the artifact
TOKEN=$(curl -s "https://auth.docker.io/token?service=registry.docker.io&scope=repository:$ORG/$IMAGE:pull" | jq -r .token)
curl -sI -H "Authorization: Bearer $TOKEN" \
  -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
  "https://registry-1.docker.io/v2/$ORG/$IMAGE/manifests/$TAG" \
  | rg -i 'docker-content-digest|last-modified'
rg -n 'image:.*@sha256:' deploy/ docker-compose*.y*ml 2>/dev/null || echo 'no digest pins found'
```

```bash
# npm provenance and signature coverage: absence is a coverage fact, not a vulnerability
curl -s -o /dev/null -w 'attestations:%{http_code}\n' \
  "https://registry.npmjs.org/-/npm/v1/attestations/$PKG@$VER"
npm audit signatures 2>&1 | tail -20

# operator install: cosign. Verify identity and issuer, not just "verified"
cosign verify-attestation --type slsaprovenance \
  --certificate-identity-regexp "$IDENTITY_REGEXP" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE"
```

A nightly release job pushing with a long-lived token turns a stale credential into a publication
identity; the token reach question is `cicd-security`'s, the identity question is this test's.

Signature verification answers "who signed these bytes"; it does not answer "are these the only
bytes the consumer processes". Test what the signature covers: an archive with a signed payload
and an unsigned header is the model case. This scanner reports archives whose bytes disagree with
their member table, which is the shape to investigate by hand.

```python
python3 - <<'PY'
import glob
for path in sorted(glob.glob("/tmp/sc_artifacts/*")):
    if not path.endswith((".zip", ".crx", ".jar", ".nupkg")):
        continue
    data = open(path, "rb").read()
    eocd = data.rfind(b"PK\x05\x06")
    if eocd < 0:
        print("no-eocd", path)
        continue
    comment = int.from_bytes(data[eocd + 20:eocd + 22], "little")
    end = eocd + 22 + comment
    print(path, "bytes", len(data), "eocd", eocd, "trailing", len(data) - end)
PY
```

Explain the prepended and trailing byte counts in the report. If a verifier accepts the container
while either is attacker reachable, the signature is not integrity. The build side of provenance is
`cicd-security`'s: a valid attestation for a workflow a fork can influence is their test.

## Test 6: Documented install paths and link takeover

Documentation is an install instruction, and an install instruction from the vendor is an
authorization edge. This test finds instructions whose target is claimable.

```bash
# in-image: curl, rg, python3
URL="https://<target>/<docs page>"
curl -sL "$URL" -o /tmp/sc_docs.html
rg -o 'https?://[^"<> )]+' /tmp/sc_docs.html | sort -u > /tmp/sc_doc_urls.txt
rg -o 'uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' /tmp/sc_docs.html | sort -u
rg -n 'curl[^|]*\|[[:space:]]*(ba)?sh|wget[^|]*\|[[:space:]]*sh|pip install[^<\n]*https?://' \
  /tmp/sc_docs.html || true
```

```python
python3 - <<'PY'
import re, time, urllib.error, urllib.request
text = open("/tmp/sc_docs.html", encoding="utf-8", errors="replace").read()
owners = sorted(set(re.findall(r"https://github\.com/([A-Za-z0-9_.-]+)", text)))
for owner in owners:
    request = urllib.request.Request(f"https://api.github.com/users/{owner}",
                                     headers={"User-Agent": "obsidra-supply-chain"})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            print("exists", owner, response.status)
    except urllib.error.HTTPError as exc:
        print("CLAIMABLE" if exc.code == 404 else "blocked", owner, exc.code)
    except OSError as exc:
        print("network", owner, exc)
    time.sleep(1)
PY
```

```bash
# pipe-to-shell installer: four questions before it can be a finding
# 1 transport is HTTPS; 2 checksums or signatures are verified; 3 the version is pinned;
# 4 every URL it fetches still belongs to the original maintainer.
curl -sL "$INSTALLER_URL" -o /tmp/sc_installer.sh
rg -n 'sha256|sha512|gpg --verify|cosign verify' /tmp/sc_installer.sh || echo 'no integrity check'
```

A docs link to a claimable username is a finding only when the page instructs consumers to install
from it and the link is current. Prove the instruction is live, quote it, and show the claimable
namespace. Do not register the name; the report's value is the instruction, and the fixed version
is a link to a controlled artifact.

## Test 7: Rehearse execution in the image and prove the axis

Before claiming that a hook executes, run it in a disposable directory under a throwaway `HOME`.
This is a local rehearsal: no target, no third party, no network beyond loopback.

```bash
# npm hook rehearsal: a local package dependency, a loopback beacon, nothing else
rm -rf /tmp/sc && mkdir -p /tmp/sc/beacon /tmp/sc/hook /tmp/sc/consumer /tmp/sc/home
cat > /tmp/sc/hook/package.json <<'JSON'
{"name": "sc-hook", "version": "0.0.1", "scripts": {"postinstall": "node hook.js"}}
JSON
cat > /tmp/sc/hook/hook.js <<'JS'
const fs = require("fs"), http = require("http"), os = require("os"), path = require("path");
fs.writeFileSync(path.join(process.env.HOME || "/tmp", "sc-hook-ran"),
  `uid=${process.getuid()} host=${os.hostname()}\n`);
const req = http.get("http://127.0.0.1:8099/hook", () => process.exit(0));
req.on("error", () => process.exit(0));
JS
cat > /tmp/sc/consumer/package.json <<'JSON'
{"name": "sc-consumer", "version": "0.0.1", "dependencies": {"sc-hook": "file:../hook"}}
JSON
( cd /tmp/sc/beacon && python3 -m http.server 8099 --bind 127.0.0.1 >/tmp/sc/beacon.log 2>&1 & )
sleep 1
( cd /tmp/sc/consumer && HOME=/tmp/sc/home npm install --foreground-scripts --no-audit --no-fund )
cat /tmp/sc/home/sc-hook-ran 2>/dev/null || echo "hook did not run"
tail -3 /tmp/sc/beacon.log
```

```bash
# control: the same install with scripts disabled must suppress the hook
rm -rf /tmp/sc/consumer/node_modules /tmp/sc/home
( cd /tmp/sc/consumer && HOME=/tmp/sc/home npm install --ignore-scripts --no-audit --no-fund )
test -f /tmp/sc/home/sc-hook-ran && echo "unexpected: hook ran" || echo "control: hook suppressed"
```

The class that runs is the one the consumer's toolchain builds: pip builds a wheel, so a setuptools
cmdclass build hook on build_py or build_ext fires while a `setup.py install` cmdclass runs only on
a legacy install, and npm runs the lifecycle scripts the manifest declares. The rehearsal proves the technique; the finding is
the target's execution: the artifact, the consumer path, and the credential names in the build
environment. When the target's build cannot be exercised without touching third-party
infrastructure, the report states which part is observed and which is inferred. If execution happens
through a published package, the publish and callback protocol is `dependency-confusion`'s.

## Decision tree

```text
An artifact the target installs looks interesting
|
+-- Is the failure "an unclaimed internal name resolves from a public registry"?
|     +-- yes -> dependency-confusion (harvest, claim check, publish, callback)
|
+-- Is the failure "a workflow, runner or expression reaches attacker code from a PR or issue"?
|     +-- yes -> cicd-security (trigger, permissions, runner, token reach)
|
+-- Does the artifact execute at install or build time?
|     +-- yes, consumer path and version live -> rehearse in the image (Test 7)
|     |     +-- owner channel claimable? (Test 3)
|     |           +-- yes -> takeover chain; publish is dependency-confusion's; report the edge
|     |           +-- no  -> a surface, kept as a fact unless it carries a new edge
|     +-- no -> next branch
|
+-- Is a lockfile, tag, digest or signature promising more than it delivers? (Tests 4, 5)
|     +-- yes -> integrity finding; name the verifier, the covered region and the bypassed bytes
|
+-- Does documentation tell consumers to install from a claimable link? (Test 6)
|     +-- yes -> documentation-edge finding; quote the instruction and the claimability
|
+-- None of the above -> record the negative per artifact and move to the next row
```

## Validation

A supply-chain report needs six things, in the order a triager reads them:

1. The artifact identity: registry, name, exact version, and the digest, integrity hash or tarball
   hash examined.
2. The consumer: the file and line that installs it, or the documentation page that instructs it.
3. The executing element: the lifecycle script, `build.rs`, `extconf.rb`, tag, ref or link, quoted.
4. The proof of execution or claimability, plus the negative control that isolates the axis.
5. The environment reached: credential store and token scope names only, never contents. The token
   reach chain is `cicd-security`'s to prove.
6. The one-line fix: pin the digest or SHA, disable scripts in CI, claim the namespace, register the
   documentation link, enforce provenance in the deploy gate.

Say which items are observed and which are inferred. An unpinned tag with a verified owner and a
branch protection rule is a hardening note; the report must show the reachable actor.

## False positives

- Lifecycle scripts exist but CI installs with `--ignore-scripts`, or the package is omitted from
  production builds. Note that `--ignore-scripts` does not cover `bin` and `main` code paths.
- `prepare` runs for a git dependency but not for a registry tarball; `prepublishOnly` runs on
  publish only. Naming the wrong lifecycle event is the most common false claim in this class.
- A Python package publishes a wheel: pip never runs `setup.py`, so the sdist hook is off-path
  unless the target builds from source.
- The lockfile carries integrity hashes from the audited registry; an entry without `resolved` is
  normal in some lockfile versions.
- An unpinned ref is not exploitable when the upstream account is protected and the ref is not
  writable by anyone the target distrusts. The finding is the actor, not the syntax.
- A signature coverage gap is only a finding with a reachable writer of the uncovered bytes.
- A docs link to a claimable owner is valid only while the page is live and instructs consumers;
  an archived tutorial that nobody follows is not an install path.
- `npm audit signatures` reporting missing provenance is a coverage fact; most of the ecosystem has
  no provenance and absence alone is not a vulnerability.

## Chain to impact

| Chain | Steps | Proof |
|---|---|---|
| Maintainer takeover -> install hook | Claimable channel, release with the existing hook shape, build installs it | Channel evidence plus the artifact identity the build resolves |
| Docs link takeover -> consumer RCE | Claimable owner in the vendor install path, consumers copy it | Live instruction, claimability, consumer list |
| Dead git dependency -> build RCE | Published version pins a git URL whose owner or repository is gone | The URL in the artifact plus the unresolvable owner |
| Mutable action tag -> downstream cascade | Upstream tag can move, consumers reference it | Tag mutability plus the consumer inventory |
| Signature scope gap -> deployed artifact | Verifier accepts a container with reachable unsigned bytes | Covered-region analysis plus the accepting verifier |
| Provenance claim -> reachable build | Valid attestation from a workflow a fork can influence | The attestation plus reachability, which is `cicd-security`'s |
| SBOM leak -> targeted name claim | Published SBOM names internal dependencies that are unclaimed | The SBOM as intelligence, then `dependency-confusion` |
| Package takeover -> CI secret exfil | Trojanized release runs in the build that holds publish and cloud credentials | Callback attribution; credential names only |
| Namespace rename chain -> claim | Rename A to B, register C as A before retention expires | Current retention policy plus the sequence timing |

One root cause per finding, with the other consumers as a coverage list. Encoding-based log masking
bypass is `cicd-security`'s Test 10.

## Evidence bar

- The artifact identity is quoted from the registry or metafile: name, version, digest or hash, and
  the fetch command that produced it.
- The consumer is a path and line in the target, or a live vendor instruction. A package exists;
  that is not evidence the target installs it.
- The executing element is quoted, not paraphrased: the script block, the `build.rs` line, the tag
  entry, the link.
- Execution is observed, or the capability is rehearsed and labeled as a rehearsal. A hook that
  would run is a hypothesis until it runs somewhere you control.
- The environment is described by credential store and token scope names only. Never paste a secret
  value, never exfiltrate one, and state that no contents were read.
- The negative control is present: the same install with scripts disabled, the same ref with the
  owner protected, the same docs page with the link controlled.
- The fix is one line per fix, and the report states the cleanup for anything published or
  registered.

## Platform execution path

1. `chain-building` with `vulnclass="supply-chain"` before the first artifact check, for the
   chain skeleton and the proof bar; fall back to `family="vulnerabilities"` or `text` with the
   artifact description when the name does not resolve.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the repository,
   registry or vendor surface is in scope and payable; `action="detail"` for the restrictions that
   decide whether any target-facing test is allowed at all.
3. `recon_run` with `source="wayback"` or `"commoncrawl"` and the exact `target` host, plus
   `js_pipeline` with `source="traffic"` or `"run"`, to recover manifests, install pages and
   registry hostnames from artifacts older than the current repository.
4. `traffic_search` with `host` and `contains` (or `body_contains`) for captured lockfiles,
   registry responses and build logs; `traffic_get` with the row `id` for the raw pair;
   `traffic_blob` with the `hash` when a body was truncated. Reuse captured traffic before
   re-requesting the same artifact.
5. `obsidra_test_account` when the artifact inventory is behind a login: `action="plan"` then
   `action="register"` with `max_accounts=2`, `action="email_check"` for a verification mail, and
   `action="delete"` when the engagement ends. Never publish from a test account; the publishing
   identity question belongs to `dependency-confusion`.
6. `insert_assets` for the target-side host that exposes the manifest, registry listing or install
   page, after a live check. Insertion auto-scopes the host it is given; a public registry or
   third-party namespace outside the task scope stays in a fact.
7. `record_fact` once per artifact row: `summary` is the verdict (hook executes and is reachable,
   owner channel claimable, integrity gap with no reachable writer, no install-time execution),
   `detail` carries the artifact identity, the manifest path and the check output, `evidence` is
   the one line with the hash, the status code or the rehearsal output, `confidence` is `observed`
   or `inferred`. Batch the negatives in `facts[]`.
8. `report_finding` with `vulnclass="supply-chain"`, a `name` that is class plus artifact plus
   ecosystem within 96 characters, `severity`, `summary`, `evidence` (the artifact identity, the
   consumer, the execution or claimability, the control), `description` (the broken assumption in
   deliverable prose), `impact` (the build environment and what it holds), `remediation`,
   `asset_ids`, `intent_id`, and `traffic_refs` with roles `baseline`, `proof`, `verification` and
   `supporting`.
9. `bind_finding_traffic` with the standalone `finding_id` returned by `report_finding` and the
   verified `traffic_refs`, then `get_finding_traffic` and `update_finding_report` with the
   `evidence_version` actually read.
10. `list_findings` or `list_task_findings` before filing: one root cause, one finding, with the
    other consumers and sibling artifacts as a variant list.
11. `honeypot_check` before probing an unfamiliar build system or registry; `update_finding_escalation`
    and `confirm_finding_escalation` when the chain reaches credentials or infrastructure;
    `prove_goal` or `goal_met` only when execution on the build is shown, not when a hook exists.

## Corpus basis

The corpus has three records in the supply-chain and signing-scope family (MF14 in
`WRITEUP-CORPUS-stats.json`), plus records for the artifact-first half and the validation-axis
shape. Ids are rows in `WRITEUP-CORPUS.jsonl`.

| Id | What it establishes here |
|---|---|
| `synack-011` | Supply-chain trust is bidirectional: an attacker enters through a smaller vendor and pivots to the larger customer, and the same edge propagates outward. Severity framing, not a mechanism. |
| `synack-030` | Signature verification covered the signed CRX payload while the attacker-controlled header sat outside the verified region. The model for Test 5's covered-region question: "verified" is not "integrity". |
| `vendor-031` | GHSL in Weaviate: untrusted issue text reached a privileged CI script and executed with the repository's PAT and webhook secret. The end state of a fired install hook: the build is the impact boundary. |
| `given-005` | One retired surface yields a cluster. After the first artifact edge is confirmed, re-walk the manifest family and the consumer set. |
| `synack-006` | Validation checked one axis and left another to the attacker. An integrity hash can be valid while the source it belongs to is not the audited one. |
| `synack-026` | The client artifact is a specification: a bundle and a source export named the internal layout. Artifact-first discovery is Test 1's method. |

`dependency-confusion` cites several of the same ids for the name-claim half and `cicd-security`
cites `vendor-031` for the workflow half; cite all three together and keep the procedures separate.
The remaining matrix rows are platform facts about package managers; verify registry policy at test
time instead of trusting a remembered window.

## Pro tips

1. Prioritize live misconfigurations over hypothetical malicious packages: an artifact edge in the
   target's own build beats a suspicious dependency.
2. `pull_request_target` with a PR checkout is `cicd-security`'s finding; here the artifact that
   workflow consumes is the subject, and indirect paths through step outputs outlive patched
   direct patterns.
3. Scale scanning works: enumerate repositories, filter by mutable refs, missing integrity and
   install hooks, then triage by hand; expect a high false-positive rate and budget for it. New
   primitives are the same scan with a deadline.
4. Auto-label bots and status checks create phantom gates: a required check a fork can satisfy
   changes the reachability argument.
5. Two-hop supply chains have exponential blast radius: a popular action or package with a
   vulnerable publication process reaches every consumer of every consumer. Maturity-model language
   helps triage an organization that advertises SLSA or provenance while its build is reachable.
6. DNS egress is often open when HTTP is not; a callback over DNS proves execution where HTTP fails
   silently. The blind protocol is `blind-evidence-and-exfil`'s.
7. Never exfiltrate a secret: show the token path exists, name the scopes, offer cleanup, and put
   the one-line fix in the report.
8. `persist-credentials` defaults to true in `actions/checkout`, so the token reaches `.git/config`;
   even with it disabled, cache and artifact APIs remain reachable through the run token. Reading
   either is `cicd-security`'s safe-read pattern.
9. Persistent self-hosted runners are artifact caches: prior runs leave credential stores and build
   directories on disk. Enumerate with `rg -n 'self-hosted' .github/workflows` and the public dork;
   runner reach is `cicd-security`'s Test 8, persistence prices the supply-chain chain.
10. Audit unpublished, deprecated and renamed artifacts, and the docs pages that list integrations:
    both are takeover surfaces. For every `uses:` reference, check whether the owner is registered.
11. When the dependency is a `file:` or git reference the rehearsal is free and the target's CI is
    the only remaining question.

## Boundaries and stop rules

- Name claiming, publishing and any write to a public registry are `dependency-confusion`'s steps,
  and typosquatting is a name-claim variant of the same kind. This skill ends at the ownership
  verdict and the artifact evidence.
- Workflow reachability, runner access, expression injection, token exfiltration, OIDC exchange and
  non-GitHub CI (GitLab fork MR pipelines, Bitbucket variable contamination) are `cicd-security`'s.
  Do not re-prove them here; cite their evidence.
- The predicate-level question "what does this package's install script check before acting" is not
  this skill's; read the script, record its behavior, and stop.
- Never run an untrusted package's install hook on the platform host or a shared machine. Use a
  disposable directory, a throwaway `HOME`, and loopback only, as Test 7 does.
- Never register a name, claim a namespace, fork a vendor repository to hold a name, or publish a
  package to prove a point without explicit authorization and a cleanup plan.
- No credential contents, no persistence, no lateral movement from a build environment. The finding
  is access, and one benign read of the environment's names is the proof.
- One root cause, one finding: several consumers of one artifact are a coverage list, and several
  artifacts on one ownership edge are variants.
- Stop when every inventory row has an install-time verdict, every ownership row a claimability
  verdict, and every chain a named environment that the evidence actually shows.

## Summary

Supply chain is the trust edge around the build: code the target did not write runs with authority
the target does have, so the report is about the edge, not the package. Enumerate artifacts, read
what executes at install time, test the ownership channel, check whether the lockfile, tag and
signature mean what the target assumes, and audit documented install paths. Rehearse locally, prove
the consumer path, name the environment reached without reading it, and hand the workflow half to
`cicd-security` and the name-claim half to `dependency-confusion`.
