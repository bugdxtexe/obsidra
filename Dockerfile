# syntax=docker/dockerfile:1
#
# Toolchain build stage. The skills library teaches the standard recon/probe
# toolkit (ffuf, httpx, subfinder, katana, naabu, dnsx, interactsh, gau, ...);
# this stage builds those binaries (plus nuclei/sqlmap for ad-hoc manual use)
# so the toolkit the agents may invoke is present in the shipped image. The
# skills themselves teach agent-driven probing, not scanner-driven hunts. Tool
# versions are PINNED below (IN-23; resolved from proxy.golang.org/PyPI on
# 2026-12-11 — bump deliberately, never @latest) and recorded in
# /usr/local/share/obsidra-tools.txt for auditability (exact module versions
# via `go version -m`).
# golang:1.27.5-bookworm, pinned by digest so a retagged base cannot change the build
FROM golang@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS toolbuild
RUN apt-get update && apt-get install -y --no-install-recommends \
      libpcap-dev git make gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*
# One go install per tool: a single multi-module invocation fails opaquely;
# separate installs isolate failures and each tool builds in its own context.
RUN mkdir -p /out \
    && for m in \
      github.com/ffuf/ffuf/v2@v2.3.0 \
      github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
      github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1 \
      github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
      github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 \
      github.com/projectdiscovery/katana/cmd/katana@v1.9.0 \
      github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 \
      github.com/projectdiscovery/interactsh/cmd/interactsh-client@v1.4.1 \
      github.com/projectdiscovery/alterx/cmd/alterx@v0.1.0 \
      github.com/owasp-amass/amass/v4/cmd/amass@v4.2.0 \
      github.com/lc/gau/v2/cmd/gau@v2.2.4 \
      github.com/d3mondev/puredns/v2@v2.1.1 \
      github.com/tomnomnom/waybackurls@v0.1.0 \
      github.com/tomnomnom/unfurl@v0.4.3 \
      github.com/tomnomnom/gf@v0.0.0-20200618134122-dcd4c361f9f5 \
      github.com/tomnomnom/qsreplace@v0.0.3 \
      github.com/tomnomnom/anew@v0.1.1 \
      github.com/jaeles-project/gospider@v1.1.6; \
    do echo "[tools] installing $m"; GOBIN=/out go install "$m" \
      || { echo "FAILED: $m" >&2; exit 1; }; done
# masscan builds from source (no Go module), pinned to a commit (IN-23; was
# HEAD of master at build time). naabu and masscan both need libpcap.
ARG MASSCAN_COMMIT=8e6b3b0c07a81e8ea61d557c06134a21a6881614
RUN git clone https://github.com/robertdavidgraham/masscan /masscan \
    && git -C /masscan checkout "${MASSCAN_COMMIT}" \
    && make -C /masscan -j4 \
    && cp /masscan/bin/masscan /out/masscan
RUN cd /out && { for b in *; do [ -x "$b" ] || continue; echo "== $b"; go version -m "$b" | sed -n '1,4p'; done; } > /out/obsidra-tools.txt

# Runtime image (no compilation inside the image): only common tools are installed, plus a **prebuilt Linux single binary**.
# python:3.12-slim-bookworm, pinned by digest for the same reason
FROM python@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df
ARG TARGETARCH
# Common tools: ripgrep / curl / vim, plus a set of recon staples (add or remove as needed).
# Node is installed from NodeSource as 20.x: bookworm's apt nodejs is 18, and
# Playwright requires >=20. IN-23: no `curl | bash` — the NodeSource signing
# key is fetched to a file, its fingerprint is verified against the pinned
# value (enforced at build time), dearmored into a keyring, and nodejs comes
# from the signed-by apt repo like any other package.
ARG NODESOURCE_KEY_FINGERPRINT=6F71F525282841EEDAF851B42F59B5F99B1BE0B4
RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl gnupg ripgrep wget vim git jq unzip \
      dnsutils iputils-ping netcat-openbsd inetutils-telnet whois nmap \
      libpcap0.8 sqlmap \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource.gpg.key -o /tmp/nodesource.gpg.key \
    && gpg --show-keys --with-fingerprint /tmp/nodesource.gpg.key | tr -d ' \n' | grep -q "${NODESOURCE_KEY_FINGERPRINT}" \
    && gpg --dearmor -o /usr/share/keyrings/nodesource.gpg /tmp/nodesource.gpg.key \
    && rm -f /tmp/nodesource.gpg.key \
    && echo "deb [signed-by=/usr/share/keyrings/nodesource.gpg] https://deb.nodesource.com/node_20.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update && apt-get install -y --no-install-recommends nodejs \
    && rm -rf /var/lib/apt/lists/*
# Preinstall Playwright MCP/CLI, playwright and mobile-mcp (globally) so
# runtime no longer downloads them via npx; --with-deps provisions chromium
# and its system dependencies, so the container's MCP/CLI works on first
# start without downloading a browser.
# IN-23 pass-5: the four globals and their FULL transitive closure are frozen
# in docker/npm-globals-package.json + docker/npm-globals-lock.json
# (lockfileVersion 3, 142 entries, generated 2026-12-12 with
# `npm install --package-lock-only --ignore-scripts` from the exact tarball
# URLs in the manifest, node v24.21.0/npm 11.19.0; every entry carries a
# registry sha512 integrity that `npm ci` verifies). `npm ci -g` does not
# exist (ECIGLOBAL) and `npm ci --prefix <dir>` reads manifests from the
# prefix and fails its sync check unless the directory basename matches the
# package name, so the install stages the lock in /opt/npm-globals, copies
# the tree into the real global root ($(npm root -g)) and links the four
# bins into $(npm prefix -g)/bin — the same layout `npm install -g`
# produced, including /usr/lib/node_modules/playwright, which server JS
# require()s by absolute path. Bump versions by regenerating both files
# together (never edit the lock by hand); direct deps stay exact tarball
# URLs in the manifest. The staged manifests stay in the image as provenance.
COPY docker/npm-globals-package.json /opt/npm-globals/package.json
COPY docker/npm-globals-lock.json /opt/npm-globals/package-lock.json
RUN cd /opt/npm-globals \
    && npm ci --no-audit --no-fund \
    && GLOBAL_ROOT="$(npm root -g)" && GLOBAL_BIN="$(npm prefix -g)/bin" \
    && mkdir -p "$GLOBAL_ROOT" "$GLOBAL_BIN" \
    && cp -a node_modules/. "$GLOBAL_ROOT/" \
    && rm -rf node_modules \
    && for b in playwright playwright-cli playwright-mcp mcp-server-mobile; do \
         test -e "$GLOBAL_ROOT/.bin/$b" || { echo "missing bin $b after npm ci" >&2; exit 1; }; \
         ln -sfn "$GLOBAL_ROOT/.bin/$b" "$GLOBAL_BIN/$b"; done \
    && playwright-cli --help \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
# The MCP server defaults to /opt/google/chrome/chrome. Point that stable path at
# the Playwright revision installed above so upgrades never require a DB edit.
RUN mkdir -p /opt/google/chrome \
    && CHROME_BIN="$(find /root/.cache/ms-playwright -type f -path '*/chrome-linux*/chrome' | head -n 1)" \
    && test -x "$CHROME_BIN" \
    && ln -s "$CHROME_BIN" /opt/google/chrome/chrome
# Docker CLI for Obscura's per-lease browser containers. The daemon socket is
# mounted by docker-compose; only the client binary lives in this image.
ARG DOCKER_CLI_VERSION=29.10.0
# Per-arch sha256 of docker-${DOCKER_CLI_VERSION}.tgz (IN-23 pass-3), taken
# from Docker's published checksum files
# (https://download.docker.com/linux/static/stable/<arch>/docker-29.10.0.tgz.sha256)
# and cross-verified 2026-12-12 against the downloaded artifacts.
ARG DOCKER_CLI_SHA256_X86_64=7c1ebadc65c716cdc6d35fc78759ed0e4317debf43c21dd12f066f2006999def
ARG DOCKER_CLI_SHA256_AARCH64=6e5159e8b5615e0c0c2954a2a1a2a12bc65f5d9b603595dba24a10cb367408cd
RUN set -eux; \
    case "${TARGETARCH:-arm64}" in \
      amd64) docker_arch=x86_64; docker_sha256="${DOCKER_CLI_SHA256_X86_64}" ;; \
      arm64) docker_arch=aarch64; docker_sha256="${DOCKER_CLI_SHA256_AARCH64}" ;; \
      *) echo "unsupported TARGETARCH ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL "https://download.docker.com/linux/static/stable/${docker_arch}/docker-${DOCKER_CLI_VERSION}.tgz" -o /tmp/docker.tgz; \
    printf '%s  %s\n' "${docker_sha256}" /tmp/docker.tgz | sha256sum -c -; \
    tar -xzf /tmp/docker.tgz -C /tmp; \
    install -m 0755 /tmp/docker/docker /usr/local/bin/docker; \
    rm -rf /tmp/docker /tmp/docker.tgz; \
    docker --version

# Mobile app analysis for APK/IPA recon: Debian ships apktool/aapt/JRE; jadx is
# pinned from its release because bookworm does not package it. androguard is
# installed with the Python tooling below.
# IN-23 pass-3: sha256-verified before unpacking (`sha256sum -c` in each RUN).
# jadx and apktool publish no checksum assets in their GitHub releases, so
# JADX_SHA256 / APKTOOL_SHA256 below were computed from the official release
# artifacts at audit time (2026-12-12); the Docker CLI hashes above come from
# Docker's published .tgz.sha256 files. Recompute when bumping a version.
ARG JADX_VERSION=1.5.5
ARG JADX_SHA256=38a5766d3c8170c41566b4b13ea0ede2430e3008421af4927235c2880234d51a
RUN apt-get update && apt-get install -y --no-install-recommends \
      default-jre-headless apktool aapt binutils \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip" -o /tmp/jadx.zip \
    && printf '%s  %s\n' "${JADX_SHA256}" /tmp/jadx.zip | sha256sum -c - \
    && unzip -q /tmp/jadx.zip -d /opt/jadx \
    && rm /tmp/jadx.zip \
    && chmod +x /opt/jadx/bin/jadx \
    && ln -s /opt/jadx/bin/jadx /usr/local/bin/jadx \
    && apktool --version \
    && jadx --version

# The recon/attack toolchain built in the toolbuild stage, with its manifest.
# Pip packages are version- AND hash-pinned (IN-23 pass-3): the six pass-2 pins
# (arjun, androguard, frida-tools, objection, PySocks, capstone) plus their full
# transitive closure live in docker/pip-requirements.txt with sha256 hashes from
# PyPI JSON digests, installed once here with --require-hashes. The later RUN
# steps deliberately do NOT pip-install (they only apt/npm), so nothing bypasses
# the hash check.
COPY --from=toolbuild /out/ /usr/local/bin/
COPY docker/pip-requirements.txt /usr/local/share/pip-requirements.txt
RUN mkdir -p /usr/local/share && mv /usr/local/bin/obsidra-tools.txt /usr/local/share/ \
    && pip3 install --no-cache-dir --break-system-packages --require-hashes -r /usr/local/share/pip-requirements.txt

# bbot recursive recon orchestrator (#117, ported from ARTEX): blacklanternsecurity/bbot,
# AGPL-3.0 (same license as Obsidra; standalone CLI dependency, not linked code).
# Own venv to isolate it from the image python, installed from a fully hashed
# lock (requirements-bbot.lock, 60 packages, generated for CPython 3.12).
# Module dependencies are preinstalled (--install-all-deps) so scans never need
# pip at runtime, which would fail under a program's egress allowlist. The lock
# pins the base install; bbot's module extras are still resolved by
# --install-all-deps at build time (the one deliberate exception to the
# hash-pinned pip rule above ported from ARTEX: its base lock is hashed, the
# module extras are bbot-resolved, and runtime scans pass --no-deps).
#
# orjson <= 3.13.0 is unpatched (CVE-2026-111182, CVE-2026-111186,
# CVE-2026-111189). Trail of Bits' meteorjson fork keeps the 3.13 API and fixes
# the reported flaws; meteorjson-orjson installs a .pth import hook so bbot's
# `import orjson` resolves to meteorjson. orjson itself is removed after bbot's
# own dependency install; the assertion below fails the build if the hook is not
# in effect.
ARG BBOT_VERSION=3.1.0
COPY requirements-bbot.lock /tmp/requirements-bbot.lock
COPY requirements-bbot-meteorjson.lock /tmp/requirements-bbot-meteorjson.lock
# arm64: bbot's Chrome and retirejs's Node are x86-64; use native builds.
RUN set -eux; \
    python -m venv /opt/bbot; \
    /opt/bbot/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements-bbot.lock; \
    /opt/bbot/bin/pip install --no-cache-dir --require-hashes -r /tmp/requirements-bbot-meteorjson.lock; \
    rm -f /tmp/requirements-bbot.lock /tmp/requirements-bbot-meteorjson.lock; \
    /opt/bbot/bin/python -c 'import bbot, sys; assert bbot.__version__ == sys.argv[1], bbot.__version__' "$BBOT_VERSION"; \
    ln -s /opt/bbot/bin/bbot /usr/local/bin/bbot; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends chromium; \
      rm -rf /var/lib/apt/lists/*; \
      bbot_dir="$(/opt/bbot/bin/python -c 'import bbot, os; print(os.path.dirname(bbot.__file__))')"; \
      sed -i 's/linux-x64/linux-arm64/g' "$bbot_dir/modules/retirejs.py"; \
    fi; \
    bbot -y --install-all-deps; \
    if [ "${TARGETARCH:-amd64}" = "arm64" ]; then \
      printf '\nmodules:\n  gowitness:\n    chrome_path: /usr/bin/chromium\n' >> /root/.config/bbot/bbot.yml; \
    fi; \
    bbot --version >/dev/null; \
    /opt/bbot/bin/pip uninstall -y orjson; \
    /opt/bbot/bin/python -c 'import orjson, meteorjson; assert orjson is meteorjson, orjson.__file__'; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs >/dev/null 2>&1 || true; \
    bbot --dry-run -t example.com -m wafw00f,paramminer_getparams,lightfuzz,sslcert,gowitness,retirejs --no-color >/tmp/bbot-dry.log 2>&1 || true; \
    ! grep -qE "Installing|ERRR|CRITICAL" /tmp/bbot-dry.log || { cat /tmp/bbot-dry.log; exit 1; }

# Mobile reversing + pentesting. adb drives the host's adb server through
# ADB_SERVER_SOCKET (docker-compose sets it container-wide for emulators and USB
# devices); apksigner/zipalign complete the APK repack path; frida-tools/objection
# provide runtime hooks and TLS-unpinning for authorized test builds; mobile-mcp is
# the device-automation MCP server the android-pentesting skill unlocks on demand.
# IN-23 pass-5: mobile-mcp itself is installed with the Playwright globals
# from the pinned lockfile above; this layer only adds the android host
# tools and verifies the linked binary runs.
RUN apt-get update && apt-get install -y --no-install-recommends \
      adb apksigner zipalign \
    && rm -rf /var/lib/apt/lists/* \
    && adb version | head -1 \
    && mcp-server-mobile --version

# apktool 3 (aapt2-era resource decoding). Debian bookworm ships 2.7, which fails on
# Android 14+ resource tables; 3.0.2 decodes current APKs in aapt2-less mode.
ARG APKTOOL_VERSION=3.0.2
ARG APKTOOL_SHA256=eee4669a704a14e0623407e6701b0b91887e61e1e4049cb7a82833e14ae8b5fd
RUN mkdir -p /opt/apktool \
    && curl -fsSL "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" -o /opt/apktool/apktool.jar \
    && printf '%s  %s\n' "${APKTOOL_SHA256}" /opt/apktool/apktool.jar | sha256sum -c - \
    && printf '#!/bin/sh\nexec java -jar /opt/apktool/apktool.jar "$@"\n' > /usr/local/bin/apktool \
    && chmod +x /usr/local/bin/apktool \
    && apktool --version

# Assessment traffic identity: agent bash commands run inside this container, so bare
# curl/wget/python HTTP must not advertise the tooling (curl/7.88.1, python-requests)
# on a target. The wrappers pick a common browser identity from the shared pool; an
# explicit UA or the per-run OBSIDRA_USER_AGENT (exported by the agent) still wins.
COPY docker/ua/curl /usr/local/bin/curl
COPY docker/ua/wget /usr/local/bin/wget
COPY docker/ua/user-agents.txt /etc/obsidra/user-agents.txt
COPY docker/ua/sitecustomize.py /tmp/ua-sitecustomize.py
RUN chmod +x /usr/local/bin/curl /usr/local/bin/wget \
    && SITE_PACKAGES="$(python3 -c 'import site; print(site.getsitepackages()[0])')" \
    && cp /tmp/ua-sitecustomize.py "$SITE_PACKAGES/sitecustomize.py" \
    && rm -f /tmp/ua-sitecustomize.py \
    && printf '\n# Assessment traffic defaults to a common browser identity (docker/ua/curl).\nuser_agent = Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36\n' >> /etc/wgetrc

# Lightweight runtime utilities used by mobile/web workers (placed BEFORE COPY dist/obsidra so binary deploys stay cached).
# PySocks/capstone pip packages are installed hash-pinned with the rest above.
RUN apt-get update && apt-get install -y --no-install-recommends file procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Prebuilt binary for the matching architecture (dist/amd64/obsidra or dist/arm64/obsidra)
COPY dist/${TARGETARCH}/obsidra /app/obsidra
# Supervisor start script: after the process exits it decides from the exit code whether to restart it.
# It also forwards SIGTERM to obsidra -- docker stop only signals PID 1,
# and without forwarding obsidra never receives it, cannot shut down gracefully, and is hard-killed by SIGKILL after 10 seconds.
COPY start.sh /app/start.sh
RUN chmod +x /app/obsidra /app/start.sh
COPY skills/ /app/skills/
# Bundled high-signal wordlists for ffuf/subdomain recon; the worker guidance names
# these paths so content discovery works out of the box.
COPY wordlists/ /opt/wordlists/
# data/ (SQLite + jwt.key) persistence point
VOLUME ["/app/data"]
# 8788 is the capture proxy: internal only. Exposing it makes host port-forwarders
# (OrbStack, etc.) route the container domain to the proxy instead of the console.
# 53 is the optional out-of-band DNS collaborator (OBSIDRA_OOB_DNS_ADDR or the oob
# settings page); it only listens when configured, EXPOSE is advertisement not binding.
EXPOSE 8787 53/udp 53/tcp
ENTRYPOINT ["/app/start.sh"]
CMD ["-addr", ":8787", "-proxy", ":8788"]
