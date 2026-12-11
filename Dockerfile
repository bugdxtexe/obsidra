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
# golang:1.27-bookworm, pinned by digest so a retagged base cannot change the build
FROM golang@sha256:4fa7c968ba93f1635670522dbb01a2c78150443e1385746924566079f36570ea AS toolbuild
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
ARG NODESOURCE_KEY_FINGERPRINT=6F71F525282841EEDAF851B42F59B5F9B1BE0B4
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
# Preinstall Playwright MCP and CLI (globally) so runtime no longer downloads them via npx.
# All three packages are pinned to exact versions so the browser runtime is reproducible across builds.
# @playwright/mcp: the browser MCP is just `npx @playwright/mcp` (already installed globally, no npx download needed).
# @playwright/cli: provides playwright-cli; --help is run afterwards to verify it is executable.
# Then install playwright (browser management); --with-deps provisions chromium and its system dependencies,
# so the container's MCP/CLI works on first start without downloading a browser.
# IN-23 pass-4: tarballs are downloaded from registry.npmjs.org and sha256-verified
# (`sha256sum -c`) before `npm install -g <tarball>`, mirroring the Docker CLI /
# jadx pins below. Each *_SHA256 was computed 2026-12-12 from the downloaded
# tarball after its sha512 (dist.integrity) and sha1 (dist.shasum) were verified
# against https://registry.npmjs.org/<pkg>/<version> metadata; recompute both
# when bumping a version. (npm has no `--integrity` install flag — verified
# absent from npm 11's help — hence the tarball+checksum pattern.) Transitive
# dependencies are still resolved by npm from the registry at build time.
ARG PLAYWRIGHT_MCP_VERSION=0.0.83
ARG PLAYWRIGHT_MCP_SHA256=f0014a13361b1ee2d8607a4e187868ab9a6e8ac637dbcd66e4af43f738d0c8cb
ARG PLAYWRIGHT_CLI_VERSION=0.1.24
ARG PLAYWRIGHT_CLI_SHA256=3423d619cb25c9666f835ef5e9c9d3aad5a1969594f554e563460ff3d65d43ff
ARG PLAYWRIGHT_VERSION=1.64.0-alpha-1790635538000
ARG PLAYWRIGHT_SHA256=436022a21e7a7c34436970fe04ab3fccae87a5045d3ed5af3f66c6e3ba377ee8
RUN curl -fsSL "https://registry.npmjs.org/@playwright/mcp/-/mcp-${PLAYWRIGHT_MCP_VERSION}.tgz" -o /tmp/mcp.tgz \
    && printf '%s  %s\n' "${PLAYWRIGHT_MCP_SHA256}" /tmp/mcp.tgz | sha256sum -c - \
    && curl -fsSL "https://registry.npmjs.org/@playwright/cli/-/cli-${PLAYWRIGHT_CLI_VERSION}.tgz" -o /tmp/cli.tgz \
    && printf '%s  %s\n' "${PLAYWRIGHT_CLI_SHA256}" /tmp/cli.tgz | sha256sum -c - \
    && curl -fsSL "https://registry.npmjs.org/playwright/-/playwright-${PLAYWRIGHT_VERSION}.tgz" -o /tmp/playwright.tgz \
    && printf '%s  %s\n' "${PLAYWRIGHT_SHA256}" /tmp/playwright.tgz | sha256sum -c - \
    && npm install -g /tmp/mcp.tgz /tmp/cli.tgz /tmp/playwright.tgz \
    && rm -f /tmp/mcp.tgz /tmp/cli.tgz /tmp/playwright.tgz \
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

# Mobile reversing + pentesting. adb drives the host's adb server through
# ADB_SERVER_SOCKET (docker-compose sets it container-wide for emulators and USB
# devices); apksigner/zipalign complete the APK repack path; frida-tools/objection
# provide runtime hooks and TLS-unpinning for authorized test builds; mobile-mcp is
# the device-automation MCP server the android-pentesting skill unlocks on demand.
# IN-23 pass-4: same tarball+sha256sum pattern as the Playwright globals above
# (registry dist.integrity sha512 + dist.shasum verified 2026-12-12).
ARG MOBILE_MCP_VERSION=1.0.20
ARG MOBILE_MCP_SHA256=1b94d93981638a7a1d453b745f9b08cef9cfa52568209ba64670cbe1af65bb51
RUN apt-get update && apt-get install -y --no-install-recommends \
      adb apksigner zipalign \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL "https://registry.npmjs.org/@mobilenext/mobile-mcp/-/mobile-mcp-${MOBILE_MCP_VERSION}.tgz" -o /tmp/mobile-mcp.tgz \
    && printf '%s  %s\n' "${MOBILE_MCP_SHA256}" /tmp/mobile-mcp.tgz | sha256sum -c - \
    && npm install -g /tmp/mobile-mcp.tgz \
    && rm -f /tmp/mobile-mcp.tgz \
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
