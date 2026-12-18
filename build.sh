#!/usr/bin/env bash
# Obsidra cross-platform release builder.
#
# The default mode builds one target and embeds the already-exported frontend.
# `./build.sh --release` builds and packages all supported desktop/server targets.
#
# Environment variables:
#   OBSIDRA_TARGET_OS=linux             One target OS in single-target mode.
#   OBSIDRA_TARGET_ARCH=amd64           One target arch in single-target mode.
#   OBSIDRA_TARGETS=linux/amd64,...     Comma-separated targets for multi-target mode.
#   OBSIDRA_BUILD_VERSION=v0.3.3        Version embedded in the binary and archive name.
#   OBSIDRA_OUTPUT=/path/to/obsidra       Explicit binary path in single-target mode.
#   OBSIDRA_OUTPUT_DIR=dist             Directory for default binary paths.
#   OBSIDRA_PACKAGE=1                   Create a zip archive for each target.
#   OBSIDRA_PACKAGE_DIR=dist            Directory for release archives.
#   OBSIDRA_COMPRESS=off                UPX mode: off, auto, or required.
#   OBSIDRA_UPX_ARGS="--best --lzma"    Arguments passed to UPX.
#   OBSIDRA_SKIP_FRONTEND=1             Reuse server/webui/dist (for CI artifact builds).
#   OBSIDRA_SKIP_NPM_CI=1               Skip npm ci while rebuilding the frontend.
#   OBSIDRA_GOSUMDB=sum.golang.org      Go checksum database.
set -euo pipefail

cd "$(cd "$(dirname "$0")" && pwd)"

info() { printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok() { printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[33m[!]\033[0m %s\n' "$*" >&2; }
die() { printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Usage:
  ./build.sh                         build for the current OS and architecture
  ./build.sh --target linux/amd64   build one specific target
  ./build.sh --release               build and package every supported target

Options:
  --release              build the Linux, macOS and Windows amd64/arm64 targets and produce zips
  --target OS/ARCH       set a single target, e.g. windows/amd64
  --upx                  force UPX binary compression (may affect compatibility in some Linux environments)
  --no-compress          do not use UPX; only trim with the Go linker and compress the zip
  --help                 show help

The multi-target list can be overridden with OBSIDRA_TARGETS, e.g.:
  OBSIDRA_TARGETS=linux/amd64,windows/amd64 ./build.sh --release
EOF
}

RELEASE_TARGETS_DEFAULT="linux/amd64,linux/arm64,darwin/amd64,darwin/arm64,windows/amd64"
OBSIDRA_RELEASE="${OBSIDRA_RELEASE:-0}"
OBSIDRA_COMPRESS="${OBSIDRA_COMPRESS:-off}"
OBSIDRA_PACKAGE="${OBSIDRA_PACKAGE:-0}"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release)
      OBSIDRA_RELEASE=1
      OBSIDRA_PACKAGE=1
      shift
      ;;
    --target)
      [ "$#" -ge 2 ] || die "--target requires an OS/ARCH argument"
      target_arg="$2"
      case "$target_arg" in
        */*)
          OBSIDRA_TARGET_OS="${target_arg%%/*}"
          OBSIDRA_TARGET_ARCH="${target_arg##*/}"
          OBSIDRA_TARGETS="$target_arg"
          ;;
        *) die "target must be OS/ARCH, e.g. linux/amd64" ;;
      esac
      shift 2
      ;;
    --no-compress)
      OBSIDRA_COMPRESS=0
      shift
      ;;
    --upx)
      OBSIDRA_COMPRESS=required
      shift
      ;;
    --help|-h)
      usage
      exit 0
      ;;
    *) die "unknown argument: $1 (use --help for usage)" ;;
  esac
done

command -v go >/dev/null 2>&1 || die "Go not detected (the project requires Go 1.27.5 or newer)"

OBSIDRA_GOSUMDB="${OBSIDRA_GOSUMDB:-sum.golang.org}"
if [ -z "${OBSIDRA_BUILD_VERSION:-}" ]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    OBSIDRA_BUILD_VERSION="$(git describe --tags --always --dirty)"
  else
    OBSIDRA_BUILD_VERSION="dev"
  fi
fi
# Release tags are commonly passed as v0.3.3; keep the binary version consistent.
OBSIDRA_BUILD_VERSION="${OBSIDRA_BUILD_VERSION#v}"
OBSIDRA_OUTPUT_DIR="${OBSIDRA_OUTPUT_DIR:-dist}"
OBSIDRA_PACKAGE_DIR="${OBSIDRA_PACKAGE_DIR:-$OBSIDRA_OUTPUT_DIR}"
OBSIDRA_UPX_ARGS="${OBSIDRA_UPX_ARGS:---best --lzma}"

if [ "${OBSIDRA_RELEASE}" = "1" ]; then
  OBSIDRA_TARGETS="${OBSIDRA_TARGETS:-$RELEASE_TARGETS_DEFAULT}"
else
  OBSIDRA_TARGET_OS="${OBSIDRA_TARGET_OS:-$(GOSUMDB="$OBSIDRA_GOSUMDB" go env GOOS)}"
  OBSIDRA_TARGET_ARCH="${OBSIDRA_TARGET_ARCH:-$(GOSUMDB="$OBSIDRA_GOSUMDB" go env GOARCH)}"
  OBSIDRA_TARGETS="${OBSIDRA_TARGETS:-${OBSIDRA_TARGET_OS}/${OBSIDRA_TARGET_ARCH}}"
fi

# Skill corpus audit: schema errors fail the build (warnings pass). Cheap
# (pure stdlib Python); skipped with a warning when python3 is unavailable.
if command -v python3 >/dev/null 2>&1; then
  info "Auditing skill corpus"
  python3 scripts/skill_audit.py || die "skill audit failed (scripts/skill_audit.py) — fix SKILL.md frontmatter and retry"
else
  info "python3 not found — skipping skill audit"
fi

if [ "${OBSIDRA_SKIP_FRONTEND:-0}" = "1" ]; then
  [ -d server/webui/dist ] || die "OBSIDRA_SKIP_FRONTEND=1 but server/webui/dist does not exist"
else
  command -v npm >/dev/null 2>&1 || die "npm not detected (the frontend static build needs Node.js/npm)"
  command -v rsync >/dev/null 2>&1 || die "rsync not detected"
  info "Building frontend static assets"
  if [ "${OBSIDRA_SKIP_NPM_CI:-0}" != "1" ]; then
    (cd web && npm ci)
  fi
  (cd web && npm run build:static)
  info "Syncing frontend assets to server/webui/dist"
  mkdir -p server/webui/dist
  rsync -a --delete web/out/ server/webui/dist/
fi

compress_binary() {
  binary="$1"
  goos="$2"
  case "$OBSIDRA_COMPRESS" in
    0|off|false|none)
      info "Skipping UPX: $binary"
      return 0
      ;;
    auto|required|true|1) ;;
    *) die "OBSIDRA_COMPRESS must be off, auto or required" ;;
  esac

  if ! command -v upx >/dev/null 2>&1; then
    if [ "$OBSIDRA_COMPRESS" = "required" ]; then
      die "OBSIDRA_COMPRESS=required but upx was not detected"
    fi
    warn "upx not detected, keeping the linker-compressed result: $binary"
    return 0
  fi

  before=$(wc -c < "$binary" | tr -d ' ')
  upx_args="$OBSIDRA_UPX_ARGS"
  [ "$goos" = "darwin" ] && upx_args="$upx_args --force-macos"
  # shellcheck disable=SC2086
  if ! upx $upx_args -- "$binary"; then
    if [ "$OBSIDRA_COMPRESS" = "required" ]; then
      die "UPX compression failed: $binary"
    fi
    warn "UPX does not support this target format, keeping the uncompressed binary: $binary"
    return 0
  fi
  after=$(wc -c < "$binary" | tr -d ' ')
  ok "UPX compression complete: $binary (${before} -> ${after} bytes)"
}

package_binary() {
  binary="$1"
  goos="$2"
  goarch="$3"
  package_name="obsidra-${OBSIDRA_BUILD_VERSION}-${goos}-${goarch}"
  package_root="${OBSIDRA_PACKAGE_DIR}/${package_name}"
  archive="${OBSIDRA_PACKAGE_DIR}/${package_name}.zip"

  command -v zip >/dev/null 2>&1 || die "packaging requires zip"
  rm -rf "$package_root" "$archive"
  mkdir -p "$package_root"
  cp "$binary" "$package_root/"
  # The supervisor start script is the real entry point: it relaunches obsidra after a crash and
  # forwards stop signals. Ship only the one matching the target OS.
  if [ "$goos" = "windows" ]; then
    cp start.bat "$package_root/"
  else
    cp start.sh "$package_root/"
    chmod +x "$package_root/start.sh"
  fi
  cp -R skills "$package_root/"
  cp config.example.json "$package_root/"
  if [ -f README.md ]; then cp README.md "$package_root/"; fi
  (cd "$OBSIDRA_PACKAGE_DIR" && zip -q -r -9 "$(basename "$archive")" "$(basename "$package_root")")
  rm -rf "$package_root"
  ok "Release archive: $archive"
}

build_target() {
  target="$1"
  case "$target" in
    */*) ;;
    *) die "invalid target: $target (must be OS/ARCH)" ;;
  esac
  goos="${target%%/*}"
  goarch="${target##*/}"
  case "$goos" in
    linux|darwin|windows) ;;
    *) die "unsupported OS: $goos (supported: linux, darwin, windows)" ;;
  esac

  binary_name="obsidra"
  [ "$goos" = "windows" ] && binary_name="obsidra.exe"
  if [ -n "${OBSIDRA_OUTPUT:-}" ] && [ "$OBSIDRA_RELEASE" != "1" ]; then
    output="$OBSIDRA_OUTPUT"
  else
    output="${OBSIDRA_OUTPUT_DIR}/obsidra-${goos}-${goarch}/${binary_name}"
  fi
  mkdir -p "$(dirname "$output")"

  info "Building ${goos}/${goarch}, version ${OBSIDRA_BUILD_VERSION}"
  GOSUMDB="$OBSIDRA_GOSUMDB" \
  CGO_ENABLED=0 \
  GOOS="$goos" \
  GOARCH="$goarch" \
  go build \
    -tags embedui \
    -trimpath \
    -ldflags "-s -w -buildid= -X main.version=${OBSIDRA_BUILD_VERSION}" \
    -o "$output" \
    ./cmd/obsidra

  compress_binary "$output" "$goos"
  if command -v file >/dev/null 2>&1; then file "$output"; fi
  if [ "$OBSIDRA_PACKAGE" = "1" ]; then package_binary "$output" "$goos" "$goarch"; fi
  ok "Build complete: $output"
}

write_checksums() {
  [ "$OBSIDRA_PACKAGE" = "1" ] || return 0
  checksum_file="$OBSIDRA_PACKAGE_DIR/SHA256SUMS"
  if command -v sha256sum >/dev/null 2>&1; then
    (cd "$OBSIDRA_PACKAGE_DIR" && for archive in *.zip; do sha256sum "$archive"; done > "$(basename "$checksum_file")")
  elif command -v shasum >/dev/null 2>&1; then
    (cd "$OBSIDRA_PACKAGE_DIR" && for archive in *.zip; do shasum -a 256 "$archive"; done > "$(basename "$checksum_file")")
  else
    warn "neither sha256sum nor shasum detected, skipping SHA256SUMS"
    return 0
  fi
  ok "Checksum file: $checksum_file"
}

mkdir -p "$OBSIDRA_OUTPUT_DIR"
if [ "$OBSIDRA_PACKAGE" = "1" ]; then mkdir -p "$OBSIDRA_PACKAGE_DIR"; fi

old_ifs="$IFS"
IFS=','
read -r -a targets <<< "$OBSIDRA_TARGETS"
IFS="$old_ifs"
[ "${#targets[@]}" -gt 0 ] || die "OBSIDRA_TARGETS must not be empty"
for target in "${targets[@]}"; do
  target="${target//[[:space:]]/}"
  [ -n "$target" ] || continue
  build_target "$target"
done

if [ "$OBSIDRA_PACKAGE" = "1" ]; then
  write_checksums
  info "Release packages generated in: $OBSIDRA_PACKAGE_DIR"
fi
