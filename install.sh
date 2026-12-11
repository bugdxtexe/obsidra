#!/usr/bin/env bash
# Obsidra install script: ① everything in Docker  ② build and run locally
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a=""; read -rp "$p${d:+ [$d]}: " a || true; echo "${a:-$d}"; }
# IN-24: secrets are read silently (no echo to the terminal / scrollback).
ask_secret(){ local p="$1" d="${2:-}" a=""; read -rsp "$p${d:+ [hidden; Enter accepts the default]}: " a || true; printf '\n' >&2; echo "${a:-$d}"; }
rand(){ head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 24; }

# IN-24: write one KEY=value into .env with printf %q shell-quoting instead of
# sed interpolation (a password containing | or & used to corrupt the sed
# replacement). The whole file is rewritten via a temp file in the same dir.
set_env_value(){
  local key="$1" val="$2" file="${3:-.env}" tmp
  tmp="$(mktemp ./.env.tmp.XXXXXX)"
  if [ -f "$file" ]; then grep -v "^${key}=" "$file" > "$tmp" || true; fi
  printf '%s=%q\n' "$key" "$val" >> "$tmp"
  mv "$tmp" "$file"
}

# IN-24: never `curl | sh` the Docker installer unverified. Download to a
# temp file, verify against DOCKER_INSTALLER_SHA256 when set (get the
# fingerprint from https://docs.docker.com/engine/install/ out-of-band), or
# require an explicit VERIFY acknowledgement that the operator checked it.
install_docker_installer(){
  local tmp; tmp="$(mktemp)"
  curl -fsSL https://get.docker.com -o "$tmp" || { rm -f "$tmp"; die "failed to download the Docker installer"; }
  if [ -n "${DOCKER_INSTALLER_SHA256:-}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      printf '%s  %s\n' "$DOCKER_INSTALLER_SHA256" "$tmp" | sha256sum -c - >/dev/null \
        || { rm -f "$tmp"; die "Docker installer checksum MISMATCH (DOCKER_INSTALLER_SHA256) — refusing to run it"; }
    elif command -v shasum >/dev/null 2>&1; then
      printf '%s  %s\n' "$DOCKER_INSTALLER_SHA256" "$tmp" | shasum -a 256 -c - >/dev/null \
        || { rm -f "$tmp"; die "Docker installer checksum MISMATCH (DOCKER_INSTALLER_SHA256) — refusing to run it"; }
    else
      rm -f "$tmp"; die "no sha256sum/shasum available to verify the Docker installer; install Docker manually"
    fi
    ok "Docker installer checksum verified against DOCKER_INSTALLER_SHA256"
  else
    warn "DOCKER_INSTALLER_SHA256 is not set: the installer cannot be verified automatically."
    warn "Verify its fingerprint out-of-band at https://docs.docker.com/engine/install/ , or install Docker manually."
    local confirm=""
    read -rp "Type VERIFY only if you have confirmed the download out-of-band: " confirm || true
    [ "$confirm" = "VERIFY" ] || { rm -f "$tmp"; die "aborted: refusing to execute an unverified installer (set DOCKER_INSTALLER_SHA256 to verify automatically)"; }
  fi
  sh "$tmp"
  local rc=$?
  rm -f "$tmp"
  return "$rc"
}

# ── docker environment detection / automatic install ───────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok "docker and docker compose detected"; return
  fi
  warn "docker / docker compose not detected"
  case "$(uname -s)" in
    Linux)
      if [ "$(ask 'Install Docker automatically? (y/n)' y)" = y ]; then
        install_docker_installer
        sudo usermod -aG docker "$USER" || true
        ok "Docker installed (group changes require a re-login before sudo is unnecessary)"
      else
        die "Please install docker yourself and retry"
      fi ;;
    Darwin) die "On macOS please install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die "Please install docker yourself and retry" ;;
  esac
}

# ── ① everything in Docker ───────────────────────────────
install_docker(){
  ensure_docker
  if [ ! -f .env ]; then
    cp .env.example .env 2>/dev/null || true
    local pw key
    pw="$(ask_secret 'Postgres password (press Enter to generate one randomly)' "$(rand)")"
    key="$(ask_secret 'ANTHROPIC_API_KEY (optional, can be set later in the UI)' '')"
    set_env_value POSTGRES_PASSWORD "$pw"
    set_env_value ANTHROPIC_API_KEY "$key"
    ok ".env generated (POSTGRES_PASSWORD set)"
  else
    info "Reusing the existing .env"
  fi
  info "Pulling images and starting..."
  docker compose pull || true
  docker compose up -d
  ok "Started → http://localhost:8787"
  info "View logs: docker compose logs -f obsidra"
}

# ── ② build and run locally ──────────────────────────────
install_local(){
  echo "Database setup:"
  echo "  1) Connect to an existing PostgreSQL"
  echo "  2) Start a PostgreSQL with Docker (requires docker)"
  case "$(ask 'Choose' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask_secret 'Postgres password (press Enter for a random one)' "$(rand)")"
      # IN-24: bind PostgreSQL to loopback only — publishing 5432 on all
      # interfaces exposes the database to the whole network.
      docker run -d --name obsidra-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=obsidra -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=obsidra \
        -v obsidra-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=obsidra DB_PASS="$pw" DB_NAME=obsidra DB_SSL=disable ;;
    *)
      DB_HOST="$(ask 'Database host' 127.0.0.1)"
      DB_PORT="$(ask 'Port' 5432)"
      DB_USER="$(ask 'User' obsidra)"
      DB_PASS="$(ask_secret 'Password' '')"
      DB_NAME="$(ask 'Database name' obsidra)"
      DB_SSL="$(ask 'sslmode (disable/require)' disable)" ;;
  esac

  # Generate config.json. IN-24: when python3 is available, build the JSON
  # with a real encoder so a password containing quotes/backslashes cannot
  # corrupt the file (the old heredoc interpolated it raw). Values travel
  # via the environment, never argv.
  if command -v python3 >/dev/null 2>&1; then
    DB_HOST="$DB_HOST" DB_PORT="$DB_PORT" DB_USER="$DB_USER" DB_PASS="$DB_PASS" DB_NAME="$DB_NAME" DB_SSL="$DB_SSL" python3 - <<'PY'
import json, os, sys
raw_port = os.environ.get("DB_PORT", "5432")
try:
    port = int(raw_port)
except ValueError:
    port = 5432
cfg = {"database": {
    "host": os.environ.get("DB_HOST", ""),
    "port": port,
    "user": os.environ.get("DB_USER", ""),
    "password": os.environ.get("DB_PASS", ""),
    "dbname": os.environ.get("DB_NAME", ""),
    "sslmode": os.environ.get("DB_SSL", ""),
}}
with open("config.json", "w", encoding="utf-8") as fh:
    fh.write(json.dumps(cfg, indent=2) + "\n")
PY
  else
    warn "python3 not found: falling back to heredoc config.json (a password with quotes or backslashes may corrupt it)"
    cat > config.json <<JSON
{
  "database": {
    "host": "${DB_HOST}",
    "port": ${DB_PORT},
    "user": "${DB_USER}",
    "password": "${DB_PASS}",
    "dbname": "${DB_NAME}",
    "sslmode": "${DB_SSL}"
  }
}
JSON
  fi
  ok "config.json generated"

  # go environment check
  command -v go >/dev/null 2>&1 || die "Go not detected, please install Go first (>=1.26): https://go.dev/dl/"
  ok "Go: $(go version)"

  # the embedded frontend needs node to produce static artifacts
  if command -v npm >/dev/null 2>&1; then
    info "Building frontend static artifacts..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Compiling the embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o obsidra ./cmd/obsidra
  else
    warn "npm not detected: compiling the backend **without the embedded frontend** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o obsidra ./cmd/obsidra
  fi
  ok "Build complete → ./obsidra"

  info "Starting... (Ctrl-C to quit)"
  ./obsidra
}

echo "=============================="
echo "  Obsidra install"
echo "  1) Install everything in Docker"
echo "  2) Run locally (go build)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) install_docker ;;
  2) install_local ;;
  *) die "Invalid choice" ;;
esac
