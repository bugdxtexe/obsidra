#!/usr/bin/env bash
# Obsidra update script: ① Docker update (pull the new image and rebuild)  ② local build update (rebuild the binary)
# Paired with install.sh: install handles the first deployment, update handles upgrading to a new version.
# No manual DB migration is needed -- obsidra idempotently re-runs schema.sql on every start (with ADD COLUMN/CREATE
# INDEX IF NOT EXISTS), so "restart is migration". Data (the pgdata volume, ./data, ./skills) is untouched.
#
# IN-24: before any update, a backup is taken (config files + a pg_dump of
# the database into backups/<timestamp>/). An update REFUSES to proceed
# without a successful backup; pass --no-backup to skip explicitly at your
# own risk.
set -euo pipefail
cd "$(cd "$(dirname "$0")" && pwd)"

NO_BACKUP=0
for arg in "$@"; do
  case "$arg" in
    --no-backup) NO_BACKUP=1 ;;
    *) printf '\033[33m[!]\033[0m ignoring unknown argument: %s\n' "$arg" >&2 ;;
  esac
done

info(){ printf '\033[36m[*]\033[0m %s\n' "$*"; }
ok(){   printf '\033[32m[+]\033[0m %s\n' "$*"; }
warn(){ printf '\033[33m[!]\033[0m %s\n' "$*"; }
die(){  printf '\033[31m[x]\033[0m %s\n' "$*" >&2; exit 1; }
ask(){  local p="$1" d="${2:-}" a=""; read -rp "$p${d:+ [$d]}: " a || true; echo "${a:-$d}"; }

# IN-24: rewrite one KEY=value in .env with printf %q (no sed interpolation).
set_env_value(){
  local key="$1" val="$2" file="${3:-.env}" tmp
  tmp="$(mktemp ./.env.tmp.XXXXXX)"
  if [ -f "$file" ]; then grep -v "^${key}=" "$file" > "$tmp" || true; fi
  printf '%s=%q\n' "$key" "$val" >> "$tmp"
  mv "$tmp" "$file"
}

# ── backup (IN-24) ──────────────────────────────────────────────────────
backup_state(){
  if [ "$NO_BACKUP" = 1 ]; then
    warn "skipping backup (--no-backup): proceeding WITHOUT a database/config backup"
    return 0
  fi
  local dir="backups/$(date +%Y%m%d%H%M%S)"
  mkdir -p "$dir"
  local f
  for f in .env config.json docker-compose.yml docker-compose.override.yml; do
    [ -f "$f" ] && cp -p "$f" "$dir/" || true
  done

  # Docker path: dump from the running postgres service.
  if command -v docker >/dev/null 2>&1 && [ -n "$(docker compose ps -q postgres 2>/dev/null || true)" ]; then
    local pguser="obsidra" pgdb="obsidra"
    if [ -f .env ]; then
      pguser="$(grep -E '^POSTGRES_USER=' .env | tail -1 | cut -d= -f2- || true)"; [ -n "$pguser" ] || pguser="obsidra"
      pgdb="$(grep -E '^POSTGRES_DB=' .env | tail -1 | cut -d= -f2- || true)"; [ -n "$pgdb" ] || pgdb="obsidra"
    fi
    info "Backing up database to $dir/db.sql (pg_dump)..."
    if ! docker compose exec -T postgres pg_dump -U "$pguser" -d "$pgdb" > "$dir/db.sql"; then
      die "pg_dump failed — refusing to update without a database backup (or pass --no-backup to skip explicitly)"
    fi
    [ -s "$dir/db.sql" ] || die "pg_dump produced an empty file — refusing to update without a database backup (or pass --no-backup)"
    ok "Backup written to $dir (config + db.sql)"
    return 0
  fi

  # Local path: dump using config.json when pg_dump + python3 are available.
  if [ -f config.json ]; then
    command -v pg_dump >/dev/null 2>&1 || die "pg_dump not found and config.json exists — refusing to update without a database backup (install postgresql-client, or pass --no-backup)"
    command -v python3 >/dev/null 2>&1 || die "python3 not found (needed to read config.json for pg_dump) — refusing to update without a database backup (or pass --no-backup)"
    info "Backing up database to $dir/db.sql (pg_dump via config.json)..."
    if ! BACKUP_DIR="$dir" python3 - <<'PY'
import json, os, subprocess, sys
cfg = json.load(open("config.json", encoding="utf-8")).get("database", {})
env = dict(os.environ)
env["PGPASSWORD"] = cfg.get("password", "")
out = open(os.path.join(os.environ["BACKUP_DIR"], "db.sql"), "wb")
r = subprocess.run(
    ["pg_dump", "-h", cfg.get("host", "127.0.0.1"), "-p", str(cfg.get("port", 5432) or 5432),
     "-U", cfg.get("user", "obsidra"), "-d", cfg.get("dbname", "obsidra")],
    stdout=out, env=env)
sys.exit(r.returncode)
PY
    then
      die "pg_dump failed — refusing to update without a database backup (or pass --no-backup to skip explicitly)"
    fi
    [ -s "$dir/db.sql" ] || die "pg_dump produced an empty file — refusing to update without a database backup (or pass --no-backup)"
    ok "Backup written to $dir (config + db.sql)"
    return 0
  fi

  warn "no running postgres service and no config.json found; only config files were backed up to $dir"
}

# ── optional: sync the repository to the latest code (this is how compose/scripts/local build sources get updated) ───────
sync_repo(){
  [ -d .git ] && command -v git >/dev/null 2>&1 || { warn "not a git working copy, skipping git pull"; return; }
  [ "$(ask 'Pull the latest code (git pull --ff-only)? (y/n)' y)" = y ] || return
  if ! git pull --ff-only; then
    warn "git pull could not fast-forward (local changes or a diverged branch) -- resolve it manually and retry; continuing with the current code"
  fi
}

# ── ① Docker update ───────────────────────────────
update_docker(){
  command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 \
    || die "docker / docker compose not detected, deploy first with ./install.sh"
  [ -f .env ] || die ".env not found, run ./install.sh first to complete the initial deployment"
  backup_state

  # optional: upgrade to a specific version tag (leave empty to keep OBSIDRA_TAG from .env, default latest)
  local tag; tag="$(ask 'Target image tag (Enter to keep .env / latest)' '')"
  if [ -n "$tag" ]; then
    set_env_value OBSIDRA_TAG "$tag"
    ok "OBSIDRA_TAG set to ${tag}"
  fi

  # Only touch obsidra: postgres is pinned to 16-alpine and does not need to be upgraded along
  # (pulling it just wastes bandwidth, and a major version bump carries compatibility risk).
  # obsidra declares depends_on postgres, so `up` with the service name starts pg if it is not
  # running, and leaves an already-running one in place without recreating it.
  info "Pulling the new image (obsidra only)..."
  docker compose pull obsidra
  info "Recreating and starting (schema is migrated automatically when obsidra restarts)..."
  docker compose up -d obsidra
  ok "Update complete → http://localhost:8787"
  info "View logs: docker compose logs -f obsidra"
  info "Clean up old images (optional): docker image prune -f"
}

# ── ② local build update ──────────────────────────────
update_local(){
  command -v go >/dev/null 2>&1 || die "Go not detected (>=1.26): https://go.dev/dl/"
  [ -f config.json ] || warn "config.json not found -- use ./install.sh if this is the first deployment"
  backup_state
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info "Rebuilding frontend static artifacts..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info "Recompiling the embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o obsidra ./cmd/obsidra
  else
    warn "npm not detected: compiling the backend **without the embedded frontend** (run npm run dev separately for the frontend)"
    CGO_ENABLED=0 go build -o obsidra ./cmd/obsidra
  fi
  ok "Build complete → ./obsidra"
  warn "Restart the running obsidra process for it to take effect (the schema migrates automatically on restart)"
}

echo "=============================="
echo "  Obsidra update"
echo "  1) Docker update (pull the new image and rebuild)"
echo "  2) Local update (rebuild with go)"
echo "=============================="
case "$(ask 'Choose' 1)" in
  1) sync_repo; update_docker ;;
  2) sync_repo; update_local ;;
  *) die "Invalid choice" ;;
esac
