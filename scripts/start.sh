#!/usr/bin/env bash
set -euo pipefail
project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd -- "$project_root"
build_only=false
usage() {
  cat <<'HELP'
Usage: bash scripts/start.sh [--install] [--build-only] [--port PORT]
Starts Docker Compose in the background, builds the image and waits for health.
  --install     Compatibility alias; every start already builds changed sources.
  --build-only  Build the application image without starting containers.
  --port        Override the published localhost port (default from .env or 8000).
  --help        Show this help.
Only Docker Engine/Desktop and Compose 2.24+ are required.
Stop with: docker compose down (persistent volumes are preserved).
HELP
}
fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }
while (($#)); do
  case "$1" in
    --install) shift ;;
    --build-only) build_only=true; shift ;;
    --port)
      (($# >= 2)) || fail '--port requires a value'
      [[ "$2" =~ ^[0-9]{1,5}$ ]] || fail 'Port must be an integer from 1 to 65535'
      port=$((10#$2))
      ((port >= 1 && port <= 65535)) || fail 'Port must be from 1 to 65535'
      export GUARD_HTTP_PORT="$port"
      shift 2 ;;
    --help|-h) usage; exit 0 ;;
    *) fail "Unknown option: $1" ;;
  esac
done
command -v docker >/dev/null || fail 'Install Docker Engine/Desktop with Compose first'
docker compose version >/dev/null || fail 'Docker Compose 2.24+ is required'
docker info >/dev/null 2>&1 || fail 'Start Docker Desktop (Linux containers) or the Docker Engine service'
docker compose config --quiet
if "$build_only"; then
  exec docker compose build console
fi
docker compose up --build --detach --wait --wait-timeout 300
printf 'IPv6 Guard is ready. Published address:\n'
docker compose port console 8000
