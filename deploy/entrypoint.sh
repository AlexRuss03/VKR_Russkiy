#!/bin/sh
set -eu
cd /app
mkdir -p data/tmp data/cache/numba
# Run migrations only for application startup, not maintenance commands.
if [ "${1:-}" = python ] && [ "${2:-}" = -m ] && [ "${3:-}" = uvicorn ]; then
    python -m alembic upgrade head
fi
exec "$@"
