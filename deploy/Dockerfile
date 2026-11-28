FROM node:24-bookworm-slim AS frontend
WORKDIR /build/frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

FROM python:3.11-slim AS python-base
ARG INSTALL_TSHARK=false
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    NUMBA_CACHE_DIR=/app/data/cache/numba XDG_CACHE_HOME=/app/data/cache \
    TMPDIR=/app/data/tmp
WORKDIR /app
RUN case "$INSTALL_TSHARK" in \
      true) apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark && rm -rf /var/lib/apt/lists/* ;; \
      false) ;; \
      *) echo "INSTALL_TSHARK must be true or false" >&2; exit 1 ;; \
    esac
COPY requirements.lock ./
RUN pip install --no-cache-dir -r requirements.lock
COPY src/ ./src/
COPY config/ ./config/
COPY migrations/ ./migrations/
COPY alembic.ini ./
COPY scripts/ ./scripts/
COPY --from=frontend /build/frontend/dist ./frontend/dist/
RUN useradd --create-home --uid 10001 guard && mkdir -p /app/data/tmp /app/data/cache \
    && chown -R guard:guard /app/data

FROM python-base AS runtime
COPY deploy/entrypoint.sh /app/deploy/entrypoint.sh
USER guard
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=120s --retries=6 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health/ready')"
ENTRYPOINT ["/bin/sh", "/app/deploy/entrypoint.sh"]
CMD ["python", "-m", "uvicorn", "src.api.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
