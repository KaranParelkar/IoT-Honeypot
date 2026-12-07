# =============================================================================
# IoT Honeypot - API + collector + built dashboard, one container.
#
# Stage 1 builds frontend/ with the same lockfile the developers use (the
# package.json rollup override makes the build work on hosts where the native
# rollup binary is blocked). Stage 2 is the runtime: FastAPI + Uvicorn only.
# =============================================================================
FROM node:22-alpine AS web

WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# -----------------------------------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    STATIC_DIR=/app/static \
    DB_PATH=/data/db/honeypot.db \
    LOG_DIR=/data/logs

WORKDIR /app
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir -r requirements.txt

COPY backend/app ./app
COPY backend/rules ./rules
COPY --from=web /web/dist ./static

# Matches the uid the log-init one-shot chowns /data/logs and /data/db to.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin honeypot
USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--no-server-header"]
