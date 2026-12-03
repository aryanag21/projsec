# Multi-stage local-first SecPlatform image (builds UI and auto-migrates SQLite on startup)
FROM node:22-alpine AS frontend-builder
WORKDIR /build/frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim AS runtime
WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SECPLATFORM_HOME=/app \
    SECPLATFORM_DATA_DIR=/var/lib/secplatform/data \
    SECPLATFORM_HOST=0.0.0.0 \
    SECPLATFORM_PORT=8443

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates \
      curl \
      git \
    && rm -rf /var/lib/apt/lists/*

COPY shared /app/shared
COPY scanners /app/scanners
COPY collectors /app/collectors
COPY worker /app/worker
COPY backend /app/backend
COPY --from=frontend-builder /build/frontend/dist /app/frontend/dist

RUN pip install --no-cache-dir \
      /app/shared \
      /app/scanners \
      /app/collectors \
      /app/worker \
      /app/backend

RUN useradd --create-home --uid 10001 secplatform \
    && mkdir -p /var/lib/secplatform/data \
    && chown -R secplatform:secplatform /app /var/lib/secplatform

USER secplatform
VOLUME ["/var/lib/secplatform/data"]
EXPOSE 8443

HEALTHCHECK --interval=15s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8443/api/v1/health/ready >/dev/null || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8443"]
