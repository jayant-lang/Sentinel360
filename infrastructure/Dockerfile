# Multi-stage Dockerfile for Sentinel360 AI Platform
# Stage 1: Build Console Frontend
FROM node:20-alpine AS frontend-builder
WORKDIR /app/frontend
COPY apps/console/package*.json ./
RUN npm ci
COPY apps/console/ ./
RUN npm run build

# Stage 2: Runtime Service Container
FROM python:3.11-slim AS runtime
WORKDIR /app

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Install runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Non-root unprivileged security context
RUN groupadd -g 10001 sentinel && \
    useradd -u 10001 -g sentinel -s /bin/bash -m sentinel

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copy backend services and configurations
COPY services/ ./services/
COPY schemas/ ./schemas/
COPY policies/ ./policies/
COPY detections/ ./detections/
COPY simulator/ ./simulator/
COPY --from=frontend-builder /app/frontend/dist ./static/

USER 10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -f http://localhost:8000/api/v1/system/health || exit 1

CMD ["python", "-m", "services.main"]
