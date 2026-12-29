# ==============================================================================
# STAGE 1: Builder
# ==============================================================================
FROM python:3.12-slim AS builder

# Set build-time environment flags
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    UV_COMPILE_BYTECODE=1

# Install uv package installer
COPY --from=ghcr.io/astral-sh/uv:latest /uv /uvx /bin/

# Matches the runtime stage's WORKDIR (/app) deliberately: `uv sync` bakes an
# absolute shebang (e.g. "#!/build/.venv/bin/python") into installed console
# scripts like `uvicorn`. If this stage builds at a different path than where
# the venv is copied to below, those scripts fail at runtime with
# "no such file or directory" even though the file exists.
WORKDIR /app

# Copy dependency files first to leverage layer caching
COPY pyproject.toml uv.lock ./

# Install dependencies into a virtual environment
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

# ==============================================================================
# STAGE 2: Runtime
# ==============================================================================
FROM python:3.12-slim AS runtime

# Set runtime environment flags
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PATH="/app/.venv/bin:$PATH"

# Create a non-privileged system user for security
RUN groupadd -r appgroup && useradd -r -g appgroup -s /sbin/nologin appuser

WORKDIR /app

# Copy only the compiled virtual environment from the builder stage
COPY --from=builder /app/.venv /app/.venv

# Copy the service source code and schemas
COPY app /app/app
COPY init_db.py /app/
COPY README.md /app/

# Set correct ownership for the runtime user
RUN chown -R appuser:appgroup /app

# Switch to non-root user
USER appuser

# Expose FastAPI application port
EXPOSE 8000

# Run FastAPI app using Uvicorn
# FORWARDED_ALLOW_IPS: comma-separated proxy IPs/CIDRs whose X-Forwarded-* headers are trusted (the gateway / LB).
# WEB_CONCURRENCY uvicorn processes (default 1); with more than one, /metrics is summed through PROMETHEUS_MULTIPROC_DIR.
ENV PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus
CMD ["sh", "-c", "rm -rf $PROMETHEUS_MULTIPROC_DIR && mkdir -p $PROMETHEUS_MULTIPROC_DIR && exec uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers ${WEB_CONCURRENCY:-1} --proxy-headers --forwarded-allow-ips ${FORWARDED_ALLOW_IPS:-127.0.0.1}"]
