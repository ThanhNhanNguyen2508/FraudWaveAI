# Build context is the monorepo root (see docker-compose.yml). What may enter the context is limited
# by Dockerfile.dockerignore next to this file: no .env, virtualenvs, datasets, archives or dumps.
FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/app/.cache/huggingface \
    OMP_NUM_THREADS=1 \
    MKL_NUM_THREADS=1

# System libs required by opencv-python-headless / pillow / psycopg
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 \
    libgl1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# SafeTransfer dependencies are pinned to safetransfer/uv.lock (exported as pip constraints).
COPY safetransfer/pyproject.toml safetransfer/uv.lock /tmp/lock/
RUN pip install --upgrade pip uv==0.13.10 && \
    cd /tmp/lock && \
    uv export --frozen --no-dev --no-emit-project --no-hashes --extra deploy -o /app/constraints.txt

# Copy both backend packages so editable installs resolve data/ and web/ paths
COPY safetransfer /app/safetransfer


# --- one-off database bootstrap (docker compose run --rm bootstrap): adds the decryption library ---
FROM base AS bootstrap
RUN pip install -c /app/constraints.txt -e "/app/safetransfer[deploy]"
WORKDIR /app/safetransfer
ENTRYPOINT ["python", "scripts/deploy_bootstrap.py"]


# --- the API (SafeTransfer + Guardian) ---
FROM base AS runtime
COPY guardian /app/guardian

# Install CPU-only PyTorch first to avoid pulling multi-GB CUDA wheels on a 2GB RAM server.
# Guardian's own model dependencies are not covered by safetransfer/uv.lock.
RUN pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.5" && \
    pip install -c /app/constraints.txt -e /app/safetransfer && \
    pip install -c /app/constraints.txt -e "/app/guardian[model]"

RUN mkdir -p /app/models/visobert-v2 /app/.cache/huggingface

WORKDIR /app/safetransfer

EXPOSE 8000

# Single worker is required: screening_cache, rate limiter and lookup quota are in memory.
# --proxy-headers only believes X-Forwarded-For from the addresses in FORWARDED_ALLOW_IPS
# (uvicorn's own variable; default 127.0.0.1). docker-compose.yml sets it to the network gateway.
CMD ["uvicorn", "fraudweave_guardian.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log", "--proxy-headers"]
