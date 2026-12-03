FROM python:3.11-slim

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

# Copy both backend packages so editable installs resolve data/ and web/ paths
COPY safetransfer /app/safetransfer
COPY guardian /app/guardian

# Install CPU-only PyTorch first to avoid pulling multi-GB CUDA wheels on a 2GB RAM server
RUN pip install --upgrade pip && \
    pip install --index-url https://download.pytorch.org/whl/cpu "torch>=2.5" && \
    pip install -e /app/safetransfer && \
    pip install -e "/app/guardian[model]"

RUN mkdir -p /app/models/visobert-v2 /app/.cache/huggingface

WORKDIR /app/safetransfer

EXPOSE 8000

# Single worker is required: screening_cache and rate_limiter are in-memory per process
CMD ["uvicorn", "fraudweave_guardian.app:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--no-access-log", "--no-proxy-headers"]
